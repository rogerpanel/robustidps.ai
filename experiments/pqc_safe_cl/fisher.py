"""
Fisher estimators for EWC on selective state-space backbones.

All three estimators are built from the same n per-sample score vectors s_i, so they
are directly comparable:

  diag     F ~ diag(mean s_i s_i^T)                         (standard EWC)
  chblock  per-channel dense blocks for the SSM parameters a channel owns
           (A_log[d,:], D[d], dt_proj.{weight,bias}[d], conv1d.{weight,bias}[d]);
           diagonal for shared projections / heads.  Mamba's A is diagonal per
           channel, so these blocks are tiny (d_state + dt_rank + d_conv + 3)^2 —
           this is the scalable "structured" estimator proposed for the revision.
  layerblock  the manuscript's Eq. (4): dense Fisher within each layer (all of a
           block's parameters), zero across layers — held in low-rank form per layer,
           penalty sum_l (1/n)||S_l d_l||^2, so it is tractable at full model size.
  lowrank  the exact n-sample Fisher (1/n) S^T S, never formed: the penalty is
           (1/n) * ||S d||^2, O(nP) memory.  Serves as the "full Fisher" upper bound.

Note: all three have the same trace (tr(S^T S)/n), so equal-lambda comparisons are
trace-matched by construction; they differ in how mass is distributed off-diagonal.

fisher_type='true' samples y ~ p_theta(y|x) (the Fisher in Bartlett's identity);
'empirical' uses dataset labels (Kunstner et al., NeurIPS 2019 — usually worse).
"""
import torch
import torch.nn.functional as F
from torch.func import functional_call, vmap, grad

CHANNEL_PARAMS = {"A_log": 0, "D": 0, "dt_proj.weight": 0, "dt_proj.bias": 0, "conv1d.weight": 0, "conv1d.bias": 0}


def per_sample_scores(model, X, y=None, fisher_type="true", chunk=64):
    """Returns dict name -> (n, *param.shape) per-sample gradients of log p(y|x)."""
    was = model.training
    model.eval()
    params = {k: v.detach() for k, v in model.named_parameters() if v.requires_grad}
    buffers = {k: v.detach() for k, v in model.named_buffers()}

    def logp(p, x, yoh):
        out = functional_call(model, (p, buffers), (x.unsqueeze(0),))
        return (F.log_softmax(out, -1)[0] * yoh).sum()

    g = vmap(grad(logp), in_dims=(None, 0, 0))
    out = {k: [] for k in params}
    for i in range(0, len(X), chunk):
        xb = X[i:i + chunk]
        with torch.no_grad():
            logits = model(xb)
        if fisher_type == "true":
            yb = torch.distributions.Categorical(logits=logits).sample()
        else:
            yb = y[i:i + chunk]
        gb = g(params, xb, F.one_hot(yb, logits.shape[-1]).float())
        for k in out:
            out[k].append(gb[k].detach())
    model.train(was)
    return {k: torch.cat(v) for k, v in out.items()}


def _channel_layout(scores):
    """Group SSM params by module prefix; return {prefix: [(name, n_per_channel)]}."""
    mods = {}
    for name in scores:
        for suffix in CHANNEL_PARAMS:
            if name.endswith("." + suffix):
                mods.setdefault(name[: -len(suffix) - 1], []).append(name)
    return mods


def layer_key(name):
    """'blocks.3.x_proj.weight' -> 'blocks.3'; 'head.weight' -> 'head'."""
    parts = name.split(".")
    return ".".join(parts[:2]) if len(parts) > 2 and parts[1].isdigit() else parts[0]


def _per_channel(t):
    """(n, D, ...) or (D, ...) param-shaped -> (n, D, m) flattening all but channel axis."""
    return t.reshape(t.shape[0], t.shape[1], -1)


class FisherPenalty:
    def __init__(self, model, scores, kind):
        self.kind = kind
        self.anchor = {k: v.detach().clone() for k, v in model.named_parameters() if v.requires_grad}
        n = next(iter(scores.values())).shape[0]
        self.n = n
        if kind == "diag":
            self.diag = {k: (s ** 2).mean(0) for k, s in scores.items()}
        elif kind == "chblock":
            self.layout = _channel_layout(scores)
            in_block = {nm for names in self.layout.values() for nm in names}
            self.diag = {k: (s ** 2).mean(0) for k, s in scores.items() if k not in in_block}
            self.blocks = {}
            for prefix, names in self.layout.items():
                S = torch.cat([_per_channel(scores[nm]) if scores[nm].dim() > 2 else scores[nm].unsqueeze(-1)
                               for nm in names], -1)               # (n, D, m)
                self.blocks[prefix] = torch.einsum("ndi,ndj->dij", S, S) / n
        elif kind == "lowrank":
            self.S = {k: s.reshape(n, -1) for k, s in scores.items()}
        elif kind == "layerblock":
            self.groups = {}
            for k, s in scores.items():
                self.groups.setdefault(layer_key(k), []).append(k)
            self.S = {k: s.reshape(n, -1) for k, s in scores.items()}
        else:
            raise ValueError(kind)

    def __call__(self, model):
        p = dict(model.named_parameters())
        d = {k: p[k] - self.anchor[k] for k in self.anchor}
        if self.kind == "lowrank":
            Sd = sum(self.S[k] @ d[k].reshape(-1) for k in d)
            return (Sd ** 2).sum() / self.n
        if self.kind == "layerblock":
            tot = 0.0
            for names in self.groups.values():
                Sd = sum(self.S[k] @ d[k].reshape(-1) for k in names)
                tot = tot + (Sd ** 2).sum() / self.n
            return tot
        tot = sum((self.diag[k] * d[k] ** 2).sum() for k in self.diag)
        if self.kind == "chblock":
            for prefix, names in self.layout.items():
                dv = torch.cat([d[nm].reshape(d[nm].shape[0], -1) for nm in names], -1)   # (D, m)
                tot = tot + torch.einsum("di,dij,dj->", dv, self.blocks[prefix], dv)
        return tot


@torch.no_grad()
def offdiag_ratio(scores, iters=50):
    """||F - diag F||_2 / ||F||_2 for the n-sample Fisher, by power iteration (no P x P matrix)."""
    S = torch.cat([s.reshape(s.shape[0], -1) for s in scores.values()], 1)
    n = S.shape[0]
    dg = (S ** 2).sum(0) / n

    def power(mv):
        v = torch.randn(S.shape[1]); v /= v.norm()
        lam = 0.0
        for _ in range(iters):
            w = mv(v); lam = w.norm().item(); v = w / (lam + 1e-12)
        return lam

    full = power(lambda v: S.T @ (S @ v) / n)
    off = power(lambda v: S.T @ (S @ v) / n - dg * v)
    return off / (full + 1e-12)

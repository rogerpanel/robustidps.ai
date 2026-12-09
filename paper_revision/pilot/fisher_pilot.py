"""
Pilot experiment: does a structured (non-diagonal) Fisher matter for EWC on a
selective state-space model, and is the off-diagonal mass larger for selective
(input-dependent) recurrences than for LTI ones?

Tiny Mamba-style single-layer SSM (diagonal A per channel, input-dependent
Delta, B, C) so that the FULL Fisher is tractable and can be compared against
the diagonal and against a per-parameter-group block-diagonal approximation.

Experiments
  E1  Off-diagonal Fisher mass vs. recurrence spectral radius, selective vs LTI.
  E2  Domain-incremental continual learning (3 tasks, random input rotations):
      fine-tune / EWC-diag / EWC-block / EWC-full, each with its own lambda grid
      (lambda tuned per method -- the fairness control the manuscript lacked).

Run:  python fisher_pilot.py {e1|ft|diag|block|full}   (one CPU thread each)
"""
import json, math, sys, time
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.func import functional_call, vmap, grad

torch.set_num_threads(1)
D_IN, D, N, K, T = 4, 8, 4, 4, 32


class TinySSM(nn.Module):
    def __init__(self, selective=True, dt_scale=1.0):
        super().__init__()
        self.selective = selective
        self.W_in = nn.Linear(D_IN, D, bias=False)
        self.logA = nn.Parameter(torch.log(torch.linspace(0.5, 4.0, N)).repeat(D, 1))
        self.W_dt = nn.Linear(D_IN, D, bias=False)
        self.b_dt = nn.Parameter(torch.full((D,), math.log(math.expm1(0.1 * dt_scale))))
        self.W_B = nn.Linear(D_IN, N, bias=False)
        self.W_C = nn.Linear(D_IN, N, bias=False)
        self.B0 = nn.Parameter(torch.randn(N) * 0.5)
        self.C0 = nn.Parameter(torch.randn(N) * 0.5)
        self.head = nn.Linear(D, K)

    def forward(self, x):                      # x: (B, T, D_IN) or (T, D_IN)
        squeeze = x.dim() == 2
        if squeeze:
            x = x.unsqueeze(0)
        Bsz = x.shape[0]
        A = -torch.exp(self.logA)              # (D, N)
        u = self.W_in(x)                       # (B, T, D)
        if self.selective:
            dt = F.softplus(self.W_dt(x) + self.b_dt)          # (B,T,D)
            Bt = self.W_B(x) + self.B0                          # (B,T,N)
            Ct = self.W_C(x) + self.C0
        else:
            dt = F.softplus(self.b_dt).expand(Bsz, T, D)
            Bt = self.B0.expand(Bsz, T, N)
            Ct = self.C0.expand(Bsz, T, N)
        h = x.new_zeros(Bsz, D, N)
        ys = []
        for t in range(x.shape[1]):
            dA = torch.exp(dt[:, t, :, None] * A)               # (B,D,N)
            h = dA * h + dt[:, t, :, None] * Bt[:, t, None, :] * u[:, t, :, None]
            ys.append((h * Ct[:, t, None, :]).sum(-1))          # (B,D)
        y = torch.stack(ys, 1).mean(1)
        out = self.head(y)
        return out.squeeze(0) if squeeze else out

    def spectral_radius(self, x):
        with torch.no_grad():
            A = -torch.exp(self.logA)
            dt = F.softplus(self.W_dt(x) + self.b_dt) if self.selective else F.softplus(self.b_dt)
            return torch.exp(dt[..., None] * A).max().item()


# ---------------------------------------------------------------- data
def make_task(seed, n, rot=None):
    g = torch.Generator().manual_seed(seed)
    y = torch.randint(0, K, (n,), generator=g)
    t = torch.arange(T).float()
    period = torch.tensor([4.0, 6.0, 9.0, 13.0])[y]                 # class = temporal pattern
    sig = torch.sin(2 * math.pi * t[None] / period[:, None])
    burst = (torch.rand(n, T, generator=g) < 0.15).float() * (y[:, None] % 2) * 2
    x = torch.randn(n, T, D_IN, generator=g) * 0.5
    x[..., 0] += sig
    x[..., 1] += burst
    if rot is not None:
        x = x @ rot
    return x, y


def rotation(seed):
    g = torch.Generator().manual_seed(seed)
    q, _ = torch.linalg.qr(torch.randn(D_IN, D_IN, generator=g))
    return q


# ---------------------------------------------------------------- Fisher
def fisher(model, x, true_fisher=True):
    params = {k: v.detach() for k, v in model.named_parameters()}
    names = list(params)

    def logp(p, xi, yi):
        lp = F.log_softmax(functional_call(model, p, (xi,)), -1)
        return (lp * yi).sum()

    with torch.no_grad():
        if true_fisher:                      # sample y ~ p_theta (true Fisher)
            yi = torch.distributions.Categorical(logits=model(x)).sample()
        else:
            raise ValueError
    yi = F.one_hot(yi, K).float()
    g = vmap(grad(logp), in_dims=(None, 0, 0))(params, x, yi)
    S = torch.cat([g[k].reshape(x.shape[0], -1) for k in names], 1)   # (n, P)
    Fm = S.T @ S / x.shape[0]
    sizes = [params[k].numel() for k in names]
    return Fm, names, sizes


def block_mask(sizes):
    P = sum(sizes)
    M = torch.zeros(P, P)
    i = 0
    for s in sizes:
        M[i:i + s, i:i + s] = 1
        i += s
    return M


def offdiag_ratio(Fm):
    off = Fm - torch.diag(torch.diag(Fm))
    return (torch.linalg.matrix_norm(off, 2) / torch.linalg.matrix_norm(Fm, 2)).item()


# ---------------------------------------------------------------- training
def train(model, x, y, steps=250, lr=3e-3, penalties=()):
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    for s in range(steps):
        idx = torch.randint(0, x.shape[0], (128,))
        loss = F.cross_entropy(model(x[idx]), y[idx])
        if penalties:
            th = torch.cat([p.reshape(-1) for p in model.parameters()])
            for (th_star, Fm, lam) in penalties:
                d = th - th_star
                loss = loss + 0.5 * lam * d @ (Fm @ d)
        opt.zero_grad(); loss.backward(); opt.step()


@torch.no_grad()
def acc(model, x, y):
    return (model(x).argmax(-1) == y).float().mean().item()


def run_cl(seed, method, lam, n_tasks=3):
    torch.manual_seed(seed)
    model = TinySSM(selective=True)
    tasks = [make_task(100 * seed + t, 2000, rotation(1000 * seed + t)) for t in range(n_tasks)]
    tests = [make_task(100 * seed + t + 50, 1000, rotation(1000 * seed + t)) for t in range(n_tasks)]
    R = torch.zeros(n_tasks, n_tasks)
    pens = []
    for t, (x, y) in enumerate(tasks):
        train(model, x, y, penalties=pens if method != "ft" else ())
        for j in range(n_tasks):
            R[t, j] = acc(model, *tests[j])
        if method != "ft":
            Fm, _, sizes = fisher(model, x[:512])
            if method == "diag":
                Fm = torch.diag(torch.diag(Fm))
            elif method == "block":
                Fm = Fm * block_mask(sizes)
            th = torch.cat([p.detach().reshape(-1) for p in model.parameters()])
            pens.append((th, Fm, lam))
    AA = R[-1].mean().item()
    BWT = sum((R[-1, j] - R[j, j]).item() for j in range(n_tasks - 1)) / (n_tasks - 1)
    return AA, BWT


def main():
    mode = sys.argv[1]
    out = {}
    if mode == "e1":
        e1 = []
        for selective in (True, False):
            for dt_scale in (0.1, 0.3, 1.0, 3.0, 10.0):
                for seed in range(2):
                    torch.manual_seed(seed)
                    m = TinySSM(selective=selective, dt_scale=dt_scale)
                    x, y = make_task(seed, 2000)
                    train(m, x, y, steps=200)
                    Fm, _, sizes = fisher(m, x[:512])
                    e1.append(dict(selective=selective, dt_scale=dt_scale, seed=seed,
                                   rho=m.spectral_radius(x[:512]), offdiag=offdiag_ratio(Fm),
                                   offblock=offdiag_ratio(Fm * block_mask(sizes)), acc=acc(m, x, y)))
                    print("E1", e1[-1], flush=True)
        out["E1"] = e1
    else:
        lams = [0.0] if mode == "ft" else [10, 100, 1000]
        e2 = []
        for lam in lams:
            res = [run_cl(s, mode, lam) for s in range(5)]
            AA = torch.tensor([r[0] for r in res]); BWT = torch.tensor([r[1] for r in res])
            row = dict(method=mode, lam=lam, AA=AA.mean().item(), AA_sd=AA.std().item(),
                       BWT=BWT.mean().item(), BWT_sd=BWT.std().item(),
                       per_seed=[list(r) for r in res])
            e2.append(row); print("E2", row, flush=True)
        out["E2"] = e2
    json.dump(out, open(f"res_{mode}.json", "w"), indent=1)


if __name__ == "__main__":
    main()

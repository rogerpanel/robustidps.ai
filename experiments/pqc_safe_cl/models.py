"""
Backbones for the continual-detection experiments.

SelectiveSSM is ported from `ImprovedSelectiveSSM` in rogerpanel/CV
(mambashield-ssmodel_v3.ipynb): Mamba-style block with diagonal A per channel and
input-dependent (dt, B, C). `selective=False` gives the LTI control (S4D-like:
dt, B, C do not depend on the input), which the theory predicts should show a
smaller structured-Fisher advantage.

Parameter naming matters: fisher.py groups SSM parameters *per channel* using the
names `A_log`, `D`, `dt_proj.weight`, `dt_proj.bias`, `conv1d.weight`, `conv1d.bias`.
"""
import math
import torch
import torch.nn as nn
import torch.nn.functional as F


class SelectiveSSM(nn.Module):
    def __init__(self, d_model, d_state=16, d_conv=4, dt_rank="auto", selective=True):
        super().__init__()
        self.d_model, self.d_state, self.selective = d_model, d_state, selective
        self.dt_rank = math.ceil(d_model / 16) if dt_rank == "auto" else dt_rank
        self.in_proj = nn.Linear(d_model, 2 * d_model, bias=False)
        self.conv1d = nn.Conv1d(d_model, d_model, d_conv, padding=d_conv - 1, groups=d_model)
        self.x_proj = nn.Linear(d_model, self.dt_rank + 2 * d_state, bias=False)
        self.dt_proj = nn.Linear(self.dt_rank, d_model, bias=True)
        s = self.dt_rank ** -0.5
        nn.init.uniform_(self.dt_proj.bias, -s, s)
        A = torch.arange(1, d_state + 1).float().repeat(d_model, 1)
        self.A_log = nn.Parameter(torch.log(A))
        self.D = nn.Parameter(torch.ones(d_model))
        self.out_proj = nn.Linear(d_model, d_model, bias=False)
        if not selective:          # LTI control: learned constants instead of x-dependent
            self.dtBC_const = nn.Parameter(torch.zeros(self.dt_rank + 2 * d_state))

    def forward(self, x):
        Bsz, L, Dm = x.shape
        u, z = self.in_proj(x).chunk(2, -1)
        u = F.silu(self.conv1d(u.transpose(1, 2))[..., :L].transpose(1, 2))
        dbc = self.x_proj(u) if self.selective else self.dtBC_const.expand(Bsz, L, -1)
        dt, Bm, Cm = torch.split(dbc, [self.dt_rank, self.d_state, self.d_state], -1)
        dt = F.softplus(self.dt_proj(dt))                       # (B,L,D)
        A = -torch.exp(self.A_log)                              # (D,N)
        h = u.new_zeros(Bsz, Dm, self.d_state)
        ys = []
        for t in range(L):
            h = torch.exp(dt[:, t, :, None] * A) * h + dt[:, t, :, None] * Bm[:, t, None, :] * u[:, t, :, None]
            ys.append((h * Cm[:, t, None, :]).sum(-1))
        y = torch.stack(ys, 1) + u * self.D
        return self.out_proj(y * F.silu(z))

    @torch.no_grad()
    def transition_radius(self, x):
        """Per-(sample,time,channel) max_n exp(dt*A): the recurrence contraction factor."""
        Bsz, L, _ = x.shape
        u, _ = self.in_proj(x).chunk(2, -1)
        u = F.silu(self.conv1d(u.transpose(1, 2))[..., :L].transpose(1, 2))
        dbc = self.x_proj(u) if self.selective else self.dtBC_const.expand(Bsz, L, -1)
        dt = F.softplus(self.dt_proj(dbc[..., :self.dt_rank]))
        return torch.exp(dt[..., None] * -torch.exp(self.A_log)).amax(-1)   # (B,L,D)


class SSMClassifier(nn.Module):
    def __init__(self, n_features, n_classes, d_model=64, n_layers=2, d_state=16, selective=True, dropout=0.1):
        super().__init__()
        self.inp = nn.Linear(n_features, d_model)
        self.blocks = nn.ModuleList(SelectiveSSM(d_model, d_state, selective=selective) for _ in range(n_layers))
        self.norms = nn.ModuleList(nn.LayerNorm(d_model) for _ in range(n_layers))
        self.drop = nn.Dropout(dropout)
        self.head = nn.Linear(d_model, n_classes)

    def features(self, x):
        h = self.inp(x)
        for blk, ln in zip(self.blocks, self.norms):
            h = h + self.drop(blk(ln(h)))
        return h[:, -1]                        # label = last flow of the window

    def forward(self, x):
        return self.head(self.features(x))


class RNNClassifier(nn.Module):
    def __init__(self, n_features, n_classes, d_model=64, n_layers=2, cell="gru", dropout=0.1):
        super().__init__()
        rnn = nn.GRU if cell == "gru" else nn.LSTM
        self.rnn = rnn(n_features, d_model, n_layers, batch_first=True, dropout=dropout)
        self.head = nn.Linear(d_model, n_classes)

    def forward(self, x):
        return self.head(self.rnn(x)[0][:, -1])


class TransformerClassifier(nn.Module):
    """Non-recurrent control: theory predicts no recurrence-induced Fisher coupling."""

    def __init__(self, n_features, n_classes, d_model=64, n_layers=2, n_heads=4, dropout=0.1, max_len=512):
        super().__init__()
        self.inp = nn.Linear(n_features, d_model)
        self.pos = nn.Parameter(torch.zeros(1, max_len, d_model))
        layer = nn.TransformerEncoderLayer(d_model, n_heads, 2 * d_model, dropout, batch_first=True)
        self.enc = nn.TransformerEncoder(layer, n_layers)
        self.head = nn.Linear(d_model, n_classes)

    def forward(self, x):
        h = self.inp(x) + self.pos[:, : x.shape[1]]
        return self.head(self.enc(h)[:, -1])


def build_model(arch, n_features, n_classes, **kw):
    if arch == "mamba":
        return SSMClassifier(n_features, n_classes, selective=True, **kw)
    if arch == "s4d":
        return SSMClassifier(n_features, n_classes, selective=False, **kw)
    if arch in ("gru", "lstm"):
        kw.pop("d_state", None)
        return RNNClassifier(n_features, n_classes, cell=arch, **kw)
    if arch == "transformer":
        kw.pop("d_state", None)
        return TransformerClassifier(n_features, n_classes, **kw)
    raise ValueError(arch)

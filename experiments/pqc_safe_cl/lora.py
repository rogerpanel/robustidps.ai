"""
Low-rank adapters for replay-free continual learning (method "lora").

Day 1 trains the full model. From day 2 on, every existing weight is frozen and each weight matrix W
gets one new low-rank pair per day: W_eff = W + sum_i B_i A_i (Hu et al. 2022, LoRA). Only the newest
pair is trained; earlier pairs are frozen. Nothing from past days is stored, and each day's change to
any weight is confined to a rank-r subspace, which limits how far old behaviour can move. There is no
task label at test time, so all pairs stay active (the model is always the sum).
"""
import math
import torch
import torch.nn as nn
from torch.nn.utils import parametrize


class LoRADelta(nn.Module):
    def __init__(self, shape, rank):
        super().__init__()
        self.shape = tuple(shape)
        self.d_out, self.d_in = shape[0], int(math.prod(shape[1:]))
        self.rank = max(1, min(rank, self.d_out, self.d_in))
        self.A, self.B = nn.ParameterList(), nn.ParameterList()

    def add(self, like):
        for p in list(self.A) + list(self.B):
            p.requires_grad_(False)
        A = torch.empty(self.rank, self.d_in, device=like.device, dtype=like.dtype)
        nn.init.kaiming_uniform_(A, a=math.sqrt(5))
        self.A.append(nn.Parameter(A))
        self.B.append(nn.Parameter(torch.zeros(self.d_out, self.rank, device=like.device, dtype=like.dtype)))
        return [self.A[-1], self.B[-1]]

    def forward(self, W):
        for A, B in zip(self.A, self.B):
            W = W + (B @ A).view(self.shape)
        return W


def add_adapters(model, rank):
    """Freeze everything trained so far, add one new trainable low-rank pair per weight matrix.
    Returns the list of trainable parameters for this day's optimiser."""
    deltas = [m for m in model.modules() if isinstance(m, LoRADelta)]
    if not deltas:
        for p in model.parameters():
            p.requires_grad_(False)
        targets = [(m, n, p) for m in model.modules() if not isinstance(m, (LoRADelta, parametrize.ParametrizationList))
                   for n, p in list(m._parameters.items()) if p is not None and p.dim() >= 2]
        for m, n, p in targets:
            d = LoRADelta(p.shape, rank)
            parametrize.register_parametrization(m, n, d, unsafe=True)
            deltas.append(d)
    train = []
    for d in deltas:
        train += d.add(next(model.parameters()))
    return train

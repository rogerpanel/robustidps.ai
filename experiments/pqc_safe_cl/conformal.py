"""
Conformal false-alarm control on top of any trained detector (does not change the model).

After the model has been trained through day t it is treated as deployed:
  * calibration scores come from BENIGN validation windows of days already seen
    ("seen": all days <= t pooled; "last": day t only);
  * it is tested on day t's own test split (no drift: the guarantee should hold) and on day t+1's
    test split (the deployment case: next-day drift, where exchangeability is broken).

Alarm score s(x) = 1 - p(benign | x). Two alarm rules, each at target false-alarm rate alpha:
  split : fixed threshold = the ceil((n+1)(1-alpha))-th smallest calibration score. For exchangeable
          benign traffic, P(benign window flagged) <= alpha in finite samples (Vovk et al.; Lei et al. 2018).
  aci   : adaptive conformal inference (Gibbs & Candes 2021). The working level a_k is updated online,
          a_{k+1} = a_k + gamma * (alpha - err_k), where err_k = 1 if a benign window was flagged. Benign
          labels are assumed to arrive `delay` windows late (analyst feedback); attacks give no feedback.
          Long-run false-alarm rate -> alpha without exchangeability.
Reported per rule: realised false-alarm rate on benign windows, detection rate on attack windows.
"""
import math
import numpy as np
import torch
from sklearn.metrics import roc_auc_score


@torch.no_grad()
def attack_scores(model, ds, dev, max_n=20000, bs=2048):
    """Scores for up to max_n windows, evenly spaced and kept in time order."""
    if len(ds) == 0:
        return np.zeros(0, np.float32), np.zeros(0, np.int64)
    idx = np.unique(np.linspace(0, len(ds) - 1, min(len(ds), max_n)).astype(np.int64))
    was = model.training
    model.eval()
    S, Y = [], []
    for i in range(0, len(idx), bs):
        items = [ds[j] for j in idx[i:i + bs]]
        x = torch.stack([it[0] for it in items]).to(dev)
        S.append((1.0 - torch.softmax(model(x), -1)[:, 0]).float().cpu().numpy())
        Y.append(np.array([it[1] for it in items]))
    model.train(was)
    return np.concatenate(S), np.concatenate(Y)


def split_threshold(cal_sorted, alpha):
    n = len(cal_sorted)
    k = math.ceil((n + 1) * (1 - alpha))
    return float("inf") if k > n or n == 0 else float(cal_sorted[k - 1])


def _rates(flag, benign):
    return (float(flag[benign].mean()) if benign.any() else float("nan"),
            float(flag[~benign].mean()) if (~benign).any() else float("nan"))


def run_split(cal_sorted, s, benign, alpha):
    return _rates(s > split_threshold(cal_sorted, alpha), benign)


def run_aci(cal_sorted, s, benign, alpha, gamma=0.005, delay=256):
    n, a = len(cal_sorted), alpha
    flag = np.zeros(len(s), bool)
    pending = []                                        # (arrival step, err) for benign feedback
    for k in range(len(s)):
        while pending and pending[0][0] <= k:
            a += gamma * (alpha - pending.pop(0)[1])
        if a <= 0:
            thr = float("inf")                           # level exhausted: flag nothing
        elif a >= 1:
            thr = -float("inf")
        else:
            thr = split_threshold(cal_sorted, a)
        flag[k] = s[k] > thr
        if benign[k]:
            pending.append((k + delay, float(flag[k])))
    return _rates(flag, benign)


def evaluate(cal_sets, test_sets, alphas=(0.01, 0.05)):
    """cal_sets: {name: benign calibration scores}; test_sets: {name: (scores, labels)}."""
    out = {}
    for tname, (s, y) in test_sets.items():
        benign = y == 0
        row = dict(n_benign=int(benign.sum()), n_attack=int((~benign).sum()),
                   auroc=float(roc_auc_score(~benign, s)) if benign.any() and (~benign).any() else float("nan"))
        for cname, cal in cal_sets.items():
            cs = np.sort(cal)
            for a in alphas:
                for rule, fn in (("split", run_split), ("aci", run_aci)):
                    far, det = fn(cs, s, benign, a)
                    row[f"{cname}_{rule}_a{a:g}"] = dict(far=far, det=det, n_cal=int(len(cs)))
        out[tname] = row
    return out

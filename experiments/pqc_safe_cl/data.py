"""
Leak-free task streams for continual intrusion detection.

Fixes two leaks in the original notebooks (rogerpanel/CV mambashield-ssmodel_v3.ipynb):
  1. overlapping sliding windows were built first and then *randomly* split, so train
     and test windows shared T-1 of T flows;
  2. the scaler was fit on all data before splitting.
Here every task is cut into contiguous train | val | test blocks in row (time) order
first, windows never cross a block boundary, and the scaler is fit once on the first
task's training block (fixed deployment preprocessing - later shift is real shift).

Stream types
  cross_dataset : one CSV per task (e.g. CIC-IoT-2023 -> CSE-CIC-IDS2018 -> TON_IoT)
  temporal      : one CSV cut into k contiguous periods (natural drift)
  pqc           : testbed CSVs with a `crypto` column in {classical, hybrid, pqc};
                  task t draws a PQC share given by `--pqc_schedule` (e.g. measured
                  adoption shares), same attack families in every task.
"""
import hashlib, os, pickle, re
import numpy as np
import pandas as pd
import torch
from torch.utils.data import Dataset

COARSE = ["benign", "dos", "ddos", "recon", "bruteforce", "web", "malware_botnet", "spoofing_mitm", "other"]
_RULES = [
    ("benign", r"benign|normal"),
    ("ddos", r"ddos"),
    ("dos", r"\bdos\b|dos[-_ ]|hulk|slowloris|slowhttp|goldeneye|flood"),
    ("recon", r"recon|scan|portscan|sweep|discovery|probe|scanning"),
    ("bruteforce", r"brute|ssh-patator|ftp-patator|dictionary|password"),
    ("web", r"sql|xss|injection|web|browser|upload|lfi|rfi"),
    ("malware_botnet", r"bot|mirai|backdoor|ransom|trojan|malware|c2|infiltration"),
    ("spoofing_mitm", r"spoof|mitm|arp|dns"),
]
NON_FEATURES = {"label", "attack", "attack_cat", "type", "class", "crypto", "timestamp", "flow_id",
                "src_ip", "dst_ip", "srcip", "dstip", "source_ip", "destination_ip", "src_port", "dst_port",
                "sport", "dport", "ts", "stime", "ltime", "date", "dataset"}


def norm(c):
    return re.sub(r"[^a-z0-9]", "", str(c).lower())


def coarse_label(s):
    s = str(s).lower()
    for name, pat in _RULES:
        if re.search(pat, s):
            return name
    return "other"


def load_csv(path, label_col=None, nrows=None, time_col=None):
    df = pd.read_csv(path, nrows=nrows, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    if label_col is None:
        for cand in ("Label", "label", "attack_cat", "type", "class"):
            if cand in df.columns:
                label_col = cand
                break
    if label_col is None:
        raise ValueError(f"{path}: no label column found; pass --label_col")
    # Binary 0/1 labels next to a multi-class attack column (TON_IoT: label + type): use the multi-class one.
    if df[label_col].nunique() <= 2:
        for cand in ("type", "attack_cat", "Attack", "attack_type"):
            if cand in df.columns and cand != label_col and df[cand].nunique() > 2:
                label_col = cand
                break
    if time_col and time_col in df.columns:
        df = df.sort_values(time_col, kind="stable")
    y = df[label_col].map(coarse_label)
    feats = df[[c for c in df.columns if norm(c) not in {norm(n) for n in NON_FEATURES} and c != label_col]]
    feats = feats.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
    feats.columns = [norm(c) for c in feats.columns]
    feats = feats.loc[:, ~feats.columns.duplicated()]
    extra = df["crypto"].astype(str).values if "crypto" in df.columns else None
    return feats, y.values, extra


def common_columns(frames, min_features=10):
    cols = set(frames[0].columns)
    for f in frames[1:]:
        cols &= set(f.columns)
    cols = sorted(cols)
    if len(cols) < min_features:
        raise ValueError(
            f"only {len(cols)} shared feature columns across datasets. Re-extract all PCAPs with ONE "
            "extractor (NFStream/CICFlowMeter, see GUIDE step 3) or supply a column map.")
    return cols


class Block:
    """A contiguous run of flows (one split of one task)."""

    def __init__(self, X, y):
        self.X, self.y = X.astype(np.float32), y.astype(np.int64)


class WindowDataset(Dataset):
    """Windows of T consecutive flows inside one block; label = last flow's label."""

    def __init__(self, block, T, stride=1):
        self.b, self.T = block, T
        self.starts = np.arange(0, max(len(block.y) - T + 1, 0), stride)

    def __len__(self):
        return len(self.starts)

    def __getitem__(self, i):
        s = self.starts[i]
        return torch.from_numpy(self.b.X[s:s + self.T]), int(self.b.y[s + self.T - 1])


def _split(X, y, fr=(0.7, 0.1, 0.2)):
    n = len(y)
    a, b = int(n * fr[0]), int(n * (fr[0] + fr[1]))
    return Block(X[:a], y[:a]), Block(X[a:b], y[a:b]), Block(X[b:], y[b:])


def build_stream(kind, paths, n_tasks=None, nrows=None, pqc_schedule=None, label_col=None, time_col=None, seed=0):
    """Returns (tasks, feature_names, class_names); tasks = list of dict(train, val, test, name).

    Cached on disk (env PQC_CACHE, default ~/.cache/pqc_safe_cl) so a grid of hundreds of runs
    parses each CSV once; the cache key covers the files' paths, sizes and mtimes and all options.
    """
    key = repr((kind, [(os.path.abspath(p), os.path.getsize(p), os.path.getmtime(p)) for p in paths],
                n_tasks, nrows, list(pqc_schedule or []), label_col, time_col, COARSE, _RULES, 2))
    cdir = os.path.expanduser(os.environ.get("PQC_CACHE", "~/.cache/pqc_safe_cl"))
    cfile = os.path.join(cdir, hashlib.sha1(key.encode()).hexdigest() + ".pkl")
    if os.path.exists(cfile):
        with open(cfile, "rb") as f:
            return pickle.load(f)
    out = _build_stream(kind, paths, n_tasks, nrows, pqc_schedule, label_col, time_col)
    os.makedirs(cdir, exist_ok=True)
    tmp = f"{cfile}.{os.getpid()}.tmp"
    with open(tmp, "wb") as f:
        pickle.dump(out, f, protocol=4)
    os.replace(tmp, cfile)              # atomic: concurrent runs never read a half-written cache
    return out


def _build_stream(kind, paths, n_tasks, nrows, pqc_schedule, label_col, time_col):
    loaded = [load_csv(p, label_col, nrows, time_col) for p in paths]
    cols = common_columns([l[0] for l in loaded]) if len(loaded) > 1 else list(loaded[0][0].columns)
    cls_idx = {c: i for i, c in enumerate(COARSE)}
    raw = []
    if kind == "cross_dataset":
        for p, (f, y, _) in zip(paths, loaded):
            raw.append((str(p).split("/")[-1], f[cols].values, np.array([cls_idx[v] for v in y])))
    elif kind == "temporal":
        f, y, _ = loaded[0]
        X, Y = f[cols].values, np.array([cls_idx[v] for v in y])
        for k, (xs, ys) in enumerate(zip(np.array_split(X, n_tasks), np.array_split(Y, n_tasks))):
            raw.append((f"period{k}", xs, ys))
    elif kind == "pqc":
        f = pd.concat([l[0][cols] for l in loaded]); y = np.concatenate([l[1] for l in loaded])
        crypto = np.concatenate([l[2] for l in loaded])
        X, Y = f.values, np.array([cls_idx[v] for v in y])
        is_pq = np.isin(crypto, ["hybrid", "pqc"])
        pq_pool, cl_pool = list(np.flatnonzero(is_pq)), list(np.flatnonzero(~is_pq))
        per_task = min(len(pq_pool), len(cl_pool)) // len(pqc_schedule)
        for k, r in enumerate(pqc_schedule):      # disjoint, order-preserving draws
            npq = int(round(r * per_task))
            idx = sorted(pq_pool[:npq] + cl_pool[:per_task - npq])
            pq_pool, cl_pool = pq_pool[npq:], cl_pool[per_task - npq:]
            raw.append((f"pqc{int(100 * r)}", X[idx], Y[idx]))
    else:
        raise ValueError(kind)
    tasks = []
    for name, X, Y in raw:
        tr, va, te = _split(X, Y)
        tasks.append(dict(name=name, train=tr, val=va, test=te))
    mu = tasks[0]["train"].X.mean(0); sd = tasks[0]["train"].X.std(0) + 1e-6
    for t in tasks:
        for k in ("train", "val", "test"):
            t[k].X = np.clip((t[k].X - mu) / sd, -10, 10).astype(np.float32)
    return tasks, cols, COARSE

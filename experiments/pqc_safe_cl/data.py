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
import hashlib, os, pickle, re, warnings
import numpy as np
import pandas as pd
import torch
from torch.utils.data import Dataset

COARSE = ["benign", "dos", "ddos", "recon", "bruteforce", "web", "malware_botnet", "infiltration", "spoofing_mitm", "exploit", "other"]
_RULES = [
    ("benign", r"benign|normal"),
    ("ddos", r"ddos"),
    ("dos", r"\bdos\b|dos[-_ ]|hulk|slowloris|slowhttp|goldeneye|flood"),
    ("recon", r"recon|scan|portscan|sweep|discovery|probe|scanning|fingerprint"),
    ("bruteforce", r"brute|ssh-patator|ftp-patator|dictionary|password"),
    ("web", r"sql|xss|injection|web|browser|upload|lfi|rfi"),
    ("infiltration", r"infilt"),               # IDS2018 insider infiltration: kept apart from botnet traffic
    ("malware_botnet", r"bot|mirai|backdoor|ransom|trojan|malware|c2"),
    ("spoofing_mitm", r"spoof|mitm|arp|dns"),
    ("exploit", r"cve-|\brce\b|escape|exploit|privilege|heartbleed|vulnerab"),
]
LABEL_CANDS = ("Label", "label", "attack_cat", "type", "class", "Attack_type", "attack_type")
MULTICLASS_CANDS = ("type", "attack_cat", "Attack", "attack_type", "Attack_type")

# Datasets that store integer class codes; names from the dataset documentation.
# Containers (AINA 2024, Kubernetes misuse detection; ICS3D Containers_Dataset.csv):
LABEL_NAMES = {
    "containers": {"0": "Benign", "1": "CVE-2020-13379", "2": "Node-RED Reconnaissance", "3": "Node-RED RCE",
                   "4": "Node-RED Container Escape", "5": "CVE-2021-43798", "6": "CVE-2019-20933",
                   "7": "CVE-2021-30465", "8": "CVE-2021-25741", "9": "CVE-2022-23648", "10": "CVE-2019-5736",
                   "11": "DSB Nuclei Scan"},
}


def label_names_for(path):
    base = os.path.basename(str(path)).lower()
    return next((m for k, m in LABEL_NAMES.items() if k in base), None)


def pick_label_col(columns, nunique):
    """Same rule everywhere: first known label column; if it is binary, a multi-class attack column instead."""
    col = next((c for c in LABEL_CANDS if c in columns), None)
    if col is not None and nunique(col) <= 2:
        col = next((c for c in MULTICLASS_CANDS if c in columns and c != col and nunique(c) > 2), col)
    return col


def parse_time(col):
    """Timestamp column -> datetime64 (epoch seconds/ms, ISO, or day-first strings). NaT where unparsable."""
    num = pd.to_numeric(col, errors="coerce")
    if num.notna().mean() > 0.9:
        return pd.to_datetime(num, unit="ms" if num.median() > 1e11 else "s", errors="coerce")
    # One explicit format for the whole column; the one that parses most rows wins. Day-first is tried
    # first so it wins ties (CICFlowMeter writes dd/MM/yyyy hh:mm:ss a); a month-first reading fails on
    # days > 12. Per-element "mixed" parsing is the last resort: it silently swaps day and month.
    col = col.astype(str).str.strip()
    best, best_ok = None, -1.0
    for fmt in ("ISO8601", "%d/%m/%Y %I:%M:%S %p", "%m/%d/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S",
                "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M", "%d/%m/%Y %H:%M:%S.%f",
                "%b %d, %Y %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            t = pd.to_datetime(col, errors="coerce", format=fmt)
        except (ValueError, TypeError):
            continue
        ok = t.notna().mean()
        if ok > best_ok + 1e-9:
            best, best_ok = t, ok
        if ok > 0.999:
            break
    if best_ok < 0.9:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            best = pd.to_datetime(col, errors="coerce", format="mixed")
    t = best
    return t
NON_FEATURES = {"label", "attack", "attack_cat", "type", "class", "crypto", "timestamp", "flow_id",
                "src_ip", "dst_ip", "srcip", "dstip", "source_ip", "destination_ip", "src_port", "dst_port",
                "sport", "dport", "ts", "stime", "ltime", "date", "dataset", "attack_type", "attack_label",
                "frame.time", "ip.src_host", "ip.dst_host", "dataset_source", "integration_timestamp",
                "record_id", "security_domain", "data_category", "threat_type", "source_file",
                # IIS3D integration metadata: constant per source file, so it encodes the capture day (= the label)
                "source_path", "file_size_mb", "research_grade", "sampling_method",
                # Edge-IIoTset: the authors' own drop list (Ferrag et al. 2022) ...
                "arp.dst.proto_ipv4", "arp.src.proto_ipv4", "http.file_data", "http.request.full_uri",
                "icmp.transmit_timestamp", "http.request.uri.query", "tcp.options", "tcp.payload", "tcp.srcport",
                "tcp.dstport", "udp.port", "mqtt.msg",
                # ... plus per-connection counters/checksums that identify a session rather than describe it
                "tcp.checksum", "tcp.seq", "tcp.ack", "tcp.ack_raw", "icmp.checksum", "udp.stream", "mbtcp.trans_id"}


def norm(c):
    return re.sub(r"[^a-z0-9]", "", str(c).lower())


def coarse_label(s):
    s = str(s).lower()
    for name, pat in _RULES:
        if re.search(pat, s):
            return name
    return "other"


def load_csv(path, label_col=None, nrows=None, time_col=None):
    df = pd.read_csv(path, nrows=nrows or None, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    if label_col is None:
        # Binary 0/1 labels next to a multi-class attack column (TON_IoT label+type, Edge-IIoT
        # Attack_label+Attack_type): the multi-class one is used.
        label_col = pick_label_col(df.columns, lambda c: df[c].nunique())
    if label_col is None:
        raise ValueError(f"{path}: no label column found; pass --label_col")
    raw = df[label_col].astype(str).str.strip()
    df = df[raw != label_col]                       # header lines repeated inside concatenated CSVs
    t = None
    if time_col:
        t = parse_time(df[time_col])
        ok = t.notna() & (t.dt.year >= 2000) & (t.dt.year <= 2030)   # corrupt clocks (1970, 2075, ...) dropped
        df, t = df[ok.values], t[ok]
        order = np.argsort(t.values, kind="stable")
        df, t = df.iloc[order], t.iloc[order]
    names = label_names_for(path)
    raw = df[label_col].astype(str).str.strip()
    y = (raw.map(lambda v: names.get(v, v)) if names else raw).map(coarse_label)
    feats = df[[c for c in df.columns if norm(c) not in {norm(n) for n in NON_FEATURES} and c != label_col]]
    feats = feats.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
    feats.columns = [norm(c) for c in feats.columns]
    feats = feats.loc[:, ~feats.columns.duplicated()]
    extra = df["crypto"].astype(str).values if "crypto" in df.columns else None
    return feats, y.values, extra, (t.values if t is not None else None)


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
    """Flows of one split of one task: one or more contiguous segments, stored back to back.
    `cuts` holds each segment's start offset; windows never cross a segment boundary."""

    def __init__(self, X, y, cuts=None):
        self.X, self.y = X.astype(np.float32), y.astype(np.int64)
        self.cuts = np.asarray(cuts if cuts is not None else [0], dtype=np.int64)


class WindowDataset(Dataset):
    """Windows of T consecutive flows inside one segment; label = last flow's label."""

    def __init__(self, block, T, stride=1):
        self.b, self.T = block, T
        ends = list(block.cuts[1:]) + [len(block.y)]
        self.starts = np.concatenate([np.arange(a, max(e - T + 1, a), stride) for a, e in zip(block.cuts, ends)]
                                     + [np.zeros(0, np.int64)]).astype(np.int64)

    def __len__(self):
        return len(self.starts)

    def __getitem__(self, i):
        s = self.starts[i]
        return torch.from_numpy(self.b.X[s:s + self.T]), int(self.b.y[s + self.T - 1])


SPLIT_PATTERN = "tetvttettt"          # per 10 segments of one kind: 7 train, 1 val, 2 test; a class with
                                       # 2 segments reaches train and test, with 4 also val


def _split(X, y, seg_rows=500, gap=16):
    """Blocked, class-aware split. The task's flows (in time order) are cut into segments of `seg_rows`
    rows. Each segment is labelled by its most frequent attack class (benign if it has none) and, per
    label, segments are dealt to train/val/test in time order by SPLIT_PATTERN. So an attack burst of a
    few minutes reaches all three splits, while each window stays inside one segment of real, in-order
    traffic. The first `gap` rows of every segment are discarded (purge), so no flow in one split sits
    right next to a flow of another. seg_rows=0 restores one contiguous 70/10/20 cut."""
    n = len(y)
    if not seg_rows:
        a, b = int(n * 0.7), int(n * 0.8)
        return Block(X[:a], y[:a]), Block(X[a:b], y[a:b]), Block(X[b:], y[b:])
    seg_rows = min(seg_rows, max(n // 40, 64))         # small tasks: at least ~40 segments
    gap = min(gap, seg_rows // 8)
    parts, dealt = {"t": [], "v": [], "e": []}, {}
    for s0 in range(0, n, seg_rows):
        lo, hi = s0 + (gap if s0 else 0), min(s0 + seg_rows, n)
        if hi <= lo:
            continue
        att = y[s0:hi][y[s0:hi] != 0]                   # class 0 = benign
        kind = int(np.bincount(att).argmax()) if len(att) else 0
        i = dealt.get(kind, 0); dealt[kind] = i + 1
        parts[SPLIT_PATTERN[i % len(SPLIT_PATTERN)]].append((lo, hi))
    out = []
    for k in "tve":
        segs = parts[k] or [(0, 0)]
        idx = np.concatenate([np.arange(a, b) for a, b in segs])
        cuts = np.cumsum([0] + [b - a for a, b in segs[:-1]])
        out.append(Block(X[idx], y[idx], cuts))
    return tuple(out)


def build_stream(kind, paths, n_tasks=None, nrows=None, pqc_schedule=None, label_col=None, time_col=None, seed=0,
                 period=None, seg_rows=500, min_task_rows=20000):
    """Returns (tasks, feature_names, class_names); tasks = list of dict(train, val, test, name).

    Cached on disk (env PQC_CACHE, default ~/.cache/pqc_safe_cl) so a grid of hundreds of runs
    parses each CSV once; the cache key covers the files' paths, sizes and mtimes and all options.
    """
    key = repr((kind, [(os.path.abspath(p), os.path.getsize(p), os.path.getmtime(p)) for p in paths],
                n_tasks, nrows, list(pqc_schedule or []), label_col, time_col, period, seg_rows, min_task_rows,
                COARSE, _RULES, LABEL_NAMES, sorted(NON_FEATURES), SPLIT_PATTERN, 4))
    cdir = os.path.expanduser(os.environ.get("PQC_CACHE", "~/.cache/pqc_safe_cl"))
    cfile = os.path.join(cdir, hashlib.sha1(key.encode()).hexdigest() + ".pkl")
    if os.path.exists(cfile):
        with open(cfile, "rb") as f:
            return pickle.load(f)
    out = _build_stream(kind, paths, n_tasks, nrows, pqc_schedule, label_col, time_col, period, seg_rows, min_task_rows)
    os.makedirs(cdir, exist_ok=True)
    tmp = f"{cfile}.{os.getpid()}.tmp"
    with open(tmp, "wb") as f:
        pickle.dump(out, f, protocol=4)
    os.replace(tmp, cfile)              # atomic: concurrent runs never read a half-written cache
    return out


def _periods(t, period, min_rows):
    """Contiguous task boundaries at calendar periods ('D' day, 'h' hour, 'M' month, ...). A period
    with fewer than min_rows flows is merged into the task before it (or the next, if it is first)."""
    key = pd.Series(t).dt.to_period(period).astype(str).values
    change = np.flatnonzero(key[1:] != key[:-1]) + 1
    bounds = [0, *change.tolist(), len(key)]
    groups = [[bounds[i], bounds[i + 1], key[bounds[i]]] for i in range(len(bounds) - 1)]
    merged = []
    for g in groups:
        if merged and (g[1] - g[0] < min_rows or merged[-1][1] - merged[-1][0] < min_rows):
            merged[-1][1] = g[1]
            merged[-1][2] = merged[-1][2].split("..")[0] + ".." + g[2]
        else:
            merged.append(g)
    return [(a, b, name) for a, b, name in merged]


def _build_stream(kind, paths, n_tasks, nrows, pqc_schedule, label_col, time_col, period=None, seg_rows=500,
                  min_task_rows=20000):
    loaded = [load_csv(p, label_col, nrows, time_col) for p in paths]
    cols = common_columns([l[0] for l in loaded]) if len(loaded) > 1 else list(loaded[0][0].columns)
    cls_idx = {c: i for i, c in enumerate(COARSE)}
    raw = []
    if kind == "cross_dataset":
        for p, (f, y, _, _) in zip(paths, loaded):
            raw.append((str(p).split("/")[-1], f[cols].values, np.array([cls_idx[v] for v in y])))
    elif kind == "temporal":
        f, y, _, t = loaded[0]
        X, Y = f[cols].values, np.array([cls_idx[v] for v in y])
        if period:
            if t is None:
                raise ValueError("--period needs --time_col")
            for a, b, name in _periods(t, period, min_task_rows):
                raw.append((name, X[a:b], Y[a:b]))
        else:                                   # equal-count periods, in time order (or file order)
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
        tr, va, te = _split(X, Y, seg_rows)
        tasks.append(dict(name=name, train=tr, val=va, test=te,
                          counts={k: dict(zip(*[a.tolist() for a in np.unique(b.y, return_counts=True)]))
                                  for k, b in (("train", tr), ("val", va), ("test", te))}))
    mu = tasks[0]["train"].X.mean(0); sd = tasks[0]["train"].X.std(0) + 1e-6
    for t in tasks:
        for k in ("train", "val", "test"):
            t[k].X = np.clip((t[k].X - mu) / sd, -10, 10).astype(np.float32)
    return tasks, cols, COARSE

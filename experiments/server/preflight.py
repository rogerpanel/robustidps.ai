"""
Inspect the downloaded CSVs before any GPU time is spent; writes preflight_report.json.

  python -I experiments/server/preflight.py ~/pqc/data/*.csv --out preflight_report.json

Reports per file: size, rows, columns, the label column it would use, raw label counts
(whole file, streamed), how labels map onto the coarse 9-class taxonomy, timestamp-like
columns, and non-numeric feature columns. Across files: which feature names are shared
after normalisation (this decides whether the cross-dataset stream is possible as-is).
"""
import argparse, json, os, sys
from collections import Counter

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from pqc_safe_cl.data import coarse_label, norm, NON_FEATURES  # noqa: E402

LABEL_CANDS = ("Label", "label", "attack_cat", "type", "class")


def time_order(head):
    """For columns that look like timestamps: parse rate, fraction of rows in non-decreasing order, range."""
    out = {}
    for c in head.columns:
        lc = c.lower()
        if not any(k in lc for k in ("time", "stamp", "date")) and lc not in ("ts", "stime", "ltime", "frame.time"):
            continue
        col = head[c]
        num = pd.to_numeric(col, errors="coerce")
        if num.notna().mean() > 0.9 and num.min() > 9e8:                     # unix epoch seconds or ms
            t = pd.to_datetime(num, unit="ms" if num.median() > 1e11 else "s", errors="coerce")
        elif num.notna().mean() > 0.9:
            continue                                                         # a duration/count, not a clock
        else:
            t = pd.to_datetime(col, errors="coerce", format="mixed")
        ok = t.notna().mean()
        if ok < 0.9:
            continue
        d = t.dropna()
        out[c] = dict(parse_rate=round(float(ok), 3), sorted_fraction=round(float((d.diff().dropna() >= pd.Timedelta(0)).mean()), 3),
                      start=str(d.min()), end=str(d.max()))
    return out


def inspect(path, sample_rows):
    head = pd.read_csv(path, nrows=sample_rows, low_memory=False)
    head.columns = [c.strip() for c in head.columns]
    label_col = next((c for c in LABEL_CANDS if c in head.columns), None)
    if label_col and head[label_col].nunique() <= 2:           # same rule as data.load_csv
        label_col = next((c for c in ("type", "attack_cat", "Attack", "attack_type")
                          if c in head.columns and c != label_col and head[c].nunique() > 2), label_col)
    rep = dict(path=path, size_mb=round(os.path.getsize(path) / 2**20, 1), n_columns=len(head.columns),
               columns=list(head.columns), label_col=label_col)
    counts, rows = Counter(), 0
    if label_col:
        for chunk in pd.read_csv(path, usecols=lambda c: c.strip() == label_col, chunksize=500_000, low_memory=False):
            chunk.columns = [c.strip() for c in chunk.columns]
            counts.update(chunk[label_col].astype(str).str.strip().values)
            rows += len(chunk)
    else:
        rows = sum(1 for _ in open(path, "rb")) - 1
    rep["rows"] = rows
    rep["raw_labels"] = dict(counts.most_common(80))
    coarse = Counter()
    for lab, c in counts.items():
        coarse[coarse_label(lab)] += c
    rep["coarse_labels"] = dict(coarse)
    rep["unmapped_to_other"] = sorted([l for l in counts if coarse_label(l) == "other"])[:80]
    rep["time_like_columns"] = [c for c in head.columns if any(k in c.lower() for k in ("time", "date", "stamp", "ts"))]
    feats = [c for c in head.columns if norm(c) not in {norm(n) for n in NON_FEATURES} and c != label_col]
    num = head[feats].apply(pd.to_numeric, errors="coerce")
    rep["non_numeric_features"] = [c for c in feats if num[c].isna().mean() > 0.5]
    rep["normalised_features"] = sorted({norm(c) for c in feats} - {norm(c) for c in rep["non_numeric_features"]})
    rep["time_order"] = time_order(head)
    rep["group_columns"] = {c: int(head[c].nunique()) for c in head.columns
                            if any(k in c.lower().replace(" ", "_") for k in ("src_ip", "source_ip", "ip.src", "src_host", "flow_id", "flow id", "srcip"))}
    rep["list_like_columns"] = [c for c in head.columns if head[c].dtype == object
                                and head[c].astype(str).str.match(r"^\s*[\[\(].*[,;].*[\]\)]\s*$").mean() > 0.5]
    rep["row_order_label_runs"] = int((head[label_col] != head[label_col].shift()).sum()) if label_col else None
    return rep


def main():
    a = argparse.ArgumentParser()
    a.add_argument("csv", nargs="+")
    a.add_argument("--sample_rows", type=int, default=50_000)
    a.add_argument("--out", default="preflight_report.json")
    args = a.parse_args()
    reps = []
    for p in args.csv:
        print(f"inspecting {p} ...", flush=True)
        reps.append(inspect(p, args.sample_rows))
    shared = set(reps[0]["normalised_features"])
    for r in reps[1:]:
        shared &= set(r["normalised_features"])
    out = dict(files=reps, shared_features=sorted(shared), n_shared=len(shared))
    json.dump(out, open(args.out, "w"), indent=1)
    for r in reps:
        print(f"{os.path.basename(r['path'])}: {r['rows']:,} rows, {r['n_columns']} cols, label={r['label_col']}, "
              f"coarse={r['coarse_labels']}")
    print(f"shared feature names across files: {len(shared)}  -> {args.out}")


if __name__ == "__main__":
    main()

"""
Inspect the downloaded CSVs before any GPU time is spent; writes preflight_report.json.

  python -I experiments/server/preflight.py ~/pqc/data/*.csv --out preflight_report.json

Reports per file: size, rows, columns, the label column it would use, raw label counts
(whole file, streamed), how labels map onto the coarse 9-class taxonomy, timestamp-like
columns, and non-numeric feature columns. Across files: which feature names are shared
after normalisation (this decides whether the cross-dataset stream is possible as-is).
"""
import argparse, glob, json, os, sys
from collections import Counter

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from pqc_safe_cl.data import coarse_label, norm, NON_FEATURES, pick_label_col, label_names_for, parse_time  # noqa: E402


def time_order(head):
    """For columns that look like timestamps: parse rate, fraction of rows in non-decreasing order, range."""
    out = {}
    for c in head.columns:
        lc = c.lower()
        if not any(k in lc for k in ("time", "stamp", "date")) and lc not in ("ts", "stime", "ltime", "frame.time"):
            continue
        col = head[c]
        num = pd.to_numeric(col, errors="coerce")
        if num.notna().mean() > 0.9 and not num.min() > 9e8:
            continue                                                         # a duration/count, not a clock
        t = parse_time(col)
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
    label_col = pick_label_col(head.columns, lambda c: head[c].nunique())     # same rule as data.load_csv
    names = label_names_for(path) or {}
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
    rep["raw_labels"] = {names.get(k, k): v for k, v in counts.most_common(80)}
    coarse = Counter()
    for lab, c in counts.items():
        coarse[coarse_label(names.get(lab, lab))] += c
    rep["coarse_labels"] = dict(coarse)
    rep["unmapped_to_other"] = sorted([names.get(l, l) for l in counts if coarse_label(names.get(l, l)) == "other"])[:80]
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
    if rep["time_order"] and label_col:
        rep["time_profile"] = time_profile(path, max(rep["time_order"], key=lambda c: rep["time_order"][c]["parse_rate"]),
                                           label_col, names, list(rep["group_columns"])[:1])
    return rep


def time_profile(path, tcol, label_col, names, group_cols, k=5):
    """Whole file: is it in time order, which labels fall in which month, and in k equal-count periods after
    sorting by time (this is exactly how the 'temporal' stream cuts tasks)."""
    want = {tcol, label_col, *group_cols}
    df = pd.read_csv(path, usecols=lambda c: c.strip() in want, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    t = parse_time(df[tcol])
    lab = df[label_col].astype(str).str.strip().map(lambda v: names.get(v, v))
    ok = t.notna()
    out = dict(column=tcol, parse_rate=round(float(ok.mean()), 4),
               file_sorted_fraction=round(float((t[ok].diff().dropna() >= pd.Timedelta(0)).mean()), 4),
               start=str(t.min()), end=str(t.max()))
    t, lab = t[ok], lab[ok]
    out["by_month"] = {str(m): dict(Counter(v)) for m, v in lab.groupby(t.dt.to_period("M")).agg(list).items()}
    order = np.argsort(t.values, kind="stable")
    out["equal_count_periods"] = []
    for chunk in np.array_split(order, k):
        tt = t.values[chunk]
        out["equal_count_periods"].append(dict(start=str(tt.min()), end=str(tt.max()), labels=dict(Counter(lab.values[chunk]))))
    if group_cols:
        g = df.loc[ok, group_cols[0]]
        sizes = g.value_counts()
        out["group"] = dict(column=group_cols[0], n_groups=int(len(sizes)), top5_share=round(float(sizes.head(5).sum() / len(g)), 4),
                            groups_with_16plus_flows=int((sizes >= 16).sum()),
                            attack_rows_in_groups_16plus=int(lab[g.isin(sizes[sizes >= 16].index)].ne(lab.mode()[0]).sum()))
    return out


def main():
    a = argparse.ArgumentParser()
    a.add_argument("csv", nargs="+")
    a.add_argument("--sample_rows", type=int, default=50_000)
    a.add_argument("--out", default="preflight_report.json")
    args = a.parse_args()
    paths = []
    for p in args.csv:                        # a directory means every CSV below it
        paths += sorted(glob.glob(os.path.join(p, "**", "*.csv"), recursive=True)) if os.path.isdir(p) else [p]
    reps = []
    for p in paths:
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

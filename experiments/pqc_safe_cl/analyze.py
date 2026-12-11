"""
Aggregate run JSONs into paper-ready tables with honest statistics.

  python -m pqc_safe_cl.analyze results/e2 --metric f1

Protocol (what reviewers will check):
  * lambda is chosen PER METHOD on the validation matrix (val AA), then reported on test;
  * mean and 95% bootstrap CI over seeds; paired comparisons vs the diag baseline with
    a two-sided paired permutation test and Holm correction across comparisons;
  * the full AA-BWT frontier over lambda is written out for the frontier figure.
"""
import argparse, glob, json, os
from collections import defaultdict
import numpy as np


def boot_ci(x, n=10000, rng=np.random.default_rng(0)):
    x = np.asarray(x)
    m = rng.choice(x, (n, len(x))).mean(1)
    return float(np.percentile(m, 2.5)), float(np.percentile(m, 97.5))


def perm_test(a, b, n=20000, rng=np.random.default_rng(1)):
    d = np.asarray(a) - np.asarray(b)
    obs = abs(d.mean())
    signs = rng.choice([-1, 1], (n, len(d)))
    return float(((np.abs((signs * d).mean(1)) >= obs).sum() + 1) / (n + 1))


def holm(ps):
    order = np.argsort(ps); out = np.empty(len(ps)); run = 0
    for r, i in enumerate(order):
        run = max(run, min(1, (len(ps) - r) * ps[i])); out[i] = run
    return out


def main():
    a = argparse.ArgumentParser()
    a.add_argument("folder")
    a.add_argument("--metric", default="f1", choices=["f1", "acc", "bf1"])
    args = a.parse_args()
    runs = [json.load(open(f)) for f in glob.glob(os.path.join(args.folder, "*.json"))
            if not os.path.basename(f).startswith("summary_")]
    by = defaultdict(lambda: defaultdict(dict))           # (arch,method) -> lam -> seed -> run
    for r in runs:
        A = r["args"]
        by[(A["arch"], A["method"], A["fisher_type"])][A["lam"]][A["seed"]] = r
    tv, tt = f"{args.metric}_val", f"{args.metric}_test"
    rows, frontier, chosen = [], [], {}
    for key, lams in sorted(by.items()):
        best = max(lams, key=lambda l: np.mean([s["summary"][tv]["AA"] for s in lams[l].values()]))
        chosen[key] = best
        for lam, seeds in sorted(lams.items()):
            AA = [s["summary"][tt]["AA"] for s in seeds.values()]
            BWT = [s["summary"][tt]["BWT"] for s in seeds.values()]
            frontier.append(dict(arch=key[0], method=key[1], fisher=key[2], lam=lam,
                                 AA=float(np.mean(AA)), BWT=float(np.mean(BWT)), n=len(AA)))
        seeds = lams[best]
        AA = [s["summary"][tt]["AA"] for s in seeds.values()]
        BWT = [s["summary"][tt]["BWT"] for s in seeds.values()]
        rows.append(dict(arch=key[0], method=key[1], fisher=key[2], lam=best, n=len(AA),
                         AA=float(np.mean(AA)), AA_ci=boot_ci(AA), BWT=float(np.mean(BWT)), BWT_ci=boot_ci(BWT),
                         seeds={s: (v["summary"][tt]["AA"], v["summary"][tt]["BWT"]) for s, v in seeds.items()},
                         fisher_s=float(np.mean([sum(p["fisher_seconds"] for p in v["per_task"]) for v in seeds.values()]))))
    # paired tests vs diag (same arch, same fisher type), on matching seeds
    comps = []
    for r in rows:
        if r["method"] in ("diag",):
            continue
        base = next((b for b in rows if b["arch"] == r["arch"] and b["method"] == "diag" and b["fisher"] == r["fisher"]), None)
        if base is None:
            continue
        common = sorted(set(r["seeds"]) & set(base["seeds"]))
        if len(common) < 3:
            continue
        for i, name in enumerate(("AA", "BWT")):
            p = perm_test([r["seeds"][s][i] for s in common], [base["seeds"][s][i] for s in common])
            comps.append((r, name, float(np.mean([r["seeds"][s][i] - base["seeds"][s][i] for s in common])), p))
    adj = holm(np.array([c[3] for c in comps])) if comps else []
    print(f"\n== {args.metric.upper()} — lambda chosen on validation; mean [95% bootstrap CI] over seeds ==")
    print(f"{'arch':12s}{'method':11s}{'fisher':10s}{'lam':>8s}{'n':>4s}  {'AA':>22s}  {'BWT':>24s}  fisher_s")
    for r in rows:
        print(f"{r['arch']:12s}{r['method']:11s}{r['fisher']:10s}{r['lam']:>8g}{r['n']:>4d}  "
              f"{r['AA']:.4f} [{r['AA_ci'][0]:.4f},{r['AA_ci'][1]:.4f}]  "
              f"{r['BWT']:+.4f} [{r['BWT_ci'][0]:+.4f},{r['BWT_ci'][1]:+.4f}]  {r['fisher_s']:.1f}")
    if comps:
        print("\n== paired vs diag (permutation test, Holm-adjusted) ==")
        for (r, name, dlt, p), pa in zip(comps, adj):
            print(f"{r['arch']:12s}{r['method']:11s}{name:4s} delta={dlt:+.4f}  p={p:.4f}  p_holm={pa:.4f}")
    json.dump(dict(rows=rows, frontier=frontier), open(os.path.join(args.folder, f"summary_{args.metric}.json"), "w"), indent=1)


if __name__ == "__main__":
    main()

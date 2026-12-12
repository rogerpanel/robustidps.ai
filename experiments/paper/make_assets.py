"""
Figures and headline numbers for both papers, from the result JSONs.

  python paper/make_assets.py --ids <folder with the IDS2018 run JSONs> --pqc <folder with pqc*.json> --out paper/out

Writes fig_*.pdf and numbers.json (every number quoted in the papers' tables).
"""
import argparse, glob, json, os
from collections import defaultdict
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

C = ["#257de0", "#f47230", "#00b894", "#f2a600"]          # fixed categorical order (validated, colour-blind safe)
INK, MUTED, GRID = "#1f1f1f", "#6b6b6b", "#e4e4e4"
plt.rcParams.update({"font.size": 8, "axes.edgecolor": MUTED, "axes.labelcolor": INK, "xtick.color": MUTED,
                     "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
                     "legend.frameon": False, "pdf.fonttype": 42, "font.family": "DejaVu Sans"})
MARK = ["o", "s", "^", "D"]


def load_ids(root):
    runs = {}
    for f in glob.glob(os.path.join(root, "**", "*.json"), recursive=True):
        if os.sep + "smoke" + os.sep in f or "_tasks" in f or "preflight" in f:
            continue
        try:
            r = json.load(open(f))
        except Exception:
            continue
        if "args" not in r:
            continue
        a = r["args"]
        rep = 0 if a["method"] in ("ft", "lora") else a["replay"]
        key = (a["arch"], a["method"], float(a["lam"]) if a["method"] in ("diag", "chblock", "layerblock", "lowrank") else 0.0,
               a["fisher_type"], rep, bool(a.get("conformal")), bool(a.get("diagnose")),
               a.get("lora_rank") if a["method"] == "lora" else 0)
        runs.setdefault(key, {})[a["seed"]] = r           # one run per seed
    return runs


def get(runs, arch, method, lam=0.0, fisher="true", replay=5000, cp=False, dg=False, rank=0):
    d = runs.get((arch, method, float(lam), fisher, replay, cp, dg, rank), {})
    return [d[s] for s in sorted(d)]


def ci(v, n=10000, seed=0):
    v = np.asarray(v, float)
    b = np.random.default_rng(seed).choice(v, (n, len(v))).mean(1)
    return float(v.mean()), float(np.quantile(b, 0.025)), float(np.quantile(b, 0.975))


def curve(rs, m="acc_test"):
    """After each day t: mean metric over the days seen so far."""
    M = np.array([[np.nanmean(np.array(r["R"][m])[t, :t + 1]) for t in range(len(r["tasks"]))] for r in rs])
    return M.mean(0), M.std(0, ddof=1) if len(M) > 1 else 0 * M.mean(0)


def save(fig, out, name):
    fig.savefig(os.path.join(out, name), bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--ids", required=True); a.add_argument("--pqc", required=True); a.add_argument("--out", required=True)
    args = a.parse_args()
    os.makedirs(args.out, exist_ok=True)
    R, N = load_ids(args.ids), {}

    # ---------------- J1: accuracy on the days seen so far, with replay (selective SSM)
    sel = [("Fine-tuning", get(R, "mamba", "ft", replay=0)), ("Replay", get(R, "mamba", "replay")),
           ("Per-layer Fisher + replay", get(R, "mamba", "layerblock", 10)), ("Joint training", get(R, "mamba", "joint"))]
    days = [d[5:] for d in sel[0][1][0]["tasks"]]
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    for i, (name, rs) in enumerate(sel):
        mu, sd = curve(rs)
        ax.plot(range(len(mu)), mu, color=C[i], lw=1.6, marker=MARK[i], ms=3.5, label=f"{name}")
        ax.fill_between(range(len(mu)), mu - sd, mu + sd, color=C[i], alpha=0.15, lw=0)
        N[f"J1/{name}"] = dict(n=len(rs), final=float(mu[-1]))
    ax.set_xticks(range(len(days))); ax.set_xticklabels(days, rotation=45, ha="right")
    ax.set_xlabel("Capture day just learnt (2018)"); ax.set_ylabel("Accuracy on all days seen so far")
    ax.legend(loc="lower left", fontsize=7)
    save(fig, args.out, "fig_j_retention.pdf")

    # ---------------- J2: replay-free, architecture x regulariser
    best = {"mamba": (1e5, 1e4), "s4d": None, "gru": None, "lstm": None, "transformer": None}
    archs = [("mamba", "Selective SSM"), ("s4d", "S4D"), ("gru", "GRU"), ("lstm", "LSTM"), ("transformer", "Transformer")]
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    for j, (arch, label) in enumerate(archs):
        cells = [("Fine-tuning", get(R, arch, "ft", replay=0))]
        for meth, mname in (("diag", "Diagonal Fisher"), ("layerblock", "Per-layer Fisher")):
            cands = [(k[2], [v[s] for s in sorted(v)]) for k, v in R.items()
                     if k[0] == arch and k[1] == meth and k[3] == "true" and k[4] == 0 and not k[5] and not k[6]]
            # lambda with the most seeds (the one carried to 10 seeds), ties -> best validation accuracy
            cands.sort(key=lambda c: (len(c[1]), np.mean([r["summary"]["acc_val"]["AA"] for r in c[1]])), reverse=True)
            cells.append((mname, cands[0][1])); N[f"J2/{arch}/{mname}/lam"] = cands[0][0]
        for i, (mname, rs) in enumerate(cells):
            m, lo, hi = ci([r["summary"]["acc_test"]["AA"] for r in rs])
            x = j + (i - 1) * 0.24
            ax.errorbar(x, m, yerr=[[m - lo], [hi - m]], color=C[i], marker=MARK[i], ms=4.5, lw=1.2, capsize=2,
                        label=mname if j == 0 else None)
            N[f"J2/{arch}/{mname}"] = dict(mean=m, lo=lo, hi=hi, n=len(rs),
                                           bf1=float(np.mean([r["summary"]["bf1_test"]["AA"] for r in rs])),
                                           bwt=float(np.mean([r["summary"]["acc_test"]["BWT"] for r in rs])))
    ax.set_xticks(range(len(archs))); ax.set_xticklabels([l for _, l in archs], rotation=20, ha="right")
    ax.set_ylabel("Accuracy after the last day"); ax.legend(fontsize=7, loc="upper left", ncol=1)
    ax.set_ylim(0.72, 0.92)
    save(fig, args.out, "fig_j_archs.pdf")

    # ---------------- J3 (table numbers): per-class recall after the last day
    for name, rs in sel + [("Diagonal Fisher, no replay", get(R, "mamba", "diag", 1e5, replay=0)),
                           ("Per-layer Fisher, no replay", get(R, "mamba", "layerblock", 1e4, replay=0))]:
        cl = sorted({c for r in rs for c in r["final_recall"]})
        N[f"J3/{name}"] = {c: float(np.mean([r["final_recall"].get(c, np.nan) for r in rs])) for c in cl}

    # ---------------- conformal runs (every detector trained with --conformal)
    cps = {k: [v[s] for s in sorted(v)] for k, v in R.items() if k[5]}
    def cp_series(rs, where, rule, field="far"):
        out = []
        for r in rs:
            out.append([p["conformal"][where][rule][field] if where in p.get("conformal", {}) else np.nan for p in r["per_task"]])
        return np.array(out, float)
    trans = [f"{a[5:]}→{b[5:]}" for a, b in zip(sel[0][1][0]["tasks"][:-1], sel[0][1][0]["tasks"][1:])]
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    for i, (rule, label) in enumerate((("last_split_a0.05", "Fixed threshold (split conformal)"),
                                       ("last_aci_a0.05", "Adaptive threshold (ACI)"))):
        M = np.array([np.nanmean(cp_series(rs, "next_day", rule), 0)[:-1] for rs in cps.values()])   # detectors x transitions
        mu = M.mean(0)
        ax.plot(range(len(mu)), mu, color=C[i], lw=1.6, marker=MARK[i], ms=3.5, label=label)
        ax.fill_between(range(len(mu)), M.min(0), M.max(0), color=C[i], alpha=0.15, lw=0)
        N[f"C1/{rule}"] = dict(by_transition=dict(zip(trans, mu.tolist())), mean_range=[float(M.mean(1).min()), float(M.mean(1).max())],
                               worst_range=[float(M.max(1).min()), float(M.max(1).max())], detectors=len(M))
    ax.axhline(0.05, color=MUTED, lw=0.8, ls="--", label="Target (5%)"); ax.set_ylim(-0.03, 1.3); ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_xticks(range(len(trans))); ax.set_xticklabels(trans, rotation=45, ha="right", fontsize=6.5)
    ax.set_ylabel("False-alarm rate on the next day"); ax.set_xlabel("Calibrated on day → deployed on day")
    ax.legend(fontsize=7, loc="upper right")
    save(fig, args.out, "fig_c_far.pdf")
    for k, rs in cps.items():
        name = "/".join(str(v) for v in (k[0], k[1], k[2], k[4], k[7]))
        auroc = np.array([[p["conformal"].get("next_day", {}).get("auroc", np.nan) for p in r["per_task"]] for r in rs], float)
        N[f"C1/detector/{name}"] = dict(
            n=len(rs), acc=float(np.mean([r["summary"]["acc_test"]["AA"] for r in rs])),
            next_auroc=float(np.nanmean(auroc)),
            same_split05=float(np.nanmean(cp_series(rs, "same_day", "last_split_a0.05"))),
            next_split05=float(np.nanmean(cp_series(rs, "next_day", "last_split_a0.05"))),
            next_aci05=float(np.nanmean(cp_series(rs, "next_day", "last_aci_a0.05"))),
            next_split01=float(np.nanmean(cp_series(rs, "next_day", "last_split_a0.01"))),
            next_aci01=float(np.nanmean(cp_series(rs, "next_day", "last_aci_a0.01"))),
            det_split05=float(np.nanmean(cp_series(rs, "next_day", "last_split_a0.05", "det"))),
            det_aci05=float(np.nanmean(cp_series(rs, "next_day", "last_aci_a0.05", "det"))),
            same_det_split05=float(np.nanmean(cp_series(rs, "same_day", "last_split_a0.05", "det"))))

    # ---------------- PQC
    P = defaultdict(list)
    for f in sorted(glob.glob(os.path.join(args.pqc, "pqc[AB]_*.json"))):
        r = json.load(open(f)); P[(os.path.basename(f)[3], r["arch"])].append(r)
    names = {"mamba": "Selective SSM", "lstm": "LSTM", "gru": "GRU", "transformer": "Transformer"}
    qs = sorted({x["q"] for x in P[("B", "mamba")][0]["by_day"]})
    dayavg = lambda r, q, f: float(np.mean([f(x) for x in r["by_day"] if x["q"] == q]))
    daywst = lambda r, q, f, fn: float(fn([f(x) for x in r["by_day"] if x["q"] == q]))
    fig, axs = plt.subplots(1, 3, figsize=(7.0, 2.2))
    for i, arch in enumerate(names):
        rs = P[("B", arch)]
        acc = [np.mean([dayavg(r, q, lambda x: x["acc"]) for r in rs]) for q in qs]
        axs[0].plot([100 * q for q in qs], acc, color=C[i], lw=1.6, marker=MARK[i], ms=3.5, label=names[arch])
        N[f"B/{arch}"] = dict(
            n=len(rs), week1=float(np.mean([r["week1_test_acc"] for r in rs])),
            **{f"q{q:g}": dict(acc=float(np.mean([dayavg(r, q, lambda x: x["acc"]) for r in rs])),
                               acc_sd=float(np.std([dayavg(r, q, lambda x: x["acc"]) for r in rs], ddof=1)),
                               **{f"{k}_a{al}": float(np.mean([dayavg(r, q, lambda x: x[f"sets_a{al}"][k]) for r in rs]))
                                  for k in ("split_cov", "aci_cov", "split_size", "aci_size") for al in ("0.05", "0.1")},
                               split_cov_worst=float(np.mean([daywst(r, q, lambda x: x["sets_a0.1"]["split_cov"], min) for r in rs])),
                               aci_cov_worst=float(np.mean([daywst(r, q, lambda x: x["sets_a0.1"]["aci_cov"], min) for r in rs])),
                               **{f"unk_{k}_a{al}": float(np.mean([dayavg(r, q, lambda x: x[f"unknown_alarm_a{al}"][k]) for r in rs]))
                                  for k in ("split", "aci") for al in ("0.05", "0.1")}) for q in qs},
            update={m: {k: [float(np.mean([r["update_on_first_pqc_day"][m][k] for r in rs])),
                            float(np.std([r["update_on_first_pqc_day"][m][k] for r in rs], ddof=1))]
                        for k in ("week1_classical", "later_classical", "later_pqc")}
                    for m in rs[0]["update_on_first_pqc_day"]})
        ra = P[("A", arch)]
        N[f"A/{arch}"] = dict(n=len(ra),
                              detect={k: [float(np.mean([r["detect_pqc_acc"][k] for r in ra])), float(np.std([r["detect_pqc_acc"][k] for r in ra], ddof=1))]
                                      for k in ra[0]["detect_pqc_acc"]},
                              client={m: {k: [float(np.mean([r["client_type"][m][k] for r in ra])), float(np.std([r["client_type"][m][k] for r in ra], ddof=1))]
                                          for k in ("classical", "pqc")} for m in ra[0]["client_type"]})
    allr = [r for arch in names for r in P[("B", arch)]]
    for i, (k, label) in enumerate((("split", "Fixed threshold"), ("aci", "Adaptive (ACI)"))):
        cov = [np.mean([dayavg(r, q, lambda x: x["sets_a0.1"][f"{k}_cov"]) for r in allr]) for q in qs]
        size = [np.mean([dayavg(r, q, lambda x: x["sets_a0.1"][f"{k}_size"]) for r in allr]) for q in qs]
        axs[1].plot([100 * q for q in qs], cov, color=C[i], lw=1.6, marker=MARK[i], ms=3.5, label=label)
        axs[2].plot([100 * q for q in qs], size, color=C[i], lw=1.6, marker=MARK[i], ms=3.5, label=label)
    axs[1].axhline(0.9, color=MUTED, lw=0.8, ls="--"); axs[1].text(100, 0.915, "target 90%", ha="right", color=MUTED, fontsize=7)
    axs[0].set_ylabel("Accuracy, week 2"); axs[1].set_ylabel("Coverage of prediction sets"); axs[2].set_ylabel("Mean set size (of 21 classes)")
    for ax in axs:
        ax.set_xlabel("Flows with PQC handshake (%)"); ax.set_xticks([0, 25, 50, 100])
    axs[0].legend(fontsize=7); axs[1].legend(fontsize=7, loc="lower left"); axs[2].legend(fontsize=7)
    axs[0].set_ylim(0, 0.8); axs[1].set_ylim(0.4, 1.0); axs[2].set_ylim(0, 21)
    fig.tight_layout(w_pad=1.2)
    save(fig, args.out, "fig_c_pqc.pdf")
    N["pqc_data"] = json.load(open(os.path.join(args.pqc, "pqc_data_summary.json")))
    json.dump(N, open(os.path.join(args.out, "numbers.json"), "w"), indent=1)
    print("wrote", sorted(os.listdir(args.out)))


if __name__ == "__main__":
    main()

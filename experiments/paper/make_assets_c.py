"""Additional figures and numbers for the conference paper (same inputs as make_assets.py)."""
import argparse, glob, json, os, sys
from collections import defaultdict
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from make_assets import load_ids, C, MARK, MUTED, INK, save, plt

C5 = C + ["#ee7fac"]
DET = [  # key -> label, in a fixed order
    (("mamba", "ft", 0.0, "true", 0, True, False, 0), "SSM, fine-tuning"),
    (("mamba", "lora", 0.0, "true", 0, True, False, 4), "SSM, adapters r=4"),
    (("mamba", "lora", 0.0, "true", 0, True, False, 8), "SSM, adapters r=8"),
    (("mamba", "lora", 0.0, "true", 0, True, False, 16), "SSM, adapters r=16"),
    (("lstm", "lora", 0.0, "true", 0, True, False, 8), "LSTM, adapters r=8"),
    (("mamba", "layerblock", 1e4, "true", 0, True, False, 0), "SSM, per-layer Fisher"),
    (("lstm", "diag", 1e5, "true", 0, True, False, 0), "LSTM, diagonal Fisher"),
    (("mamba", "replay", 0.0, "true", 5000, True, False, 0), "SSM, replay"),
    (("mamba", "diag", 1.0, "true", 5000, True, False, 0), "SSM, diag. Fisher + replay"),
    (("mamba", "layerblock", 10.0, "true", 5000, True, False, 0), "SSM, per-layer F. + replay"),
    (("mamba", "joint", 0.0, "true", 5000, True, False, 0), "SSM, joint training"),
]


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--ids", required=True); a.add_argument("--pqc", required=True); a.add_argument("--out", required=True)
    args = a.parse_args()
    os.makedirs(args.out, exist_ok=True)
    R = load_ids(args.ids)
    cps = {k: v for k, v in R.items() if k[5]}
    # replay key: lam differs in stored args for replay/joint/ft/lora (ignored by load_ids -> 0.0)
    N = {}

    def ser(rs, where, rule, field):
        return np.array([[p["conformal"][where][rule][field] if where in p.get("conformal", {}) and rule in p["conformal"][where] else np.nan
                          for p in r["per_task"]] for r in rs], float)

    def top(rs, where, field):
        return np.array([[p["conformal"].get(where, {}).get(field, np.nan) for p in r["per_task"]] for r in rs], float)

    rows = []
    for key, label in DET:
        rs = [cps[key][s] for s in sorted(cps[key])]
        m = lambda w, r, f="far": float(np.nanmean(ser(rs, w, r, f)))
        row = dict(label=label, n=len(rs), acc=float(np.mean([r["summary"]["acc_test"]["AA"] for r in rs])),
                   auroc_same=float(np.nanmean(top(rs, "same_day", "auroc"))), auroc_next=float(np.nanmean(top(rs, "next_day", "auroc"))),
                   same_split=m("same_day", "last_split_a0.05"), next_split=m("next_day", "last_split_a0.05"),
                   next_aci=m("next_day", "last_aci_a0.05"),
                   next_split_seen=m("next_day", "seen_split_a0.05"), next_aci_seen=m("next_day", "seen_aci_a0.05"),
                   same_split_seen=m("same_day", "seen_split_a0.05"),
                   next_split01=m("next_day", "last_split_a0.01"), next_aci01=m("next_day", "last_aci_a0.01"),
                   det_same=m("same_day", "last_split_a0.05", "det"), det_next_split=m("next_day", "last_split_a0.05", "det"),
                   det_next_aci=m("next_day", "last_aci_a0.05", "det"),
                   auroc_by_t=np.nanmean(top(rs, "next_day", "auroc"), 0)[:-1].tolist(),
                   auroc_same_by_t=np.nanmean(top(rs, "same_day", "auroc"), 0).tolist(),
                   split01_by_t=np.nanmean(ser(rs, "next_day", "last_split_a0.01", "far"), 0)[:-1].tolist(),
                   aci01_by_t=np.nanmean(ser(rs, "next_day", "last_aci_a0.01", "far"), 0)[:-1].tolist(),
                   det_aci_by_t=np.nanmean(ser(rs, "next_day", "last_aci_a0.05", "det"), 0)[:-1].tolist())
        rows.append(row)
    N["detectors"] = rows
    tasks = next(iter(cps.values()))[0]["tasks"]
    trans = [f"{a[5:]}→{b[5:]}" for a, b in zip(tasks[:-1], tasks[1:])]
    N["transitions"] = trans

    # ---- Fig: per detector, false alarms and detection (two panels)
    y = np.arange(len(rows))[::-1]
    fig, axs = plt.subplots(1, 2, figsize=(7.0, 3.5), sharey=True)
    ax = axs[0]
    ax.scatter([r["same_split"] for r in rows], y, color=C[2], marker=MARK[2], s=22, label="Fixed, same day", zorder=3)
    ax.scatter([r["next_split"] for r in rows], y, color=C[0], marker=MARK[0], s=22, label="Fixed, next day", zorder=3)
    ax.scatter([r["next_aci"] for r in rows], y, color=C[1], marker=MARK[1], s=22, label="Adaptive, next day", zorder=3)
    ax.axvline(0.05, color=MUTED, lw=0.8, ls="--")
    ax.set_yticks(y); ax.set_yticklabels([r["label"] for r in rows], color=INK)
    ax.set_xlabel("False-alarm rate (target 5%, dashed)"); ax.set_xlim(0, 0.34); ax.legend(fontsize=6.5, loc="lower left", bbox_to_anchor=(0, 1.0), ncol=1)
    ax = axs[1]
    ax.scatter([r["det_same"] for r in rows], y, color=C[2], marker=MARK[2], s=22, label="Fixed, same day (FAR 5%)", zorder=3)
    ax.scatter([r["det_next_split"] for r in rows], y, color=C[0], marker=MARK[0], s=22, label="Fixed, next day (FAR 17–30%)", zorder=3)
    ax.scatter([r["det_next_aci"] for r in rows], y, color=C[1], marker=MARK[1], s=22, label="Adaptive, next day (FAR 5%)", zorder=3)
    ax.set_xlabel("Detection rate on attack windows"); ax.set_xlim(0, 0.85); ax.legend(fontsize=6.5, loc="lower left", bbox_to_anchor=(0, 1.0), ncol=1)
    fig.tight_layout(w_pad=1.0)
    save(fig, args.out, "fig_c_detectors.pdf")

    # ---- Fig: AUROC same day vs next day by transition
    fig, ax = plt.subplots(figsize=(3.4, 2.2))
    A_next = np.array([r["auroc_by_t"] for r in rows]); A_same = np.array([r["auroc_same_by_t"][:-1] for r in rows])
    for i, (M, lab) in enumerate(((A_same, "Day of calibration"), (A_next, "Next day"))):
        ax.plot(range(len(trans)), np.nanmean(M, 0), color=C[i], lw=1.6, marker=MARK[i], ms=3.5, label=lab)
        ax.fill_between(range(len(trans)), np.nanmin(M, 0), np.nanmax(M, 0), color=C[i], alpha=0.15, lw=0)
    ax.axhline(0.5, color=MUTED, lw=0.8, ls="--")
    ax.set_xticks(range(len(trans))); ax.set_xticklabels(trans, rotation=45, ha="right", fontsize=6.5)
    ax.set_ylabel("Attack-vs-benign AUROC"); ax.set_ylim(0, 1.05); ax.legend(fontsize=7, loc="lower left")
    save(fig, args.out, "fig_c_auroc.pdf")
    N["auroc_next_by_t"] = dict(zip(trans, np.nanmean(A_next, 0).tolist()))
    N["auroc_same_by_t"] = dict(zip(trans, np.nanmean(A_same, 0).tolist()))
    N["split01_by_t"] = dict(zip(trans, np.nanmean([r["split01_by_t"] for r in rows], 0).tolist()))
    N["aci01_by_t"] = dict(zip(trans, np.nanmean([r["aci01_by_t"] for r in rows], 0).tolist()))
    N["det_aci_by_t"] = dict(zip(trans, np.nanmean([r["det_aci_by_t"] for r in rows], 0).tolist()))

    # ---- PQC
    D = json.load(open(os.path.join(args.pqc, "pqc_data_summary.json")))
    names = {"210": "Win/B1", "220": "Win/B2", "310": "Lin/B1", "320": "Lin/B2", "410": "Mac/B1", "420": "Mac/B2"}
    fig, axs = plt.subplots(1, 2, figsize=(3.4, 1.9), sharey=False)
    for j, (f, title) in enumerate((("client_bytes", "First client flight"), ("server_bytes", "First server flight"))):
        x = np.arange(len(names))
        axs[j].bar(x - 0.2, [D["ariel"][k][f] for k in names], 0.36, color=C[0], label="Classical")
        axs[j].bar(x + 0.2, [D["ariel"][str(int(k) + 1)][f] for k in names], 0.36, color=C[1], label="PQC")
        axs[j].set_xticks(x); axs[j].set_xticklabels(names.values(), rotation=60, ha="right", fontsize=6)
        axs[j].set_title(title, fontsize=7.5, color=INK); axs[j].grid(axis="x", visible=False)
    axs[0].set_ylabel("Median bytes"); axs[0].set_ylim(0, 3000); axs[0].legend(fontsize=6.5, loc="upper left", ncol=2)
    fig.tight_layout(w_pad=0.6)
    save(fig, args.out, "fig_c_ariel.pdf")

    P = defaultdict(list)
    for f in sorted(glob.glob(os.path.join(args.pqc, "pqc[AB]_*.json"))):
        r = json.load(open(f)); P[(os.path.basename(f)[3], r["arch"])].append(r)
    archs = ["mamba", "lstm", "gru", "transformer"]
    allB = [r for a_ in archs for r in P[("B", a_)]]
    days = allB[0]["days"]; n1 = len(days) // 2
    qs = sorted({x["q"] for x in allB[0]["by_day"]})
    fig, ax = plt.subplots(figsize=(3.4, 2.2))
    for i, q in enumerate(qs):
        v = [np.mean([[x["acc"] for x in r["by_day"] if x["q"] == q and x["day"] == d][0] for r in allB]) for d in days[n1:]]
        ax.plot(range(len(v)), v, color=C[i], lw=1.6, marker=MARK[i], ms=3.5, label=f"{int(100 * q)}% PQC")
        N[f"cesnet_acc_by_day/q{q:g}"] = dict(zip(days[n1:], v))
    w1 = float(np.mean([r["week1_test_acc"] for r in allB]))
    ax.axhline(w1, color=MUTED, lw=0.8, ls="--"); ax.text(6, w1 + 0.015, "week-1 held-out", ha="right", color=MUTED, fontsize=7)
    ax.set_xticks(range(7)); ax.set_xticklabels([f"{d[4:6]}-{d[6:]}" for d in days[n1:]], rotation=45, ha="right")
    ax.set_ylabel("Accuracy (mean of 4 models)"); ax.set_xlabel("Day of week 2 (2021)"); ax.set_ylim(0, 0.85)
    ax.legend(fontsize=6.5, ncol=2, loc="lower left")
    save(fig, args.out, "fig_c_days.pdf")
    N["week1_mean"] = w1

    # update trade-off
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    labs = {"before_update": "No update", "ft": "Fine-tuning", "replay": "Replay", "diag+replay": "Diag. Fisher + replay",
            "layerblock+replay": "Per-layer F. + replay"}
    for i, (m, lab) in enumerate(labs.items()):
        for a_ in archs:
            rs = P[("B", a_)]
            ax.scatter(np.mean([r["update_on_first_pqc_day"][m]["week1_classical"] for r in rs]),
                       np.mean([r["update_on_first_pqc_day"][m]["later_pqc"] for r in rs]),
                       color=C5[i], marker=["o", "s", "^", "D", "v"][i], s=26, label=lab if a_ == archs[0] else None, zorder=3)
    ax.set_xlabel("Accuracy on classical traffic (week 1)"); ax.set_ylabel("Accuracy on PQC traffic (later days)")
    ax.set_xlim(0.15, 0.8); ax.set_ylim(0.1, 0.75); ax.legend(fontsize=6.5, loc="lower left")
    save(fig, args.out, "fig_c_update.pdf")

    # per-model CESNET table numbers at both alphas; A1
    for a_ in archs:
        rs = P[("B", a_)]
        avg = lambda q, f: float(np.mean([np.mean([f(x) for x in r["by_day"] if x["q"] == q]) for r in rs]))
        N[f"B/{a_}"] = {f"q{q:g}": dict(acc=avg(q, lambda x: x["acc"]),
                                        **{f"{k}_{al}": avg(q, lambda x: x[f"sets_a{al}"][k]) for al in ("0.05", "0.1")
                                           for k in ("split_cov", "aci_cov", "split_size", "aci_size")},
                                        **{f"unk_{k}_{al}": avg(q, lambda x: x[f"unknown_alarm_a{al}"][k]) for al in ("0.05", "0.1")
                                           for k in ("split", "aci")}) for q in qs}
        N[f"B/{a_}"]["week1"] = float(np.mean([r["week1_test_acc"] for r in rs]))
        ra = P[("A", a_)]
        N[f"A/{a_}"] = {k: [float(np.mean([r["detect_pqc_acc"][k] for r in ra])), float(np.std([r["detect_pqc_acc"][k] for r in ra], ddof=1))]
                        for k in ra[0]["detect_pqc_acc"]}
    json.dump(N, open(os.path.join(args.out, "numbers_c.json"), "w"), indent=1)
    print("ok")


if __name__ == "__main__":
    main()

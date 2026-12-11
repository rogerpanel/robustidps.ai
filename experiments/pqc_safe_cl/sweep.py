"""
Emit the experiment grid as shell commands (one per line) for GNU parallel / a job queue.

  python -m pqc_safe_cl.sweep --preset e2 --csv data/a.csv data/b.csv data/c.csv --gpus 0 1 > jobs.txt
  parallel -j 4 < jobs.txt          # on the Hetzner box

Presets
  e1   theory diagnostics: arch in {mamba, s4d}, diag-Fisher logging only (--diagnose)
  e2   main CL table: methods x lambda grid x 10 seeds on mamba
  e2a  architecture sweep: {mamba, s4d, gru, lstm, transformer} x {diag, chblock} at
       the lambda chosen in e2, 10 seeds
  e2f  empirical vs true Fisher at chosen lambda
"""
import argparse, itertools, shlex

LAMS = [1, 3, 10, 30, 100, 300, 1000, 3000, 10000]
LAMS_HIGH = [30000, 100000, 300000, 1000000]
LAMS_ARCH = [10000, 100000, 1000000]


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--preset", required=True, choices=["e1", "e2", "e2r", "e2rx", "e2a", "e2f", "e3", "e4"])
    a.add_argument("--csv", nargs="+", required=True)
    a.add_argument("--stream", default="cross_dataset")
    a.add_argument("--seeds", type=int, default=10)
    a.add_argument("--lam", type=float, default=100, help="chosen lambda for e2a/e2f")
    a.add_argument("--gpus", nargs="*", default=["0"])
    a.add_argument("--out", default="results")
    a.add_argument("--extra", default="", help="extra args passed through, e.g. '--nrows 400000'")
    args = a.parse_args()
    base = f"python -m pqc_safe_cl.run_cl --stream {args.stream} --csv {' '.join(map(shlex.quote, args.csv))} {args.extra}"
    jobs = []
    S = range(args.seeds)
    EWC = ["diag", "chblock", "layerblock", "lowrank"]
    R0 = "--replay 0"                      # replay-free regime: no stored traffic
    if args.preset == "e1":
        # Selective (Mamba) vs non-selective (S4D) SSM with Fisher and recurrence diagnostics, both regimes.
        for arch, s in itertools.product(["mamba", "s4d"], S):
            jobs.append(f"{base} --arch {arch} --method diag --lam 10 --diagnose --seed {s} --out {args.out}/e1")
            jobs.append(f"{base} --arch {arch} --method layerblock --lam 10000 {R0} --diagnose --seed {s} --out {args.out}/e1")
    elif args.preset == "e2":
        for s in S:
            for m in ["ft", "replay", "joint"]:
                jobs.append(f"{base} --arch mamba --method {m} --seed {s} --out {args.out}/e2")
            for m, lam in itertools.product(EWC, LAMS):
                jobs.append(f"{base} --arch mamba --method {m} --lam {lam} --seed {s} --out {args.out}/e2")
    elif args.preset == "e2r":      # replay-free: the Fisher penalty is the only protection
        for s in S:
            jobs.append(f"{base} --arch mamba --method ft --seed {s} --out {args.out}/e2r")
            for m, lam in itertools.product(EWC, LAMS):
                jobs.append(f"{base} --arch mamba --method {m} --lam {lam} {R0} --seed {s} --out {args.out}/e2r")
    elif args.preset == "e2rx":     # e2r chose the largest lambda in the grid, so the grid is extended upward
        for s, m, lam in itertools.product(S, EWC, LAMS_HIGH):
            jobs.append(f"{base} --arch mamba --method {m} --lam {lam} {R0} --seed {s} --out {args.out}/e2r")
    elif args.preset == "e2a":      # other architectures, replay-free; lambda chosen per architecture on validation
        for s, arch in itertools.product(S, ["s4d", "gru", "lstm", "transformer"]):
            jobs.append(f"{base} --arch {arch} --method ft --seed {s} --out {args.out}/e2a")
            for m, lam in itertools.product(["diag", "layerblock"], LAMS_ARCH):
                jobs.append(f"{base} --arch {arch} --method {m} --lam {lam} {R0} --seed {s} --out {args.out}/e2a")
    elif args.preset == "e2f":      # empirical Fisher (data labels) vs the true Fisher runs already in e2r
        for s, m, lam in itertools.product(S, ["diag", "layerblock"], LAMS_ARCH):
            jobs.append(f"{base} --arch mamba --method {m} --lam {lam} --fisher_type empirical {R0} --seed {s} --out {args.out}/e2r")
    elif args.preset == "e3":
        # Confirmation on NEW seeds 5-9 with lambda fixed to the value chosen on seeds 0-4, so the test on
        # the new seeds is free of selection bias. Files go next to the earlier ones (same folders).
        NEW = range(5, 10)
        cfg = [  # (arch, method, lam, replay-free?, folder)
            ("mamba", "ft", None, False, "e2"), ("mamba", "replay", None, False, "e2"), ("mamba", "joint", None, False, "e2"),
            ("mamba", "diag", 1, False, "e2"), ("mamba", "layerblock", 10, False, "e2"),
            ("mamba", "diag", 100000, True, "e2r"), ("mamba", "layerblock", 10000, True, "e2r"),
            ("mamba", "lowrank", 3000, True, "e2r"),
            ("lstm", "ft", None, False, "e2a"), ("lstm", "diag", 100000, True, "e2a"), ("lstm", "layerblock", 10000, True, "e2a"),
            ("gru", "diag", 10000, True, "e2a"), ("gru", "layerblock", 10000, True, "e2a"),
            ("s4d", "diag", 100000, True, "e2a"), ("s4d", "layerblock", 10000, True, "e2a"),
        ]
        for s, (arch, m, lam, r0, folder) in itertools.product(NEW, cfg):
            jobs.append(f"{base} --arch {arch} --method {m}" + (f" --lam {lam}" if lam else "") + (f" {R0}" if r0 else "")
                        + f" --seed {s} --out {args.out}/{folder}")
    elif args.preset == "e4":
        # (a) conformal false-alarm control on top of the main detectors; (b) low-rank adapters, replay-free.
        cfg = [("mamba", "ft", ""), ("mamba", "replay", ""), ("mamba", "joint", ""),
               ("mamba", "diag", "--lam 1"), ("mamba", "layerblock", "--lam 10"),
               ("mamba", "layerblock", f"--lam 10000 {R0}"), ("lstm", "diag", f"--lam 100000 {R0}"),
               ("mamba", "lora", "--lora_rank 4"), ("mamba", "lora", "--lora_rank 8"),
               ("mamba", "lora", "--lora_rank 16"), ("lstm", "lora", "--lora_rank 8")]
        for s, (arch, m, extra) in itertools.product(S, cfg):
            jobs.append(f"{base} --arch {arch} --method {m} {extra} --conformal --seed {s} --out {args.out}/e4")
    for i, j in enumerate(jobs):
        print(f"CUDA_VISIBLE_DEVICES={args.gpus[i % len(args.gpus)]} {j}")


if __name__ == "__main__":
    main()

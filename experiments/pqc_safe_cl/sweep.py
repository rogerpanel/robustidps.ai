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


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--preset", required=True, choices=["e1", "e2", "e2r", "e2a", "e2f"])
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
    if args.preset == "e1":
        for arch, s in itertools.product(["mamba", "s4d"], S):
            jobs.append(f"{base} --arch {arch} --method diag --lam {args.lam} --diagnose --seed {s} --out {args.out}/e1")
    elif args.preset == "e2":
        for s in S:
            for m in ["ft", "replay", "joint"]:
                jobs.append(f"{base} --arch mamba --method {m} --seed {s} --out {args.out}/e2")
            for m, lam in itertools.product(["diag", "chblock", "layerblock", "lowrank"], LAMS):
                jobs.append(f"{base} --arch mamba --method {m} --lam {lam} --seed {s} --out {args.out}/e2")
    elif args.preset == "e2r":      # replay-free: no stored traffic, the Fisher penalty is the only protection
        for s in S:
            jobs.append(f"{base} --arch mamba --method ft --seed {s} --out {args.out}/e2r")
            for m, lam in itertools.product(["diag", "chblock", "layerblock", "lowrank"], LAMS):
                jobs.append(f"{base} --arch mamba --method {m} --lam {lam} --replay 0 --seed {s} --out {args.out}/e2r")
    elif args.preset == "e2a":
        for arch, m, s in itertools.product(["mamba", "s4d", "gru", "lstm", "transformer"], ["diag", "chblock", "layerblock", "lowrank"], S):
            jobs.append(f"{base} --arch {arch} --method {m} --lam {args.lam} --diagnose --seed {s} --out {args.out}/e2a")
    elif args.preset == "e2f":
        for m, ft, s in itertools.product(["diag", "layerblock"], ["true", "empirical"], S):
            jobs.append(f"{base} --arch mamba --method {m} --lam {args.lam} --fisher_type {ft} --seed {s} --out {args.out}/e2f")
    for i, j in enumerate(jobs):
        print(f"CUDA_VISIBLE_DEVICES={args.gpus[i % len(args.gpus)]} {j}")


if __name__ == "__main__":
    main()

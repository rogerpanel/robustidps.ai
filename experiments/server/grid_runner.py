"""
Portable experiment runner for machines without GNU parallel or a persistent shell:
Kaggle notebooks (free GPU, sessions up to ~12 h) and any CPU server.

  python server/grid_runner.py preflight --data_dir /kaggle/input/poisoning-i
  python server/grid_runner.py smoke     --data_dir ...
  python server/grid_runner.py e2        --data_dir ... --budget_hours 11 --done /kaggle/input/prev-results

* Runs from the `experiments/` folder.
* Skips any run whose JSON already exists in --out or in a --done folder, so a grid can be
  spread over several sessions: upload the previous session's results as a Kaggle dataset
  and pass it with --done.
* Stops starting new runs once --budget_hours is used up (runs already started finish),
  then writes results_<stage>_<time>.tar.gz in --out for download.
* GPUs are detected automatically; with none, runs go on CPU with --threads each.
"""
import argparse, glob, json, os, shlex, subprocess, sys, tarfile, threading, time
from concurrent.futures import ThreadPoolExecutor

EXP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CSVS = ["CIC_IoT_M3.csv", "CSE-CIC_2018.csv", "UNSW_TON_IoT.csv"]


def n_gpus():
    try:
        import torch
        return torch.cuda.device_count()
    except Exception:
        return 0


def pack(out, stage):
    tb = os.path.join(out, f"results_{stage}_{time.strftime('%Y%m%d_%H%M')}.tar.gz")
    with tarfile.open(tb, "w:gz") as t:
        for f in glob.glob(os.path.join(out, "**", "*"), recursive=True):
            if (f.endswith((".json", ".log", ".txt")) and "/smoke/syn" not in f
                    and not any(part.startswith(".") for part in os.path.relpath(f, out).split(os.sep))
                    and "kaggle" not in os.path.basename(f).lower()):   # never pack credentials
                t.add(f, arcname=os.path.relpath(f, out))
    print("packed ->", tb, f"({os.path.getsize(tb) / 1024:.0f} KB)")


def main():
    a = argparse.ArgumentParser()
    a.add_argument("stage", choices=["preflight", "smoke", "e1", "e2", "e2r", "e2rx", "e2a", "e2f", "e3", "e4"])
    a.add_argument("--data_dir", required=True)
    a.add_argument("--csvs", nargs="+", default=DEFAULT_CSVS, help="file names inside data_dir, in task order")
    a.add_argument("--stream", default="cross_dataset")
    a.add_argument("--nrows", type=int, default=400000, help="rows read per CSV; 0 = all")
    a.add_argument("--seeds", type=int, default=10)
    a.add_argument("--lam", type=float, default=100)
    a.add_argument("--out", default=os.path.join(EXP, "results"))
    a.add_argument("--done", nargs="*", default=[], help="folders with results from earlier sessions")
    a.add_argument("--workers", type=int, default=None, help="concurrent runs (default: 2 per GPU, else cores//4)")
    a.add_argument("--threads", type=int, default=4, help="CPU threads per run")
    a.add_argument("--budget_hours", type=float, default=11.0)
    a.add_argument("--extra", default="", help="extra run_cl args")
    args = a.parse_args()
    os.chdir(EXP)
    os.makedirs(args.out, exist_ok=True)
    csvs = [os.path.join(args.data_dir, c) for c in args.csvs]
    missing = [c for c in csvs if not os.path.exists(c)]
    if missing:
        sys.exit(f"missing: {missing}\nfiles in data_dir: {sorted(os.listdir(args.data_dir))}")
    env = dict(os.environ, OMP_NUM_THREADS=str(args.threads), MKL_NUM_THREADS=str(args.threads),
               PYTHONUNBUFFERED="1")

    if args.stage == "preflight":
        subprocess.run([sys.executable, "-I", "server/preflight.py", *csvs, "--out",
                        os.path.join(args.out, "preflight_report.json")], check=True, env=env)
        pack(args.out, "preflight"); return

    G = n_gpus()
    workers = args.workers or (2 * G if G else max(1, (os.cpu_count() or 4) // args.threads))
    print(f"GPUs: {G}  workers: {workers}  threads/run: {args.threads}", flush=True)

    if args.stage == "smoke":
        cmds = [f"{sys.executable} -m pqc_safe_cl.run_cl --stream {args.stream} --csv {' '.join(map(shlex.quote, csvs))} "
                f"--nrows {args.nrows} --method {m} --lam 100 --seed 0 --diagnose --out {shlex.quote(args.out)}/smoke {args.extra}"
                for m in ("ft", "diag", "layerblock", "lowrank")]
        workers = 1          # timed one at a time, so the timings are clean
    else:
        lines = subprocess.run([sys.executable, "-m", "pqc_safe_cl.sweep", "--preset", args.stage, "--stream", args.stream,
                                "--csv", *csvs, "--seeds", str(args.seeds), "--lam", str(args.lam), "--out", args.out,
                                "--extra", f"--nrows {args.nrows} {args.extra}"],
                               check=True, capture_output=True, text=True, env=env).stdout.splitlines()
        skip = " --skip_existing " + " ".join(map(shlex.quote, args.done))
        cmds = [l.split(" ", 1)[1].replace("python ", f"{sys.executable} ", 1) + skip for l in lines]

    # Build and cache the stream once (same arguments as the runs), so parallel runs don't all parse the
    # CSVs at the same time; also prints each task's class counts per split into the log.
    prep = (f"{sys.executable} -m pqc_safe_cl.run_cl --stream {args.stream} --csv {' '.join(map(shlex.quote, csvs))} "
            f"--nrows {args.nrows} {args.extra} --prepare_only")
    print(prep, flush=True)
    r = subprocess.run(prep, shell=True, env=env, capture_output=True, text=True)
    print(r.stdout[-20000:], r.stderr[-5000:], flush=True)
    if r.returncode:
        sys.exit("stream preparation failed (see above)")
    with open(os.path.join(args.out, f"{args.stage}_tasks.txt"), "w") as f:      # per-task class counts, packed
        f.write(prep + "\n" + r.stdout)

    deadline = time.time() + args.budget_hours * 3600
    lock, stats = threading.Lock(), dict(ok=0, failed=0, skipped_budget=0)
    log = open(os.path.join(args.out, f"{args.stage}_runner.log"), "a")

    def run(i_cmd):
        i, cmd = i_cmd
        if time.time() > deadline:
            with lock:
                stats["skipped_budget"] += 1
            return
        dev = str(i % G) if G else ""
        t0 = time.time()
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           env=dict(env, CUDA_VISIBLE_DEVICES=dev))
        with lock:
            stats["ok" if p.returncode == 0 else "failed"] += 1
            tail = "\n".join((p.stdout + p.stderr).strip().splitlines()[-3:])
            log.write(f"[{i}] rc={p.returncode} {time.time() - t0:.0f}s {cmd}\n{tail}\n\n"); log.flush()
            print(f"[{stats['ok'] + stats['failed']}/{len(cmds)}] rc={p.returncode} {time.time() - t0:.0f}s "
                  f"{tail.splitlines()[-1] if tail else ''}"[:200], flush=True)

    with ThreadPoolExecutor(workers) as ex:
        list(ex.map(run, enumerate(cmds)))
    print("done:", json.dumps(stats), flush=True)
    if stats["skipped_budget"]:
        print("Budget reached: rerun the same stage in a new session with --done <previous results folder>.")
    pack(args.out, args.stage)


if __name__ == "__main__":
    main()

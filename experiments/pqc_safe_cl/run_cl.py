"""
One continual-detection run: backbone x Fisher variant x lambda x seed -> JSON.

  python -m pqc_safe_cl.run_cl --stream cross_dataset \
      --csv data/ciciot2023.csv data/cse_cic_ids2018.csv data/ton_iot.csv \
      --arch mamba --method chblock --lam 100 --seed 0 --out results/

Methods: ft (fine-tune), replay (replay only), diag | chblock | lowrank (EWC with that
Fisher, + replay if --replay > 0), joint (upper bound: train on all tasks seen so far).
Records test AND validation accuracy matrices so lambda can be chosen on validation.
"""
import argparse, json, os, re, time
import numpy as np
import torch
import torch.nn.functional as F
from torch.utils.data import DataLoader, Subset, ConcatDataset
from sklearn.metrics import f1_score

from .data import build_stream, WindowDataset
from .models import build_model, SelectiveSSM
from .fisher import per_sample_scores, FisherPenalty, offdiag_ratio


def get_args(argv=None):
    a = argparse.ArgumentParser()
    a.add_argument("--stream", default="cross_dataset", choices=["cross_dataset", "temporal", "pqc"])
    a.add_argument("--csv", nargs="+", required=True)
    a.add_argument("--n_tasks", type=int, default=5)
    a.add_argument("--pqc_schedule", type=float, nargs="*", default=[0.0, 0.1, 0.3, 0.6, 1.0])
    a.add_argument("--nrows", type=int, default=None)
    a.add_argument("--label_col", default=None)
    a.add_argument("--time_col", default=None, help="sort flows by this timestamp (rows with corrupt clocks dropped)")
    a.add_argument("--period", default=None, help="temporal stream: one task per calendar period, e.g. D (day), h, M")
    a.add_argument("--min_task_rows", type=int, default=20000, help="smaller periods merge into the previous task")
    a.add_argument("--seg_rows", type=int, default=500, help="blocked train/val/test split segment; 0 = one 70/10/20 cut")
    a.add_argument("--tag", default=None, help="results file prefix; default = first CSV's name")
    a.add_argument("--conformal", action="store_true",
                   help="after each day: conformal false-alarm control (split and adaptive) on that day and the next")
    a.add_argument("--prepare_only", action="store_true", help="build and cache the stream, print its tasks, exit")
    a.add_argument("--arch", default="mamba", choices=["mamba", "s4d", "gru", "lstm", "transformer"])
    a.add_argument("--d_model", type=int, default=64)
    a.add_argument("--n_layers", type=int, default=2)
    a.add_argument("--d_state", type=int, default=16)
    a.add_argument("--T", type=int, default=16)
    a.add_argument("--method", default="chblock", choices=["ft", "replay", "joint", "diag", "chblock", "layerblock", "lowrank", "lora"])
    a.add_argument("--lora_rank", type=int, default=8)
    a.add_argument("--lam", type=float, default=100.0)
    a.add_argument("--fisher_type", default="true", choices=["true", "empirical"])
    a.add_argument("--fisher_n", type=int, default=512)
    a.add_argument("--replay", type=int, default=5000)
    a.add_argument("--epochs", type=int, default=3)
    a.add_argument("--batch", type=int, default=256)
    a.add_argument("--lr", type=float, default=1e-3)
    a.add_argument("--max_train_windows", type=int, default=50000)
    a.add_argument("--max_eval_windows", type=int, default=20000)
    a.add_argument("--seed", type=int, default=0)
    a.add_argument("--device", default="cuda" if torch.cuda.is_available() else "cpu")
    a.add_argument("--diagnose", action="store_true", help="also log Fisher off-diagonal mass + recurrence radii")
    a.add_argument("--out", default="results")
    a.add_argument("--skip_existing", nargs="*", default=None,
                   help="skip if this run's JSON already exists in --out or in any listed folder (searched recursively)")
    return a.parse_args(argv)


def subsample(ds, k, rng):
    return ds if len(ds) <= k else Subset(ds, rng.choice(len(ds), k, replace=False))


@torch.no_grad()
def predict(model, ds, dev, bs=1024):
    model.eval()
    P, Y = [], []
    with torch.no_grad():
        for x, y in DataLoader(ds, bs):
            P.append(model(x.to(dev)).argmax(-1).cpu()); Y.append(y)
    model.train()
    if not P:
        return np.zeros(0, np.int64), np.zeros(0, np.int64)
    return torch.cat(P).numpy(), torch.cat(Y).numpy()


def task_metrics(P, Y):
    """acc; f1 = macro-F1 over the classes present in this test set (a class the task does not contain
    cannot be forgotten or learnt there, so it must not enter its average); bf1 = attack-vs-benign F1
    (class 0 = benign), NaN for a benign-only set."""
    if len(Y) == 0:
        return dict(acc=np.nan, f1=np.nan, bf1=np.nan)
    present = np.unique(Y)
    return dict(acc=float((P == Y).mean()),
                f1=float(f1_score(Y, P, labels=present, average="macro", zero_division=0)),
                bf1=float(f1_score(Y != 0, P != 0, zero_division=0)) if (Y != 0).any() else np.nan)


class Reservoir:
    def __init__(self, cap, rng):
        self.cap, self.rng, self.seen, self.X, self.Y = cap, rng, 0, [], []

    def add(self, x, y):
        for xi, yi in zip(x, y):
            self.seen += 1
            if len(self.X) < self.cap:
                self.X.append(xi); self.Y.append(yi)
            else:
                j = self.rng.integers(self.seen)
                if j < self.cap:
                    self.X[j], self.Y[j] = xi, yi

    def sample(self, k):
        idx = self.rng.choice(len(self.X), min(k, len(self.X)), replace=False)
        return torch.stack([self.X[i] for i in idx]), torch.stack([self.Y[i] for i in idx])


def recurrence_stats(model, x):
    blocks = [m for m in model.modules() if isinstance(m, SelectiveSSM)]
    if not blocks:
        return None
    seen = []                                   # capture each block's actual input
    hooks = [b.register_forward_pre_hook(lambda m, inp: seen.append((m, inp[0]))) for b in blocks]
    was = model.training
    model.eval()
    with torch.no_grad():
        model(x)
    model.train(was)
    for h in hooks:
        h.remove()
    vals = [m.transition_radius(inp).flatten() for m, inp in seen]
    if not vals:
        return None
    v = torch.cat(vals).float().cpu()
    q = torch.quantile(v[torch.randperm(len(v))[:100000]], torch.tensor([0.01, 0.5, 0.99]))
    return dict(rho_min=v.min().item(), q01=q[0].item(), median=q[1].item(), q99=q[2].item(), rho_max=v.max().item())


def main(argv=None):
    args = get_args(argv)
    tag = args.tag or re.sub(r"[^a-z0-9]+", "-", os.path.splitext(os.path.basename(args.csv[0]))[0].lower())[:24]
    rtag = f"_r{args.replay}" if args.replay != 5000 and args.method not in ("ft", "joint", "lora") else ""
    if args.method == "lora":
        rtag = f"_rank{args.lora_rank}"
    fn = f"{tag}_{args.stream}_{args.arch}_{args.method}_lam{args.lam:g}_{args.fisher_type}{rtag}{"_dg" if args.diagnose else ""}{"_cp" if args.conformal else ""}_s{args.seed}.json"
    if args.skip_existing is not None and not args.prepare_only:
        import glob
        for d in [args.out] + list(args.skip_existing):
            if [f for f in glob.glob(os.path.join(d, "**", fn), recursive=True) if f"{os.sep}smoke{os.sep}" not in f]:
                print("skip (exists):", fn)
                return None
    torch.manual_seed(args.seed); rng = np.random.default_rng(args.seed)
    dev = args.device
    tasks, cols, classes = build_stream(args.stream, args.csv, args.n_tasks, args.nrows,
                                        args.pqc_schedule, args.label_col, args.time_col, args.seed,
                                        args.period, args.seg_rows, args.min_task_rows)
    task_info = [dict(name=t["name"], counts={k: {classes[c]: n for c, n in v.items()} for k, v in t["counts"].items()})
                 for t in tasks]
    if args.prepare_only:
        for ti in task_info:
            print(ti["name"], json.dumps(ti["counts"]))
        return None
    model = build_model(args.arch, len(cols), len(classes), d_model=args.d_model,
                        n_layers=args.n_layers, d_state=args.d_state).to(dev)
    opt = torch.optim.Adam(model.parameters(), lr=args.lr)
    nT = len(tasks)
    R = {f"{m}_{sp}": np.full((nT, nT), np.nan) for m in ("acc", "f1", "bf1") for sp in ("test", "val")}
    penalties, buf, diag, seen_train = [], Reservoir(args.replay, rng), [], []
    use_replay = args.method == "replay" or (args.method in ("diag", "chblock", "layerblock", "lowrank") and args.replay > 0)
    t_start = time.time()
    final_P, final_Y, nonfinite, seen_cal = [], [], 0, []
    for t, task in enumerate(tasks):
        if args.method == "lora" and t >= 1:          # freeze the past, train one new low-rank pair per weight
            from .lora import add_adapters
            opt = torch.optim.Adam(add_adapters(model, args.lora_rank), lr=args.lr)
        tr = WindowDataset(task["train"], args.T)
        seen_train.append(tr)
        data = ConcatDataset(seen_train) if args.method == "joint" else tr
        data = subsample(data, args.max_train_windows, rng)
        for ep in range(args.epochs):
            for x, y in DataLoader(data, args.batch, shuffle=True, drop_last=len(data) > args.batch):
                x, y = x.to(dev), y.to(dev)
                if use_replay and buf.X:
                    rx, ry = buf.sample(args.batch // 2)
                    x, y = torch.cat([x, rx.to(dev)]), torch.cat([y, ry.to(dev)])
                loss = F.cross_entropy(model(x), y)
                for pen in penalties:
                    loss = loss + 0.5 * args.lam * pen(model)
                if not torch.isfinite(loss):          # counted and reported, never silently trained on
                    nonfinite += 1
                    continue
                opt.zero_grad(); loss.backward(); opt.step()
        if use_replay:
            k = min(len(tr), max(1, args.replay // nT))
            idx = rng.choice(len(tr), k, replace=False)
            buf.add(*[torch.stack(z) if isinstance(z[0], torch.Tensor) else torch.tensor(z)
                      for z in zip(*[tr[i] for i in idx])])
        t_f = time.time()
        info = dict(task=task["name"], n_train=len(tr))
        if args.method in ("diag", "chblock", "layerblock", "lowrank") or args.diagnose:
            fi = rng.choice(len(tr), min(args.fisher_n, len(tr)), replace=False)
            Xf = torch.stack([tr[i][0] for i in fi]).to(dev)
            Yf = torch.tensor([tr[i][1] for i in fi]).to(dev)
            scores = per_sample_scores(model, Xf, Yf, args.fisher_type)
            if args.method in ("diag", "chblock", "layerblock", "lowrank"):
                penalties.append(FisherPenalty(model, scores, args.method))
            if args.diagnose:
                info["offdiag_ratio"] = offdiag_ratio({k: v.cpu() for k, v in scores.items()})
                info["recurrence"] = recurrence_stats(model, Xf[:256])
            del scores
        info["fisher_seconds"] = time.time() - t_f
        for j, tj in enumerate(tasks):
            for sp in ("test", "val"):
                P, Y = predict(model, subsample(WindowDataset(tj[sp], args.T), args.max_eval_windows, rng), dev)
                for m, v in task_metrics(P, Y).items():
                    R[f"{m}_{sp}"][t, j] = v
                if sp == "test" and t == nT - 1:
                    final_P.append(P); final_Y.append(Y)
        if args.conformal:
            from . import conformal as cp
            ben = lambda j: (lambda sc, y: sc[y == 0])(*cp.attack_scores(model, WindowDataset(tasks[j]["val"], args.T), dev, 5000))
            seen_cal.append(ben(t))                       # day t's benign validation scores under the current model
            if t:                                         # earlier days must be re-scored: the model has changed
                seen_cal[:-1] = [ben(j) for j in range(t)]
            tests = {"same_day": cp.attack_scores(model, WindowDataset(task["test"], args.T), dev)}
            if t + 1 < nT:
                tests["next_day"] = cp.attack_scores(model, WindowDataset(tasks[t + 1]["test"], args.T), dev)
            info["conformal"] = cp.evaluate({"seen": np.concatenate(seen_cal), "last": seen_cal[-1]}, tests)
        diag.append(info)
        print(f"[task {t}] {task['name']}  acc_test row = {np.round(R['acc_test'][t], 3).tolist()}", flush=True)

    def summarise(M):
        with np.errstate(all="ignore"), __import__("warnings").catch_warnings():
            __import__("warnings").simplefilter("ignore")
            return dict(AA=float(np.nanmean(M[-1])),
                        BWT=float(np.nanmean([M[-1, j] - M[j, j] for j in range(nT - 1)])) if nT > 1 else 0.0,
                        FWT=float(np.nanmean([M[j - 1, j] for j in range(1, nT)])) if nT > 1 else 0.0)
    fP, fY = np.concatenate(final_P), np.concatenate(final_Y)
    # after the last task, on every task's test set together: recall per class (which attacks were forgotten)
    final_recall = {classes[c]: float((fP[fY == c] == c).mean()) for c in np.unique(fY)}
    res = dict(args=vars(args), features=cols, classes=classes, tasks=[t["name"] for t in tasks], task_info=task_info,
               n_params=sum(p.numel() for p in model.parameters()),
               seconds=time.time() - t_start, per_task=diag,
               R={k: v.tolist() for k, v in R.items()},
               summary={k: summarise(R[k]) for k in R}, final_recall=final_recall,
               nonfinite_steps=nonfinite)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, fn), "w") as f:
        json.dump(res, f, indent=1)
    print("summary", json.dumps(res["summary"]["f1_test"]), "->", fn)
    return res


if __name__ == "__main__":
    main()

"""
PQC handshake shift: what the move from classical to post-quantum TLS does to a learnt traffic model.

  python -m pqc_safe_cl.pqc_shift --ariel <all-files-with-100-pcaps-with-20-packets.csv> \
      --cesnet_dir <folder holding W-*/<day>/flows-*.csv> --out results/pqc

Part A, real PQC traffic (ArielCyber captures: 3 OS x 2 browsers x {classical, PQC}, first 20 packets):
  A1  can a model tell PQC from classical TLS: random split, and leave-one-OS-out;
  A2  a client-type classifier (OS x browser) trained on classical flows only: accuracy on PQC flows
      (damage of the shift), then a continual update on PQC flows by ft / replay / EWC (diag, layerblock)
      / joint: accuracy kept on classical flows and reached on PQC flows.
Part B, real backbone drift (CESNET-TLS22, 2 weeks, first 30 payload packets, label = service category),
with the PQC handshake injected into a fraction q of the second week's flows (a stress test: CESNET
itself has no PQC traffic; the injection adds the extra key-share bytes to the first client and first
server flight as a TCP byte-stream shift):
  B1  week-1 model on each day of week 2: accuracy at q = 0 (natural drift) and q > 0 (PQC shift);
      conformal prediction sets (target coverage 1-alpha) and an unknown-traffic alarm (1 - max
      probability), each with a fixed split-conformal threshold and with adaptive conformal inference;
  B2  continual update on the first PQC day: ft / replay / diag+replay / layerblock+replay.
One JSON per (part, arch, seed); finished files are skipped; ends by packing results_pqc_*.tar.gz.
"""
import argparse, copy, glob, json, os, tarfile, time
import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F

from .models import build_model
from .fisher import per_sample_scores, FisherPenalty
from . import conformal as cp

EWC = ("diag", "layerblock")


def featurise(ipt, dr, sz):
    """(n, T) inter-packet time [ms], direction (+1 client, -1 server, 0 padding), size [bytes] -> (n, T, 3)."""
    return np.stack([dr.astype(np.float32), sz.astype(np.float32) / 1500.0,
                     np.log1p(np.maximum(ipt, 0).astype(np.float32)) / 8.0], -1)


# ---------------------------------------------------------------- data: ArielCyber
def load_ariel(path):
    df = pd.read_csv(path)
    cols = [c for c in df.columns if str(c).isdigit()]
    cols.sort(key=int)
    n, T = len(df), len(cols)
    raw = np.zeros((n, T, 3), np.float64)
    seen = np.zeros((n, T), bool)
    for j, c in enumerate(cols):
        for i, v in enumerate(df[c].values):
            try:
                p = json.loads(v) if isinstance(v, str) else None
            except ValueError:
                p = None
            if p and len(p) == 3:
                raw[i, j], seen[i, j] = p, True
    lab = df["label"].astype(int).values
    dr = np.where(seen, np.where(raw[..., 0] == 1, 1, -1), 0)          # 1 = sent by the client (the SYN side)
    t = raw[..., 2]
    ipt = np.where(seen, np.diff(t, axis=1, prepend=t[:, :1]), 0)
    sz = np.where(seen, raw[..., 1], 0)
    return ipt, dr, sz, lab


def first_flights(dr, sz, floor=100):
    """Bytes and packets of the first client data flight and of the server flight that answers it
    (packets above `floor` bytes, so bare ACKs do not count)."""
    out = []
    for d, s in zip(dr, sz):
        big = s > floor
        ci = np.flatnonzero((d == 1) & big)
        if not len(ci):
            out.append((0, 0, 0, 0)); continue
        si = np.flatnonzero((d == -1) & big & (np.arange(len(d)) > ci[0]))
        s0 = si[0] if len(si) else len(d)
        c = ci[ci < s0]
        nxt = ci[ci > s0]
        e = nxt[0] if len(nxt) else len(d)
        srv = si[si < e]
        out.append((s[c].sum(), len(c), s[srv].sum(), len(srv)))
    return np.array(out, float)


def ariel_summary(dr, sz, lab):
    fl = first_flights(dr, sz)
    rows = {}
    for l in np.unique(lab):
        m = lab == l
        rows[int(l)] = dict(n=int(m.sum()), client_bytes=float(np.median(fl[m, 0])), client_pkts=float(np.median(fl[m, 1])),
                            server_bytes=float(np.median(fl[m, 2])), server_pkts=float(np.median(fl[m, 3])),
                            max_pkt=float(np.median(sz[m].max(1))))
    return rows


# ---------------------------------------------------------------- data: CESNET-TLS22
def read_day(path, n_want, rng, T=30):
    st = path.replace("flows-", "stats-").replace(".csv", ".json")
    try:
        total = json.load(open(st))["global"]["total-saved"]
    except Exception:
        total = max(os.path.getsize(path) // 300, 1)
    frac = min(1.0, n_want / total)
    keep = []
    for ch in pd.read_csv(path, usecols=["PPI", "CATEGORY"], chunksize=500_000):
        keep.append(ch[rng.random(len(ch)) < frac])                 # thinned, still in file (time) order
    df = pd.concat(keep)
    n = len(df)
    ipt, dr, sz = np.zeros((n, T), np.float32), np.zeros((n, T), np.int8), np.zeros((n, T), np.int16)
    ok = np.zeros(n, bool)
    for i, v in enumerate(df["PPI"].values):
        try:
            a, b, c = json.loads(v)
        except Exception:
            continue
        k = min(len(a), len(b), len(c), T)
        if k:
            ipt[i, :k], dr[i, :k], sz[i, :k], ok[i] = a[:k], b[:k], c[:k], True
    return ipt[ok], dr[ok], sz[ok], df["CATEGORY"].astype(str).values[ok]


def load_cesnet(root, per_day, cache, seed=0):
    files = sorted(glob.glob(os.path.join(root, "**", "flows-*.csv"), recursive=True), key=os.path.basename)
    if not files:
        raise SystemExit(f"no flows-*.csv under {root}")
    cfile = os.path.join(cache, f"cesnet_sample_{per_day}_{len(files)}.npz")
    if os.path.exists(cfile):
        z = np.load(cfile, allow_pickle=False)
        return [(z[f"i{k}"], z[f"d{k}"], z[f"s{k}"], z[f"y{k}"]) for k in range(len(files))], list(z["cats"]), list(z["days"])
    rng, days, t0 = np.random.default_rng(seed), [], time.time()
    for f in files:
        days.append(read_day(f, per_day, rng))
        print(f"  read {os.path.basename(f)}: {len(days[-1][3])} flows sampled ({time.time() - t0:.0f}s)", flush=True)
    cats = sorted(set(np.concatenate([d[3] for d in days])))
    ix = {c: i for i, c in enumerate(cats)}
    days = [(a, b, c, np.array([ix[v] for v in y], np.int64)) for a, b, c, y in days]
    names = [os.path.basename(f)[6:-4] for f in files]
    os.makedirs(cache, exist_ok=True)
    np.savez_compressed(cfile, cats=np.array(cats), days=np.array(names),
                        **{f"{k}{j}": d[i] for j, d in enumerate(days) for i, k in enumerate("idsy")})
    return days, cats, names


def pqc_inject(ipt, dr, sz, dc, ds):
    """Post-quantum key exchange in an otherwise unchanged flow: the first client flight (ClientHello)
    carries dc more bytes and the first server flight (ServerHello ...) ds more. Bytes are added at the
    start of the flight and pushed through it as TCP would: each packet fills up to the flow's largest
    packet size, the overflow moves on, and what is left becomes new packets (no extra delay). The
    sequence is cut back to its T packets."""
    n, T = sz.shape
    I, D, S = ipt.copy(), dr.copy(), sz.copy()
    for r in range(n):
        d, s, t = dr[r].tolist(), sz[r].tolist(), ipt[r].tolist()
        L = int(np.count_nonzero(dr[r]))
        d, s, t = d[:L], s[:L], t[:L]
        mss = max(s) if s and max(s) >= 1200 else 1460
        pos = 0
        for side, extra in ((1, dc), (-1, ds)):
            k = next((j for j in range(pos, L) if d[j] == side and s[j] > 0), None)
            if k is None:
                break
            carry = extra
            while k < len(d) and d[k] == side and carry > 0:
                room = max(mss - s[k], 0)
                add = min(room, carry)
                s[k] += add; carry -= add; k += 1
            while carry > 0:
                add = min(mss, carry)
                d.insert(k, side); s.insert(k, add); t.insert(k, 0); carry -= add; k += 1
            pos, L = k, len(d)
        m = min(len(d), T)
        I[r], D[r], S[r] = 0, 0, 0
        I[r, :m], D[r, :m], S[r, :m] = t[:m], d[:m], s[:m]
    return I, D, S


# ---------------------------------------------------------------- training
def fit(model, X, y, dev, epochs, rng, bs=128, lr=1e-3, pens=(), lam=0.0, replay=None, max_n=None):
    opt = torch.optim.Adam(model.parameters(), lr=lr)
    idx = rng.permutation(len(y))[:max_n]
    model.train()
    for _ in range(epochs):
        perm = idx[rng.permutation(len(idx))]
        for i in range(0, len(perm), bs):
            b = torch.from_numpy(perm[i:i + bs])
            x, yb = X[b].to(dev), y[b].to(dev)
            if len(b) < 2:
                continue
            if replay is not None:
                j = torch.from_numpy(rng.integers(len(replay[1]), size=max(len(b) // 2, 1)))
                x, yb = torch.cat([x, replay[0][j].to(dev)]), torch.cat([yb, replay[1][j].to(dev)])
            loss = F.cross_entropy(model(x), yb)
            for p in pens:
                loss = loss + 0.5 * lam * p(model)
            if not torch.isfinite(loss):
                continue
            opt.zero_grad(); loss.backward(); opt.step()
    return model


@torch.no_grad()
def probs(model, X, dev, bs=4096):
    model.eval()
    out = [torch.softmax(model(X[i:i + bs].to(dev)), -1).float().cpu() for i in range(0, len(X), bs)]
    model.train()
    return torch.cat(out).numpy() if out else np.zeros((0, 1), np.float32)


def acc(model, X, y, dev):
    return float((probs(model, X, dev).argmax(1) == y.numpy()).mean()) if len(y) else float("nan")


def penalty(model, X, y, kind, dev, rng, n=512):
    i = torch.from_numpy(rng.choice(len(y), min(n, len(y)), replace=False))
    return FisherPenalty(model, per_sample_scores(model, X[i].to(dev), y[i].to(dev), "true"), kind)


def tens(X, y):
    return torch.from_numpy(np.ascontiguousarray(X, dtype=np.float32)), torch.from_numpy(np.asarray(y, np.int64))


def strat_split(y, rng, fr=(0.7, 0.1)):
    tr, va, te = [], [], []
    for c in np.unique(y):
        i = rng.permutation(np.flatnonzero(y == c))
        a, b = int(len(i) * fr[0]), int(len(i) * (fr[0] + fr[1]))
        tr += i[:a].tolist(); va += i[a:b].tolist(); te += i[b:].tolist()
    return np.array(tr), np.array(va), np.array(te)


# ---------------------------------------------------------------- Part A
def part_a(args, arch, seed, A):
    ipt, dr, sz, lab = A
    X = featurise(ipt, dr, sz)
    os_, br, pq = lab // 100, (lab // 10) % 10, lab % 10
    client = np.unique(os_ * 10 + br, return_inverse=True)[1]
    rng, dev = np.random.default_rng(seed), args.device
    torch.manual_seed(seed)
    mk = lambda k: build_model(arch, 3, k, d_model=args.d_model).to(dev)
    res = dict(arch=arch, seed=seed)

    # A1: PQC vs classical
    det = {}
    tr, va, te = strat_split(lab, rng)
    splits = {"random": (np.r_[tr, va], te)}
    for o in np.unique(os_):
        splits[f"hold_out_os{o}"] = (np.flatnonzero(os_ != o), np.flatnonzero(os_ == o))
    for name, (a, b) in splits.items():
        m = fit(mk(2), *tens(X[a], pq[a]), dev, args.epochs_a, rng, bs=32)
        det[name] = acc(m, *tens(X[b], pq[b]), dev)
    res["detect_pqc_acc"] = det

    # A2: client-type model, classical first, then PQC
    S = {}
    for flag, name in ((0, "cl"), (1, "pq")):
        ids = np.flatnonzero(pq == flag)
        a, b, c = strat_split(client[ids], rng)
        S[name] = {k: tens(X[ids[i]], client[ids[i]]) for k, i in (("tr", a), ("va", b), ("te", c))}
    nc = int(client.max()) + 1
    base = fit(mk(nc), *S["cl"]["tr"], dev, args.epochs_a, rng, bs=32)
    ev = lambda m, sp="te": dict(classical=acc(m, *S["cl"][sp], dev), pqc=acc(m, *S["pq"][sp], dev))
    out = {"before_update": ev(base)}
    upd = lambda **kw: fit(copy.deepcopy(base), *S["pq"]["tr"], dev, args.epochs_a, rng, bs=32, **kw)
    out["ft"] = ev(upd())
    k = min(args.replay_a, len(S["cl"]["tr"][1]))
    j = torch.from_numpy(rng.choice(len(S["cl"]["tr"][1]), k, replace=False))
    out["replay"] = dict(ev(upd(replay=(S["cl"]["tr"][0][j], S["cl"]["tr"][1][j]))), buffer=k)
    for kind in EWC:
        pen = penalty(base, *S["cl"]["tr"], kind, dev, rng)
        best = None
        for lam in args.lams:
            m = upd(pens=[pen], lam=lam)
            v = ev(m, "va")
            score = (v["classical"] + v["pqc"]) / 2
            if best is None or score > best[0]:
                best = (score, dict(ev(m), lam=lam))
        out[kind] = best[1]
    both = (torch.cat([S["cl"]["tr"][0], S["pq"]["tr"][0]]), torch.cat([S["cl"]["tr"][1], S["pq"]["tr"][1]]))
    out["joint"] = ev(fit(mk(nc), *both, dev, args.epochs_a, rng, bs=32))
    res["client_type"] = out
    return res


# ---------------------------------------------------------------- Part B
def set_stats(P, y, thr):
    """Prediction set = classes with 1 - p <= thr. Returns coverage, mean size."""
    return float((1 - P[np.arange(len(y)), y] <= thr).mean()), float((1 - P <= thr).sum(1).mean())


def aci_sets(cal_sorted, P, y, alpha, gamma=0.005, delay=256):
    a, cov, size, pending = alpha, 0, 0, []
    st = 1 - P[np.arange(len(y)), y]
    for k in range(len(y)):
        while pending and pending[0][0] <= k:
            a += gamma * (alpha - pending.pop(0)[1])
        thr = float("inf") if a <= 0 else -float("inf") if a >= 1 else cp.split_threshold(cal_sorted, a)
        hit = st[k] <= thr
        cov += hit; size += int((1 - P[k] <= thr).sum())
        pending.append((k + delay, float(not hit)))                 # the true label arrives `delay` flows later
    return cov / max(len(y), 1), size / max(len(y), 1)


def part_b(args, arch, seed, C):
    days, cats, names, pq_days = C
    rng, dev = np.random.default_rng(seed), args.device
    torch.manual_seed(seed)
    n1 = len(days) // 2                                             # week 1 = first half of the days
    X1 = np.concatenate([featurise(*d[:3]) for d in days[:n1]]); y1 = np.concatenate([d[3] for d in days[:n1]])
    p = rng.permutation(len(y1))
    a, b = int(0.8 * len(p)), int(0.9 * len(p))
    tr, cal, te = tens(X1[p[:a]], y1[p[:a]]), tens(X1[p[a:b]], y1[p[a:b]]), tens(X1[p[b:]], y1[p[b:]])
    mk = lambda: build_model(arch, 3, len(cats), d_model=args.d_model).to(dev)
    base = fit(mk(), *tr, dev, args.epochs_b, rng, bs=512, max_n=args.max_train)
    Pc = probs(base, cal[0], dev)
    yc = cal[1].numpy()
    cal_set = np.sort(1 - Pc[np.arange(len(yc)), yc])              # scores of the true class
    cal_unk = np.sort(1 - Pc.max(1))                               # "unknown traffic" score
    res = dict(arch=arch, seed=seed, days=names, n_classes=len(cats), week1_test_acc=acc(base, *te, dev), by_day=[])

    def day_data(k, q):
        ipt, dr, sz, y = days[k]
        sel = np.unique(np.linspace(0, len(y) - 1, min(len(y), args.max_eval)).astype(np.int64))
        Xc, Xp = featurise(ipt[sel], dr[sel], sz[sel]), featurise(*[v[sel] for v in pq_days[k]])
        u = np.random.default_rng(1000 + k).random(len(sel))       # same flows turn PQC first at every q and seed
        return tens(np.where((u < q)[:, None, None], Xp, Xc), y[sel])

    for k in range(n1, len(days)):
        for q in args.qs:
            Xd, yd = day_data(k, q)
            P, y = probs(base, Xd, dev), yd.numpy()
            row = dict(day=names[k], q=q, n=len(y), acc=float((P.argmax(1) == y).mean()))
            for al in args.alphas:
                c, s = set_stats(P, y, cp.split_threshold(cal_set, al))
                ca, sa = aci_sets(cal_set, P, y, al)
                row[f"sets_a{al:g}"] = dict(split_cov=c, split_size=s, aci_cov=ca, aci_size=sa)
                unk, all_b = 1 - P.max(1), np.ones(len(y), bool)
                row[f"unknown_alarm_a{al:g}"] = dict(split=cp.run_split(cal_unk, unk, all_b, al)[0],
                                                     aci=cp.run_aci(cal_unk, unk, all_b, al)[0])
            res["by_day"].append(row)

    # B2: PQC arrives on the first day of week 2; update on it, test on the later days
    if len(days) - n1 >= 2:
        Xu, yu = day_data(n1, 1.0)
        j = torch.from_numpy(rng.choice(len(tr[1]), min(args.replay_b, len(tr[1])), replace=False))
        buf = (tr[0][j], tr[1][j])
        later = [(day_data(k, 0.0), day_data(k, 1.0)) for k in range(n1 + 1, len(days))]

        def ev(m):
            return dict(week1_classical=acc(m, *te, dev),
                        later_classical=float(np.mean([acc(m, *c, dev) for c, _ in later])),
                        later_pqc=float(np.mean([acc(m, *q_, dev) for _, q_ in later])))
        out = {"before_update": ev(base)}
        upd = lambda **kw: fit(copy.deepcopy(base), Xu, yu, dev, args.epochs_b, rng, bs=512, **kw)
        out["ft"] = ev(upd())
        out["replay"] = ev(upd(replay=buf))
        for kind, lam in zip(EWC, args.lam_b):
            out[f"{kind}+replay"] = dict(ev(upd(replay=buf, pens=[penalty(base, *tr, kind, dev, rng)], lam=lam)), lam=lam)
        res["update_on_first_pqc_day"] = out
    return res


# ---------------------------------------------------------------- main
def main(argv=None):
    a = argparse.ArgumentParser()
    a.add_argument("--ariel", default=None)
    a.add_argument("--cesnet_dir", default=None)
    a.add_argument("--out", required=True)
    a.add_argument("--archs", nargs="+", default=["mamba", "lstm", "gru", "transformer"])
    a.add_argument("--seeds", type=int, default=5)
    a.add_argument("--d_model", type=int, default=64)
    a.add_argument("--epochs_a", type=int, default=40)
    a.add_argument("--epochs_b", type=int, default=3)
    a.add_argument("--replay_a", type=int, default=60)
    a.add_argument("--replay_b", type=int, default=5000)
    a.add_argument("--lams", type=float, nargs="+", default=[1e2, 1e4, 1e6])
    a.add_argument("--lam_b", type=float, nargs=2, default=[1.0, 10.0], help="diag, layerblock (the IDS2018 choices)")
    a.add_argument("--per_day", type=int, default=100000, help="CESNET flows sampled per day")
    a.add_argument("--max_train", type=int, default=400000)
    a.add_argument("--max_eval", type=int, default=30000)
    a.add_argument("--qs", type=float, nargs="+", default=[0.0, 0.25, 0.5, 1.0])
    a.add_argument("--alphas", type=float, nargs="+", default=[0.05, 0.1])
    a.add_argument("--dc", type=int, default=1216, help="extra client key-share bytes (X25519MLKEM768: 1184 + 32)")
    a.add_argument("--ds", type=int, default=1088, help="extra server key-share bytes (ML-KEM-768 ciphertext)")
    a.add_argument("--device", default="cuda" if torch.cuda.is_available() else "cpu")
    args = a.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    log = open(os.path.join(args.out, "pqc_runner.log"), "a")

    def say(*s):
        msg = " ".join(str(v) for v in s)
        print(msg, flush=True); log.write(msg + "\n"); log.flush()

    def runs(part, fn, data):
        for arch in args.archs:
            for seed in range(args.seeds):
                f = os.path.join(args.out, f"pqc{part}_{arch}_s{seed}.json")
                if os.path.exists(f):
                    continue
                t0 = time.time()
                try:
                    r = fn(args, arch, seed, data)
                except Exception as e:                               # one failed run must not lose the rest
                    say(f"FAILED pqc{part} {arch} s{seed}: {type(e).__name__}: {str(e)[:300]}")
                    continue
                r["seconds"] = time.time() - t0
                json.dump(r, open(f, "w"), indent=1)
                say(f"pqc{part} {arch} s{seed} {r['seconds']:.0f}s",
                    json.dumps(r.get("client_type", {}).get("before_update") or {"week1_test_acc": r.get("week1_test_acc")}))

    summary = {}
    if args.ariel:
        A = load_ariel(args.ariel)
        summary["ariel"] = ariel_summary(A[1], A[2], A[3])
        say("ArielCyber flows:", len(A[3]), "| per label (median first-flight bytes/packets):")
        for l, r in summary["ariel"].items():
            say("  ", l, json.dumps(r))
        if not set(np.unique(A[3] % 10)) <= {0, 1}:
            raise SystemExit("unexpected label codes: last digit is not 0/1")
        json.dump(summary, open(os.path.join(args.out, "pqc_data_summary.json"), "w"), indent=1)
        runs("A", part_a, A)
    if args.cesnet_dir:
        days, cats, names = load_cesnet(args.cesnet_dir, args.per_day, os.path.join(args.out, ".cache"))
        t0 = time.time()
        pq_days = [pqc_inject(d[0], d[1], d[2], args.dc, args.ds) for d in days]
        fl0 = np.concatenate([first_flights(d[1], d[2], 0)[:2000] for d in days])
        fl1 = np.concatenate([first_flights(p[1], p[2], 0)[:2000] for p in pq_days])
        summary["cesnet"] = dict(days=names, flows=[int(len(d[3])) for d in days], categories=cats,
                                 class_share={c: float(np.mean(np.concatenate([d[3] for d in days]) == i))
                                              for i, c in enumerate(cats)},
                                 first_flight_median=dict(classical=np.median(fl0, 0).tolist(), injected=np.median(fl1, 0).tolist()))
        say(f"CESNET: {len(days)} days, {sum(summary['cesnet']['flows'])} flows, {len(cats)} categories; "
            f"injection {time.time() - t0:.0f}s; first flight (client bytes, pkts, server bytes, pkts): "
            f"{summary['cesnet']['first_flight_median']}")
        json.dump(summary, open(os.path.join(args.out, "pqc_data_summary.json"), "w"), indent=1)
        runs("B", part_b, (days, cats, names, pq_days))
    log.close()
    tb = os.path.join(args.out, f"results_pqc_{time.strftime('%Y%m%d_%H%M')}.tar.gz")
    with tarfile.open(tb, "w:gz") as t:
        for f in sorted(glob.glob(os.path.join(args.out, "pqc*.json")) + glob.glob(os.path.join(args.out, "pqc*.log"))):
            t.add(f, arcname=os.path.basename(f))
    print("packed ->", tb)


if __name__ == "__main__":
    main()

"""Tiny synthetic CSVs with the same shape as the real ones — for smoke tests only."""
import sys
import numpy as np
import pandas as pd

LABELS = ["BENIGN", "DDoS-SYN_Flood", "DoS Hulk", "Recon-PortScan", "SSH-Patator", "SQL Injection", "Mirai-greeth"]


def make(path, n, seed, shift, crypto=False):
    rng = np.random.default_rng(seed)
    y = rng.choice(len(LABELS), n, p=[0.5] + [0.5 / 6] * 6)
    y = np.repeat(y[: n // 8], 8)[:n]                         # bursts -> temporal structure
    X = rng.normal(size=(len(y), 12)) + shift
    X[:, 0] += y * 0.8
    X[:, 1] += np.sin(np.arange(len(y)) / (2 + y)) * 2
    df = pd.DataFrame(X, columns=[f"Flow Feature {i}" for i in range(12)])
    df["Label"] = [LABELS[i] for i in y]
    df["Src IP"] = "10.0.0.1"
    if crypto:
        c = rng.choice(["classical", "hybrid", "pqc"], len(y))
        df["crypto"] = c
        df.loc[c != "classical", "Flow Feature 2"] += 3.0     # handshake-size shift
    df.to_csv(path, index=False)


if __name__ == "__main__":
    out = sys.argv[1]
    for k in range(3):
        make(f"{out}/syn{k}.csv", 6000, k, shift=0.7 * k)
    make(f"{out}/syn_pqc.csv", 12000, 9, 0.0, crypto=True)

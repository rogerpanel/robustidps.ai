# Continual-detection experiments (security-venue revision)

Step-by-step plan: [`GUIDE.md`](GUIDE.md).

```
pqc_safe_cl/
  models.py          selective SSM (ported from rogerpanel/CV MambaShield notebook) + LTI/GRU/LSTM/Transformer controls
  data.py            leak-free task streams: cross_dataset | temporal | pqc (testbed CSVs with a `crypto` column)
  fisher.py          per-sample scores (true/empirical); diag | chblock | layerblock | lowrank EWC penalties; off-diagonal diagnostics
  run_cl.py          one run -> JSON (test + validation accuracy/macro-F1 matrices, Fisher time, diagnostics)
  sweep.py           experiment grids (e1, e2, e2a, e2f) as shell commands for GNU parallel
  analyze.py         lambda chosen on validation, bootstrap CIs, paired permutation tests + Holm, AA-BWT frontier
  make_synthetic.py  synthetic CSVs for smoke tests
```

Quick check (CPU, about 1 minute):
```bash
mkdir -p /tmp/syn && python -m pqc_safe_cl.make_synthetic /tmp/syn && python -m pqc_safe_cl.run_cl --csv /tmp/syn/syn0.csv /tmp/syn/syn1.csv /tmp/syn/syn2.csv --method layerblock --epochs 1 --max_train_windows 2000 --out /tmp/syn/res
```

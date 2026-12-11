# Results so far: CSE-CIC-IDS2018 daily stream (5 seeds)

Stream: IIS3D sample of CSE-CIC-IDS2018, 3M flows, one task per capture day (10 days), class-aware
blocked split with purge, windows of 16 consecutive flows. λ chosen per method on validation accuracy.
All numbers are after the last day, mean over 5 seeds. With 5 seeds the paired permutation test cannot
go below p = 0.0625, and no comparison survives Holm correction: everything below is provisional.

## With a 5,000-window replay buffer (stage e2, Mamba)

| Method | Accuracy | Attack-vs-benign F1 | Accuracy BWT |
|---|---|---|---|
| Fine-tuning | 0.768 | 0.300 | -0.217 |
| Replay only | 0.946 | 0.594 | -0.020 |
| Diagonal EWC + replay (λ=1) | 0.951 | 0.617 | -0.014 |
| Per-channel block + replay (λ=3) | 0.951 | 0.612 | -0.015 |
| Per-layer block + replay (λ=10) | 0.954 | 0.632 | -0.012 |
| Low-rank full Fisher + replay (λ=10) | 0.953 | 0.628 | -0.012 |
| Joint training (upper limit) | 0.956 | 0.637 | -0.002 |

## Without replay (stages e2r + e2rx, Mamba, λ from 1 to 1e6)

| Method | Best λ | Accuracy [95% CI] | Attack F1 | Accuracy BWT |
|---|---|---|---|---|
| Fine-tuning | - | 0.768 | 0.300 | -0.217 |
| Diagonal EWC | 1e5 | 0.817 [0.798, 0.842] | 0.478 | -0.137 |
| Per-channel block | 1e5 | 0.811 [0.787, 0.835] | 0.490 | -0.143 |
| Per-layer block | 1e4 | 0.840 [0.825, 0.856] | 0.498 | -0.123 |
| Low-rank full Fisher | 3e3 | 0.824 [0.792, 0.854] | 0.486 | -0.142 |
| Per-layer block, empirical Fisher | 1e4 | 0.824 [0.778, 0.862] | 0.485 | -0.134 |
| Diagonal, empirical Fisher | 1e4 | 0.779 [0.758, 0.803] | 0.440 | -0.192 |

Per-layer vs diagonal: +0.023 accuracy, paired p = 0.25.

## Other architectures, without replay (stage e2a; λ in {1e4, 1e5, 1e6})

| Architecture | Fine-tuning | Diagonal EWC | Per-layer block |
|---|---|---|---|
| Mamba (selective SSM) | 0.768 | 0.817 | 0.840 |
| S4D (non-selective SSM) | 0.778 | 0.793 | 0.803 |
| GRU | 0.782 | 0.823 | 0.812 |
| LSTM | 0.776 | 0.873 | 0.812 |
| Transformer | 0.770 | 0.776 | 0.769 |

## Diagnostics (stage e1)

* Off-diagonal Fisher ratio: 0.98-1.00 for Mamba and for S4D on every task. No difference between the
  selective and the non-selective model.
* Transition radius: median 0.5 for both. S4D: constant, q99 = 0.62. Mamba: q99 rises from 0.68 to
  0.92 over the stream with replay, and stays near 0.70 without replay.
* With replay, S4D + diagonal EWC (0.949) is level with Mamba + diagonal EWC (0.946).
* Same configuration, different random stream (S4D per-layer, λ=1e4): 0.803 (e2a) vs 0.777 (e1).
  Run-to-run spread is about as large as the differences between Fisher variants.

Not learnable by any method, including joint training: infiltration (recall 0.13-0.18) and web attacks (0).

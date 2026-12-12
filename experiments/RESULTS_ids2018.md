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

---

# Update: 10 seeds (stage e3) and stage e4

Seeds 5-9 were run with λ fixed to the value chosen on seeds 0-4. Paired sign-flip permutation tests,
raw p-values; about 20 comparisons were made, so only p below about 0.0025 survives a Bonferroni correction.

## 10-seed accuracy after the last day

| Configuration | Accuracy [95% CI] | Attack F1 | Accuracy BWT |
|---|---|---|---|
| Mamba fine-tuning | 0.771 [0.764, 0.777] | 0.290 | -0.213 |
| Mamba replay only | 0.946 [0.942, 0.950] | 0.595 | -0.020 |
| Mamba diagonal + replay | 0.951 [0.950, 0.952] | 0.612 | -0.014 |
| Mamba per-layer + replay | 0.954 [0.952, 0.955] | 0.631 | -0.012 |
| Mamba joint | 0.956 [0.955, 0.957] | 0.632 | -0.002 |
| Mamba diagonal, no replay | 0.810 [0.788, 0.829] | 0.481 | -0.141 |
| Mamba per-layer, no replay | 0.831 [0.813, 0.848] | 0.489 | -0.129 |
| Mamba low-rank, no replay | 0.814 [0.792, 0.837] | 0.488 | -0.150 |
| LSTM diagonal, no replay | 0.863 [0.851, 0.875] | 0.481 | -0.059 |
| LSTM per-layer, no replay | 0.825 [0.799, 0.849] | 0.506 | -0.121 |
| GRU diagonal, no replay | 0.836 [0.825, 0.848] | 0.479 | -0.120 |
| GRU per-layer, no replay | 0.819 [0.792, 0.845] | 0.453 | -0.131 |
| S4D diagonal, no replay | 0.771 [0.744, 0.792] | 0.442 | -0.178 |
| S4D per-layer, no replay | 0.795 [0.783, 0.808] | 0.447 | -0.172 |

## Paired comparisons (10 seeds)

| Comparison | Accuracy difference | p | Wins | Attack-F1 difference | p |
|---|---|---|---|---|---|
| With replay: per-layer vs diagonal | +0.002 | 0.008 | 8/10 | +0.018 | 0.002 |
| With replay: diagonal vs replay only | +0.005 | 0.006 | 9/10 | +0.018 | 0.065 |
| With replay: per-layer vs replay only | +0.007 | 0.004 | 9/10 | +0.036 | 0.006 |
| With replay: joint vs per-layer | +0.003 | 0.006 | 9/10 | +0.002 | 0.76 |
| No replay, Mamba: per-layer vs diagonal | +0.021 | 0.16 | 5/10 | +0.008 | 0.56 |
| No replay, Mamba: low-rank vs diagonal | +0.005 | 0.76 | 5/10 | +0.007 | 0.68 |
| No replay, LSTM: diagonal vs per-layer | +0.038 | 0.043 | 7/10 | -0.025 | 0.27 |
| No replay, GRU: diagonal vs per-layer | +0.017 | 0.17 | 6/10 | +0.026 | 0.051 |
| No replay, S4D: per-layer vs diagonal | +0.025 | 0.15 | 6/10 | +0.005 | 0.80 |
| No replay: LSTM diagonal vs Mamba per-layer | +0.033 | 0.018 | 9/10 | -0.008 | 0.77 |

## Low-rank adapters, no replay (stage e4, 5 seeds)

| Configuration | Accuracy | Attack F1 | Accuracy BWT |
|---|---|---|---|
| Mamba adapters rank 4 / 8 / 16 | 0.758 / 0.760 / 0.769 | 0.328 / 0.332 / 0.262 | -0.224 / -0.223 / -0.216 |
| LSTM adapters rank 8 | 0.774 | 0.316 | -0.207 |

Same as fine-tuning: recall on DoS, DDoS and brute force is 0.00-0.06 after the last day.

## Conformal false-alarm control (stage e4, 5 seeds, 11 detectors)

Thresholds calibrated on benign validation windows of the latest trained day. Values are ranges over the 11 detectors.

| Rule | Target | Same day (no drift) | Next day, mean | Next day, worst day |
|---|---|---|---|---|
| Split conformal | 0.05 | 0.045-0.050 | 0.166-0.302 | 0.998-1.000 |
| Adaptive conformal (ACI) | 0.05 | - | 0.048-0.050 | 0.059-0.060 |
| Split conformal | 0.01 | 0.010-0.012 | 0.133-0.257 | 0.971-1.000 |
| Adaptive conformal (ACI) | 0.01 | - | 0.009-0.010 | 0.011-0.015 |

ACI: γ = 0.005, benign feedback delayed by 256 windows. Worst day for split conformal: 15 Feb -> 16 Feb.
Next-day attack-vs-benign AUROC: 0.59-0.69 for every detector, joint training included (0.694). Next-day
detection at a 5% ACI-controlled false-alarm rate: 0.16-0.22.

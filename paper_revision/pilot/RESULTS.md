# Pilot results (CPU, tiny 1-layer selective SSM, ~180 parameters)

Code: `fisher_pilot.py` (run `python fisher_pilot.py e1|ft|diag|block|full`). Raw: `res_*.json`, `log_*.txt`.
**This is a toy pilot to de-risk the GPU programme, not publishable evidence**: the model is tiny and under-trained
(4-class accuracy ≈ 0.5–0.6), 2 seeds (E1) / 5 seeds (E2).

## E1 — off-diagonal Fisher mass vs spectral radius, selective vs LTI
offdiag = ‖F − diag F‖₂ / ‖F‖₂ (true Fisher, 512 sequences, T = 32), mean of 2 seeds.

| recurrence | Δ scale | max ρ(Ā) | offdiag | train acc |
|---|---|---|---|---|
| selective | 0.1 | 1.000 | 0.83 | 0.52 |
| selective | 0.3 | 0.999 | 0.85 | 0.54 |
| selective | 1.0 | 0.996 | 0.87 | 0.55 |
| selective | 3.0 | 0.985 | 0.89 | 0.57 |
| selective | 10.0 | 0.935 | 0.91 | 0.59 |
| LTI (S4D-like) | 0.1 | 0.995 | 0.85 | 0.50 |
| LTI (S4D-like) | 0.3 | 0.986 | 0.90 | 0.51 |
| LTI (S4D-like) | 1.0 | 0.952 | 0.90 | 0.51 |
| LTI (S4D-like) | 3.0 | 0.862 | 0.90 | 0.53 |
| LTI (S4D-like) | 10.0 | 0.656 | 0.90 | 0.57 |

**Reading.** Off-diagonal mass is large (0.83–0.93) for *both* the selective and the LTI recurrence and does **not** increase with
ρ — for the selective model it slightly *falls* as ρ → 1 (0.91 at ρ ≈ 0.94 vs 0.83 at ρ ≈ 1.00), the opposite of Theorem 2's
monotonicity. In this toy, the manuscript's thesis — "diagonal Fisher is inadequate *because of* input-dependent gating, with a gap growing in
ρ" — is not supported; large off-diagonal Fisher mass is generic to neural nets (which is why K-FAC exists). The full-scale E1 must
test this on the real backbone before Theorem 2 is presented as the explanation of any gain.

## E2 — domain-incremental CL (3 tasks, random input rotations), λ swept per method
AA = final average accuracy, BWT = backward transfer; mean ± sd over 5 seeds.

| method | λ | AA | BWT |
|---|---|---|---|
| ft | 0 | 0.503 ± 0.133 | -0.145 ± 0.094 |
| diag | 10 | 0.503 ± 0.086 | -0.000 ± 0.009 |
| diag | 100 | 0.434 ± 0.082 | +0.005 ± 0.011 |
| diag | 1000 | 0.403 ± 0.080 | +0.002 ± 0.003 |
| block | 10 | 0.538 ± 0.091 | -0.016 ± 0.023 |
| block | 100 | 0.478 ± 0.073 | -0.008 ± 0.011 |
| block | 1000 | 0.413 ± 0.076 | -0.002 ± 0.006 |
| full | 10 | 0.527 ± 0.075 | -0.033 ± 0.034 |
| full | 100 | 0.455 ± 0.066 | -0.016 ± 0.016 |
| full | 1000 | 0.413 ± 0.077 | +0.003 ± 0.004 |

**Reading.**
1. Every EWC variant removes almost all forgetting relative to fine-tuning (BWT −0.145 → ≈ 0).
2. At equal λ, the structured penalties (block, full) forget *more* (more negative BWT) but keep slightly higher AA than diagonal —
   i.e. they sit at a different point on the AA–BWT trade-off, the same way a different λ would. Comparing methods at one fixed λ
   (as the manuscript did, λ = 5000 for both) can therefore manufacture a "BWT reduction" or erase one, depending on direction.
3. All AA differences between diag/block/full are within one seed-sd (≈ 0.08); none would survive a significance test at n = 5.

**Consequence for the paper:** report the AA–BWT *frontier* across λ for each Fisher variant (plus a trace-matched control), use
≥ 10 seeds, and claim a structured-Fisher advantage only if its frontier dominates the diagonal one.

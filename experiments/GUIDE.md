# Extended-experimentation guide: security/networking reframe

Companion to `paper_revision/REVISION_PLAN.md`. Code for steps 2–4 is in `experiments/pqc_safe_cl/` and has been tested
end-to-end on CPU with synthetic data. Steps 5–7 are specified here and will be built on the server.

---

## Part A — Where the three fixes stand after reading `rogerpanel/CV`

| Fix | What `CV` provides | What is still missing → where it's handled |
|---|---|---|
| **1. Code ≠ paper** | A real Mamba-style selective SSM (`ImprovedSelectiveSSM` in `mambashield-ssmodel_v3.ipynb`: diagonal A per channel, input-dependent Δ, B, C), now ported into `pqc_safe_cl/models.py`. Labelled intrusion CSVs on Kaggle (`poisoning-i`: `CIC_IoT_M3.csv`, `CSE-CIC_2018.csv`, `UNSW_TON_IoT.csv`; `integrated-cloud-security-3datasets-ics3d`). FGSM/C&W code (`stochastic-games-defense-models.ipynb`), poisoning + replay code (`poisoning-10.ipynb`). | **No** Fisher/EWC, CPO/MA-CPO, MARL environment or PQC corpora anywhere, and **all notebooks are saved without outputs**, so no number in the manuscript can be traced to a run. → Regenerate every number. Fisher/EWC/CL: **done here** (Steps 2–4). PQC testbed: Step 5. Safe MARL: Step 6. Attacks: Step 7. |
| **2. Earlier TNNLS version** | — (you've explained it was the earlier stage of this project, which is fine). | Two practical points so a similarity check doesn't cause trouble: (a) remove or make private `mambashield_pq_tnnls.tex` in the public `Multi-Agent-PQC-models` repo before submitting; (b) most submission systems ask whether the work was submitted before, so answer "yes, an earlier version, TNNLS, withdrawn" and acknowledge earlier contributors in the Acknowledgements if they aren't authors. |
| **3. Internal inconsistencies** | The notebook's windowing leaks: overlapping windows are built *before* a random train/test split (neighbouring windows share T−1 flows), and the scaler is fit on all data. Reported accuracies from that pipeline are inflated. | Fixed in `pqc_safe_cl/data.py` (contiguous train/val/test blocks in time order, windows never cross blocks, scaler fit on task-1 train only). The other items (param count, Fig. 3 caption, Table 3 vs 5, corpora without attacks, Safety Gymnasium, shared-parameter claim) disappear once all numbers are regenerated from this pipeline and the new environments. |

---

## Part B — The reframed paper (target: Expert Systems with Applications, fallback Computers & Security)

**Working title:** *Safe continual multi-agent intrusion response through the post-quantum TLS transition.*

**Research questions** (each answered by one step below):
- **RQ1.** How much does the post-quantum transition (classical → hybrid X25519MLKEM768 → pure ML-KEM/ML-DSA) shift flow-level detectors, with the attack held fixed? *(Step 5)*
- **RQ2.** Does curvature-aware consolidation with a structured Fisher reduce forgetting relative to the diagonal Fisher, and is the gain larger for selective than for LTI recurrences, once λ is tuned per method? *(Steps 3–4)*
- **RQ3.** Can segment-level defender agents stay within a service-disruption budget while adapting continually, and how does that scale with the number of agents? *(Step 6)*
- **RQ4.** Does the system remain within that budget under adaptive attackers that target the detector, the consolidation mechanism itself, and the agents? *(Step 7)*

**Contributions as testable claims:** (1) leak-free PQC-transition continual-detection benchmark with labelled attacks over real PQC TLS; (2) scalable structured-Fisher consolidation for selective SSMs, with an honest comparison; (3) constrained multi-agent response on CybORG CAGE-4 with continual adaptation; (4) a new attack on Fisher-based consolidation and its mitigation. The theory becomes a supporting proposition with measured assumptions (Step 4).

---

## Part C — Step by step

### Step 0 — Give me access (pick one)

**Option 1 (recommended): Remote Control on the Hetzner server.** I can then run, watch and fix the jobs myself.
```bash
curl -fsSL https://claude.ai/install.sh | bash
```
```bash
mkdir -p ~/pqc && cd ~/pqc && git clone https://github.com/rogerpanel/robustidps.ai.git
```
```bash
cd ~/pqc/robustidps.ai && claude remote-control
```
Then tell me in this chat; I'll request the folder (you approve once). This environment cannot take SSH keys, so Remote
Control is the way for me to run commands there.

**Option 2: you run, I analyse.** Run the commands below on the server and push the `results/` folder (JSON only, small)
to a branch; I'll pull and analyse it here.

**Kaggle:** download on the server, not here (files are large). Put your `kaggle.json` in `~/.kaggle/` on the server.

**Hardware:** one GPU with ≥ 20 GB (e.g. Hetzner GEX44, RTX 4000 SFF Ada) runs Steps 2–4 and 7. Step 6 (MARL) is mostly
CPU-bound: ≥ 16 cores helps more than a second GPU.

### Step 1 — Environment (server)
```bash
cd ~/pqc/robustidps.ai/experiments && python3 -m venv .venv && . .venv/bin/activate
```
```bash
pip install torch pandas scikit-learn numpy
```
Sanity check on synthetic data (≈ 1 min):
```bash
mkdir -p /tmp/syn && python -m pqc_safe_cl.make_synthetic /tmp/syn && python -m pqc_safe_cl.run_cl --csv /tmp/syn/syn0.csv /tmp/syn/syn1.csv /tmp/syn/syn2.csv --method layerblock --epochs 1 --max_train_windows 2000 --out /tmp/syn/res
```

### Step 2 — Data (server)
```bash
mkdir -p ~/pqc/data && cd ~/pqc/data && kaggle datasets download -d rogernickanaedevha/poisoning-i --unzip
```
(Adjust the slug to the dataset's real owner/name if it differs; the notebook mounts it at `/kaggle/input/poisoning-i/`.)

1. Check the columns overlap. `build_stream` keeps only feature names shared by all CSVs and stops if fewer than 10 are
   shared. CIC-IoT-2023, CSE-CIC-IDS2018 and TON_IoT use different extractors, so the overlap may be small.
2. **Best practice (do this for the final paper):** re-extract all three from their PCAPs with **one** extractor
   (NFStream), so the features are identical and you can add the PQC features in Step 5 the same way. Use time order
   (`--time_col`) where a timestamp exists.
3. Streams to report: `cross_dataset` (CIC-IoT-2023 → CSE-CIC-IDS2018 → TON_IoT, coarse 9-class taxonomy in `data.py`),
   `temporal` (CSE-CIC-IDS2018 cut into 5 periods: natural drift), and `pqc` (Step 5).

### Step 3 — Main continual-learning table (RQ2): E2
```bash
cd ~/pqc/robustidps.ai/experiments && python -m pqc_safe_cl.sweep --preset e2 --csv ~/pqc/data/CIC_IoT_M3.csv ~/pqc/data/CSE-CIC_2018.csv ~/pqc/data/UNSW_TON_IoT.csv --gpus 0 --out results --extra "--nrows 400000" > jobs_e2.txt
```
```bash
parallel -j 3 < jobs_e2.txt
```
```bash
python -m pqc_safe_cl.analyze results/e2 --metric f1
```
- Grid: {ft, replay, joint} + {diag, chblock, layerblock, lowrank} × 9 λ values × 10 seeds = 390 runs.
- `analyze` picks λ **per method on validation**, reports test macro-F1 AA/BWT with 95 % bootstrap CIs, paired
  permutation tests vs diag with Holm correction, and writes the AA–BWT frontier (`summary_f1.json`) for the frontier figure.
- **Decision gate:** keep the structured-Fisher claim only if the layerblock/lowrank frontier dominates diag. If not,
  the paper's contribution becomes the benchmark plus the safe-MARL part, and the Fisher result is reported as a negative
  finding (publishable in this framing; inventing a gain is not).

Fisher variants (all from the same n score samples, so all have the same trace):
| method | what it is |
|---|---|
| `diag` | standard EWC |
| `chblock` | per-channel dense blocks for Mamba's per-channel parameters (cheap) |
| `layerblock` | the manuscript's Eq. (4): dense within a layer, zero across layers, held in low-rank form |
| `lowrank` | the exact n-sample full Fisher (upper bound) |

A finding from the CPU checks: at initialisation, **per-channel blocks carry ~0.1 % off-diagonal mass while the whole
Fisher is ~93 % off-diagonal.** The coupling is mostly *between* channels and the shared projections, not inside a
channel's recurrence parameters. Re-measure on trained models (Step 4) and let that drive the theory section.

### Step 4 — Theory checks and architecture sweep (RQ2 part 2): E1, E2a, E2f
```bash
python -m pqc_safe_cl.sweep --preset e1 --csv <same 3 csvs> --out results > jobs_e1.txt && parallel -j 3 < jobs_e1.txt
```
```bash
python -m pqc_safe_cl.sweep --preset e2a --lam <chosen> --csv <same 3 csvs> --out results > jobs_e2a.txt && parallel -j 3 < jobs_e2a.txt
```
```bash
python -m pqc_safe_cl.sweep --preset e2f --lam <chosen> --csv <same 3 csvs> --out results > jobs_e2f.txt && parallel -j 3 < jobs_e2f.txt
```
- `--diagnose` logs per task: the off-diagonal Fisher share and the distribution of per-step contraction factors
  exp(Δ_t·A) (min / 1 % / median / 99 % / max). This **measures** the manuscript's ρ₋ ≈ 0.85 and H1/H2 instead of asserting them.
- E2a: mamba vs s4d (LTI control) vs GRU/LSTM vs Transformer. The theory predicts the structured-Fisher advantage is
  largest for mamba, smaller for s4d and absent for the Transformer. Report whichever way it comes out.
- E2f: true vs empirical Fisher (Kunstner et al. 2019).
- Rewrite Theorem 2 for the time-varying transition ∏ exp(Δ_{t−k}A), and state the non-cancellation condition as
  something you *measured* on the trained model.

### Step 5 — PQC-transition testbed with labelled attacks (RQ1)
Goal: the **same attacks** delivered over classical, hybrid and pure-PQC TLS, so crypto is the only thing that changes.

1. **Lab (isolated Docker network on the server, no internet egress for attack containers):**
   - Servers: nginx built against **OpenSSL ≥ 3.5** (native ML-KEM/ML-DSA; X25519MLKEM768 is in its default key-share
     list) serving a small web app plus an API. One container per crypto mode:
     `classical` (`ssl_ecdh_curve X25519`), `hybrid` (`X25519MLKEM768`), `pqc` (`MLKEM768`, ML-DSA-65 certificates).
     QUIC/HTTP3 via a quiche/ngtcp2 build for a QUIC variant.
   - Benign clients: curl (OpenSSL 3.5) and headless Chromium running browsing scripts at realistic rates.
   - Attackers (same tools for all three modes): `hydra` HTTPS brute force, `sqlmap`, `nikto`/`ffuf` web scanning,
     `slowhttptest` (slow DoS), an HTTPS C2 beacon (periodic small requests), bulk exfiltration over HTTPS, TLS
     handshake flood.
2. **Labels:** an orchestrator script starts and stops each attacker container and logs (container IP, start, end, family).
   Flows are labelled by attacker IP and time window. Benign traffic runs throughout.
3. **Capture and features:** `tcpdump` on the bridge, then NFStream with a plugin that adds the four PQC features from
   the manuscript computed from packets: ClientHello size, negotiated key-share group ID, certificate-chain bytes,
   handshake round trips / bytes ratio, plus `crypto ∈ {classical, hybrid, pqc}`. Write one CSV per run.
4. **Schedule:** instead of 0/10/30/60/100 %, use the share of post-quantum-protected HTTPS over time from Cloudflare
   Radar as the per-task PQC share (`--pqc_schedule`), plus two new shift types: hybrid → pure, and a **downgrade**
   task where the attacker forces classical.
5. Run Step 3 with `--stream pqc --csv <testbed csvs> --pqc_schedule <shares>`.
6. Publish the PCAPs and CSVs (Zenodo DOI). This is a genuine dataset contribution: no public labelled
   attack-over-PQC-TLS corpus exists yet.

Effort: about 2 weeks. I can write the compose file, orchestrator and NFStream plugin once I have the server.

### Step 6 — Constrained multi-agent response on CybORG CAGE-4 (RQ3)
1. Install CAGE-4 (`github.com/cage-challenge/cage-challenge-4`). It has five blue agents defending separate network zones
   with communication limits, which matches the segment-agent story directly.
2. **Constraint:** cost = green-user service disruption caused by blue actions (blocking/restoring hosts that serve
   green users) plus unnecessary restores. Constraint: expected episode cost ≤ ε. Pick ε from the rule-based blue
   agent's cost.
3. **Baselines** from PKU-Alignment's Safe-Policy-Optimization (official implementations of Gu et al.): **MACPO** and
   **MAPPO-Lagrangian**, plus IPPO-Lagrangian, MAPPO (unconstrained), the CAGE-4 rule-based blue agent and H-MARL if its
   code is available.
4. **Your method:** MACPO where the trust-region metric in the conjugate-gradient step is the policy Fisher mixed with a
   consolidation Fisher of the policy's own previous-phase parameters (β ∈ [0, 1]). This makes the "unified FIM" well
   defined: both matrices act on the **same** policy parameters. Add the adaptive β (cosine similarity between the
   gradients of the old-phase and new-phase objectives).
5. **Continual RL:** a sequence of red strategies and phases (CAGE-4 Mission A → B, then different red-agent variants)
   as tasks. Measure policy forgetting on earlier phases.
6. **Scale:** 5 agents (native), then procedurally larger topologies (8 / 16 / 32 agents) with the CybORG scenario
   generator.
7. **Report:** IQM and stratified-bootstrap CIs over ≥ 10 seeds (`rliable`), violation rates with Clopper–Pearson 95 %
   bounds, cost–return curves during training.

Effort: about 3 weeks; the biggest part is the cost wrapper and connecting to the Safe-MARL code.

### Step 7 — Threat model (RQ4)
1. **Problem-space evasion** against the detector: perturb only what the attacker controls (request timing, padding,
   splitting, crypto mode, i.e. forcing hybrid or pure PQC) under domain constraints. Show unconstrained PGD only as an
   upper bound. Use the FGSM/C&W code in `CV/stochastic-games-defense-models.ipynb` as the starting point, plus
   AutoAttack for the bound.
2. **Consolidation hijacking (new attack):** poison a fraction of task-t traffic so that the parameters the attacker
   needs later get *low* Fisher mass, then evade at task t+1. Compare diag vs layerblock susceptibility and test a
   mitigation (robust Fisher estimation: trimmed mean of per-sample scores).
3. **Replay poisoning** of the reservoir buffer (adapt `CV/poisoning-10.ipynb`).
4. **Adversarial red policy** trained against the frozen blue team in CAGE-4 (Gleave et al. 2020) and observation
   perturbations on blue agents. Report constraint violations under attack.
5. Gradient-masking checklist (Carlini et al. 2019). **Remove** the manuscript's claim that structured EWC raises PGD
   robustness by about 20 pp unless it survives AutoAttack and black-box checks.

### Step 8 — Reporting standard (all steps)
- 10 seeds; mean with 95 % CI everywhere; macro-F1, per-class recall and FPR at fixed TPR (not accuracy alone).
- Every table and figure produced by a script from the result JSONs; the repo tagged and archived on Zenodo at submission.
- Compute budget table: GPU-hours, Fisher memory and time per consolidation.

### Timeline
| Week | Work |
|---|---|
| 1 | Step 0–2 (access, data, re-extraction started) |
| 2–3 | Step 3 runs + Step 4; decision gate on the Fisher claim |
| 2–4 | Step 5 testbed (in parallel) |
| 4–7 | Step 6 CAGE-4 safe MARL |
| 7–8 | Step 7 attacks |
| 9–10 | Writing, internal review, arXiv + Zenodo, submit to ESWA |

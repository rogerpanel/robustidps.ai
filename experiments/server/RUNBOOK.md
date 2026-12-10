# Runbook

## Recommended: Google Colab (GPU)
1. Open the notebook in Colab: **File → Open notebook → GitHub**, enter `rogerpanel/robustidps.ai`, pick branch
   `claude/inspiring-planck-yo7bu7`, open `experiments/colab/PQC_experiments.ipynb`.
   (Direct link, if it resolves the branch: https://colab.research.google.com/github/rogerpanel/robustidps.ai/blob/claude/inspiring-planck-yo7bu7/experiments/colab/PQC_experiments.ipynb)
2. **Runtime → Change runtime type → T4 GPU.**
3. In Colab **Secrets** (key icon), add `KAGGLE_USERNAME` and `KAGGLE_KEY` (or `KAGGLE_API_TOKEN`) with Notebook
   access on. Run the cells top to bottom with `STAGE = "preflight"`, then again with `"smoke"`. Upload each downloaded
   `results_*.tar.gz` to the chat. I'll confirm settings before you start `"e2"`.
4. For long stages, keep the tab open (free Colab disconnects idle sessions). If it disconnects, rerun all cells:
   finished runs are skipped because results live in `MyDrive/pqc_results`.

The Hetzner CPX32 (4 vCPU, 8 GB, no GPU) hosts robustidps.ai, so don't run experiments there. The SSH workflow below
is for a separate server (for example a temporary hourly Hetzner CCX instance, deleted afterwards).

---

# Server runbook (SSH from your MacBook)

Each block below is typed in your **Mac terminal**. Replace `USER@SERVER` with your Hetzner login (e.g. `root@1.2.3.4`).
Commands that run on the server are wrapped in `ssh USER@SERVER '...'`; you can equally SSH in and type the inner part.
Every stage is safe to rerun.

## 1. Code (once; repeat the pull whenever I push changes)
```bash
ssh USER@SERVER 'mkdir -p ~/pqc && cd ~/pqc && (test -d robustidps.ai || git clone https://github.com/rogerpanel/robustidps.ai.git) && cd robustidps.ai && git fetch origin claude/inspiring-planck-yo7bu7 && git checkout claude/inspiring-planck-yo7bu7 && git pull'
```

## 2. Python environment, then a hardware check
```bash
ssh USER@SERVER 'cd ~/pqc/robustidps.ai && bash experiments/server/run_stage.sh setup'
```
```bash
ssh USER@SERVER 'cd ~/pqc/robustidps.ai && bash experiments/server/run_stage.sh check'
```
Paste the `check` output into the chat (GPU, CUDA, cores, disk, RAM).

## 3. Data from Kaggle
Copy your Kaggle token from the Mac (Kaggle → Settings → API → Create New Token saves it as `~/Downloads/kaggle.json`):
```bash
ssh USER@SERVER 'mkdir -p ~/.kaggle' && scp ~/Downloads/kaggle.json USER@SERVER:~/.kaggle/ && ssh USER@SERVER 'chmod 600 ~/.kaggle/kaggle.json'
```
Find the exact dataset slugs (the notebooks mount them as `poisoning-i` and `integrated-cloud-security-3datasets-ics3d`):
```bash
ssh USER@SERVER '~/pqc/robustidps.ai/experiments/.venv/bin/kaggle datasets list --user rogernickanaedevha'
```
Download (replace SLUG with the one listed, e.g. `rogernickanaedevha/poisoning-i`):
```bash
ssh USER@SERVER 'mkdir -p ~/pqc/data && cd ~/pqc/data && ~/pqc/robustidps.ai/experiments/.venv/bin/kaggle datasets download -d SLUG --unzip && ls -lh'
```
If the CSV names differ from `CIC_IoT_M3.csv CSE-CIC_2018.csv UNSW_TON_IoT.csv`, edit the `CSVS=` line in
`~/pqc/robustidps.ai/experiments/server/stage.env` on the server (it is created by `setup` and is not tracked by git).

## 4. Preflight (minutes, CPU): tells me what is actually in the data
```bash
ssh USER@SERVER 'cd ~/pqc/robustidps.ai && bash experiments/server/run_stage.sh preflight'
```

## 5. Smoke test (about 5–20 min): one timed real run per Fisher variant
```bash
ssh USER@SERVER 'cd ~/pqc/robustidps.ai && bash experiments/server/run_stage.sh smoke'
```
It runs in the background, so you can disconnect. Check whether it has finished:
```bash
ssh USER@SERVER 'cd ~/pqc/robustidps.ai && bash experiments/server/run_stage.sh status'
```

## 6. Send me the results
```bash
ssh USER@SERVER 'cd ~/pqc/robustidps.ai && bash experiments/server/run_stage.sh pack'
```
```bash
scp 'USER@SERVER:~/pqc/robustidps.ai/experiments/results_*.tar.gz' ~/Downloads/
```
Upload the newest `results_*.tar.gz` to the chat. It holds JSON results and logs only (kilobytes to a few MB, no data).

**Stop after step 6 the first time.** From the preflight and smoke results I'll check the label mapping, the shared
features and the run time, adjust `stage.env` and the code if needed, and push. Then:

## 7. Main grid (hours to a day or two, depending on the GPU)
```bash
ssh USER@SERVER 'cd ~/pqc/robustidps.ai && git pull && bash experiments/server/run_stage.sh e2'
```
Check progress with `status` (step 5) whenever you like. If the server reboots or a run crashes, start the same stage
again: finished runs are skipped. When `status` shows all runs finished, repeat step 6.

## 8. Follow-up grids (after I tell you the chosen lambda)
Set `LAM=` in `stage.env`, then run `e1`, `e2a` and `e2f` the same way as `e2`, one after another, packing after each.

## Useful extras
- Stop everything: `ssh USER@SERVER 'pkill -f "parallel -j"; pkill -f pqc_safe_cl.run_cl'`
- Watch a grid live: `ssh USER@SERVER 'tail -f ~/pqc/robustidps.ai/experiments/logs/e2.log'`
- Logs and results stay on the server under `experiments/logs` and `experiments/results`; `git pull` never touches them.

#!/usr/bin/env bash
# One command per stage, run on the Hetzner server from the repo root:
#   bash experiments/server/run_stage.sh <stage>
# Stages (in order): setup  check  preflight  smoke  e2  status  pack
#                    later: e1  e2a  e2f   (need LAM in stage.env, chosen from e2)
# Long stages (smoke, e2, e1, e2a, e2f) run in the background with nohup, so you can
# close the SSH session; check progress with the `status` stage.
# Settings: experiments/server/stage.env (created by `setup`; edit it once).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
EXP="$REPO/experiments"
ENV_FILE="$EXP/server/stage.env"
OUT="$EXP/results"
LOGS="$EXP/logs"
mkdir -p "$OUT" "$LOGS"

if [[ ! -f "$ENV_FILE" ]]; then
  cat > "$ENV_FILE" <<'EOF'
# Edit these, then rerun the stage. Paths may use ~.
DATA_DIR=~/pqc/data
# Space-separated CSV file names inside DATA_DIR, in task order (cross-dataset stream).
CSVS="CIC_IoT_M3.csv CSE-CIC_2018.csv UNSW_TON_IoT.csv"
STREAM=cross_dataset
# GPU ids and concurrent runs per GPU.
GPUS="0"
JOBS_PER_GPU=3
SEEDS=10
# Rows read per CSV (keep the first runs affordable; raise for the final tables).
NROWS=400000
# Lambda chosen from e2 (needed for e1/e2a/e2f).
LAM=100
EOF
fi
# shellcheck disable=SC1090
source "$ENV_FILE"
DATA_DIR="${DATA_DIR/#\~/$HOME}"
CSV_PATHS=""
for f in $CSVS; do CSV_PATHS="$CSV_PATHS $DATA_DIR/$f"; done
NGPU=$(wc -w <<< "$GPUS")
JOBS=$(( NGPU * JOBS_PER_GPU ))
VENV="$EXP/.venv"
act() { source "$VENV/bin/activate"; cd "$EXP"; }

run_grid() {   # $1 = preset name
  act
  export OMP_NUM_THREADS=4 MKL_NUM_THREADS=4   # stop concurrent runs fighting over CPU cores
  local jobs="$LOGS/jobs_$1.txt"
  python -m pqc_safe_cl.sweep --preset "$1" --stream "$STREAM" --csv $CSV_PATHS --seeds "$SEEDS" \
      --lam "$LAM" --gpus $GPUS --out "$OUT" --extra "--nrows $NROWS" > "$jobs"
  echo "$(wc -l < "$jobs") runs queued for $1 ($JOBS at a time). Log: $LOGS/$1.log"
  # --resume-failed lets you rerun the same stage after a crash/reboot without redoing finished runs.
  nohup parallel -j "$JOBS" --joblog "$LOGS/joblog_$1.tsv" --resume-failed \
      < "$jobs" > "$LOGS/$1.log" 2>&1 &
  echo "started in background (pid $!). Check with: bash experiments/server/run_stage.sh status"
}

case "${1:-}" in
  setup)
    SUDO=""; [[ $EUID -ne 0 ]] && SUDO=sudo
    command -v parallel >/dev/null && python3 -c "import ensurepip" 2>/dev/null \
      || { $SUDO apt-get update && $SUDO apt-get install -y parallel python3-venv python3-pip; }
    python3 -m venv "$VENV"
    act
    pip install --upgrade pip
    pip install torch numpy pandas scikit-learn kaggle
    echo "setup done. Edit $ENV_FILE if your data paths differ."
    ;;
  check)
    act
    nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv || echo "nvidia-smi not found"
    python - <<'EOF'
import torch, platform, os
print("python", platform.python_version(), "| torch", torch.__version__, "| cuda available:", torch.cuda.is_available())
for i in range(torch.cuda.device_count()):
    print(" gpu", i, torch.cuda.get_device_name(i))
print("cpu cores:", os.cpu_count())
EOF
    df -h "$HOME" | tail -1; free -g | head -2
    ls -la "$DATA_DIR" || echo "DATA_DIR $DATA_DIR not found"
    ;;
  preflight)
    act
    python -I "$EXP/server/preflight.py" $CSV_PATHS --out "$OUT/preflight_report.json"
    echo "Upload $OUT/preflight_report.json to the chat (or run the pack stage)."
    ;;
  smoke)
    act
    mkdir -p "$OUT/smoke"
    {
      echo "== synthetic end-to-end =="
      python -m pqc_safe_cl.make_synthetic "$OUT/smoke"
      python -m pqc_safe_cl.run_cl --csv "$OUT/smoke/syn0.csv" "$OUT/smoke/syn1.csv" "$OUT/smoke/syn2.csv" \
          --method layerblock --epochs 1 --max_train_windows 2000 --out "$OUT/smoke/res"
      echo "== one real run per Fisher variant, timed (seed 0) =="
      for m in ft diag layerblock lowrank; do
        t0=$SECONDS
        python -m pqc_safe_cl.run_cl --stream "$STREAM" --csv $CSV_PATHS --nrows "$NROWS" \
            --method "$m" --lam 100 --seed 0 --diagnose --out "$OUT/smoke/real" 2>&1 \
          | grep -E "task |summary|Error|error" || true
        echo "$m took $(( SECONDS - t0 )) s"
      done
      echo "SMOKE DONE"
    } > "$LOGS/smoke.log" 2>&1 &
    echo "smoke running in background (pid $!). Log: $LOGS/smoke.log — wait for 'SMOKE DONE', then run pack."
    ;;
  e1|e2|e2a|e2f)
    run_grid "$1"
    ;;
  status)
    for g in smoke e1 e2 e2a e2f; do
      if [[ -f "$LOGS/joblog_$g.tsv" ]]; then
        total=$(wc -l < "$LOGS/jobs_$g.txt"); done_=$(( $(wc -l < "$LOGS/joblog_$g.tsv") - 1 ))
        failed=$(awk 'NR>1 && $7!=0' "$LOGS/joblog_$g.tsv" | wc -l)
        echo "$g: $done_/$total finished, $failed failed"
      fi
    done
    [[ -f "$LOGS/smoke.log" ]] && { echo "--- smoke.log (tail)"; tail -5 "$LOGS/smoke.log"; }
    nvidia-smi --query-gpu=utilization.gpu,memory.used --format=csv,noheader 2>/dev/null || true
    ;;
  pack)
    stamp=$(date +%Y%m%d_%H%M)
    tarball="$EXP/results_$stamp.tar.gz"
    # JSON results, reports, job logs and the tail of each run log; no data, no checkpoints.
    (cd "$EXP" && find results logs -type f \( -name '*.json' -o -name '*.tsv' -o -name '*.log' -o -name 'jobs_*.txt' \) \
        ! -path '*/smoke/syn*' -print0 | tar --null -czf "$tarball" --files-from=-)
    ls -lh "$tarball"
    echo "Copy it to your Mac:  scp <user>@<server>:$tarball ~/Downloads/   then upload it to the chat."
    ;;
  *)
    sed -n '2,9p' "$0"; exit 1 ;;
esac

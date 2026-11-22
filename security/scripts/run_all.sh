#!/usr/bin/env bash
# Повний прогін інструментів і зведення. Приклад: security/scripts/run_all.sh reports/before
set -uo pipefail
OUT="${1:-reports/current}"
security/scripts/run_sast.sh "$OUT"
security/scripts/run_sca.sh "$OUT"
security/scripts/run_secrets.sh "$OUT"
python3 security/summarize.py "$OUT" > "$OUT/summary.md"
cat "$OUT/summary.md"

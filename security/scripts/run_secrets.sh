#!/usr/bin/env bash
# Сканування секретів gitleaks: поточне дерево файлів і вся історія комітів.
set -uo pipefail
OUT="${1:-reports/current}"; mkdir -p "$OUT"
gitleaks detect --source . --no-git --redact --report-format json \
  --report-path "$OUT/gitleaks-files.json" --exit-code 0 \
  --config security/gitleaks.toml
gitleaks detect --source . --redact --report-format json \
  --report-path "$OUT/gitleaks-history.json" --exit-code 0 \
  --config security/gitleaks.toml
echo "Secrets: звіти у $OUT (gitleaks-files.json, gitleaks-history.json)"

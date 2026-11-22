#!/usr/bin/env bash
# SAST: Semgrep (публічні правила JavaScript + власні правила) та njsscan.
# Використання: security/scripts/run_sast.sh <каталог_звітів>   (запуск з кореня репозиторію)
set -uo pipefail
OUT="${1:-reports/current}"; mkdir -p "$OUT"
RULES_DIR=".tools/semgrep-rules"
RULES_COMMIT="8eb1ac1"   # закріплена версія набору правил для відтворюваності
if [ ! -d "$RULES_DIR" ]; then
  git clone -q https://github.com/semgrep/semgrep-rules "$RULES_DIR"
  git -C "$RULES_DIR" checkout -q "$RULES_COMMIT" 2>/dev/null || true
fi
EXCL=(--exclude node_modules --exclude 'app/app/assets/vendor' --exclude 'app/test' --exclude 'app/app/assets/js' --exclude '*.min.js')
semgrep --metrics=off --disable-version-check -q \
  --config "$RULES_DIR/javascript" --config security/semgrep/rgr-custom-rules.yml \
  "${EXCL[@]}" --json --output "$OUT/semgrep.json" app || true
njsscan --json -o "$OUT/njsscan.json" app/server.js app/app/routes app/app/data app/config app/app/views || true
echo "SAST: звіти у $OUT (semgrep.json, njsscan.json)"

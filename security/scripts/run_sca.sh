#!/usr/bin/env bash
# SCA: npm audit (лише production-залежності) + SBOM у форматі CycloneDX.
set -uo pipefail
OUT="${1:-reports/current}"; mkdir -p "$OUT"
( cd app && npm audit --omit=dev --json > "../$OUT/npm-audit.json" ) || true
( cd app && npx --yes @cyclonedx/cyclonedx-npm@1.19.3 --omit dev --output-format JSON \
     --output-file "../$OUT/sbom.cdx.json" ) || true
echo "SCA: звіти у $OUT (npm-audit.json, sbom.cdx.json)"

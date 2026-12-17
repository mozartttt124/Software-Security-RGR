#!/usr/bin/env python3
"""Критерій проходження (quality gate) конвеєра — варіант 5: «блокувати за наявності секрету в діффі».

Складання блокується (код виходу 1), якщо gitleaks знайшов секрет у змінах.
Додатково (захист у глибину) блокує за появи НОВИХ істинних знахідок SAST порівняно
з базовою лінією reports/before. Запуск: python3 security/gate.py <каталог_звітів>
"""
from __future__ import annotations
import json, sys
from pathlib import Path

def load(p):
    try: return json.loads(Path(p).read_text())
    except Exception: return None

def gate(report_dir: str) -> int:
    out = Path(report_dir)
    failed = False

    # Головний критерій варіанта 5: секрет у діффі (gitleaks на змінах).
    leaks = load(out / "gitleaks-diff.json") or load(out / "gitleaks-files.json") or []
    if leaks:
        print(f"::error::Quality gate: виявлено секрет у змінах ({len(leaks)} знахідк(и) gitleaks)")
        for l in leaks[:10]:
            print(f"  - {l.get('RuleID')} у {l.get('File')}:{l.get('StartLine')}")
        failed = True
    else:
        print("gitleaks: секретів у змінах не виявлено")

    # Додатковий запобіжник: нові знахідки SAST рівня ERROR відносно базової лінії.
    sg = load(out / "semgrep.json")
    if sg:
        errors = [r for r in sg.get("results", []) if r["extra"].get("severity") == "ERROR"]
        base = load("reports/before/semgrep.json") or {"results": []}
        base_ids = {(r["check_id"], r["path"]) for r in base.get("results", [])}
        new = [r for r in errors if (r["check_id"], r["path"]) not in base_ids]
        if new:
            print(f"::error::Quality gate: {len(new)} нових знахідок SAST рівня ERROR")
            for r in new[:10]:
                print(f"  - {r['check_id'].split('.')[-1]} у {r['path']}:{r['start']['line']}")
            failed = True
        else:
            print(f"SAST: нових знахідок рівня ERROR немає (усього ERROR: {len(errors)})")

    if failed:
        return 1
    print("Quality gate: пройдено")
    return 0

if __name__ == "__main__":
    sys.exit(gate(sys.argv[1] if len(sys.argv) > 1 else "reports/current"))

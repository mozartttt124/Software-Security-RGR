#!/usr/bin/env python3
"""Зведення звітів SAST/SCA/секретів в єдину таблицю.

Використання: python3 security/summarize.py reports/before > reports/before/summary.md
Також записує <каталог>/findings.csv. Якщо є security/triage.csv, додає вердикт тріажу
(ключ — tool|rule|file; номери рядків не входять до ключа, бо змінюються між прогонами).
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

SEV_ORDER = ["critical", "high", "error", "moderate", "medium", "warning", "low", "info"]


def load(p: Path):
    try:
        return json.loads(p.read_text())
    except Exception:
        return None


def semgrep(d):
    for r in (d or {}).get("results", []):
        meta = r["extra"].get("metadata", {})
        cwe = meta.get("cwe", "")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        yield dict(tool="semgrep", rule=r["check_id"].split(".")[-1], file=r["path"],
                   line=r["start"]["line"], severity=r["extra"]["severity"].lower(),
                   cwe=str(cwe).split(":")[0])


def njsscan(d):
    for sect in ("nodejs", "templates"):
        for rule, v in (d or {}).get(sect, {}).items():
            meta = v.get("metadata", {})
            for f in v.get("files", []):
                yield dict(tool="njsscan", rule=rule, file=f["file_path"],
                           line=f.get("match_lines", [0])[0], severity=meta.get("severity", "").lower(),
                           cwe=str(meta.get("cwe", "")).split(":")[0].upper())


def npm_audit(d):
    for name, v in (d or {}).get("vulnerabilities", {}).items():
        advisories = [x for x in v.get("via", []) if isinstance(x, dict)]
        cwe = ",".join(sorted({c for a in advisories for c in a.get("cwe", [])}))[:40]
        ids = ",".join(sorted({a.get("url", "").rsplit("/", 1)[-1] for a in advisories}))[:60]
        yield dict(tool="npm-audit", rule=f"{name}@{v.get('range', '')}", file="app/package-lock.json",
                   line=0, severity=v["severity"], cwe=cwe, extra=ids,
                   direct="так" if v.get("isDirect") else "ні")


def gitleaks(d, scope):
    for r in d or []:
        yield dict(tool=f"gitleaks-{scope}", rule=r["RuleID"], file=r["File"], line=r["StartLine"],
                   severity="high", cwe="CWE-798", extra=r.get("Commit", "")[:8])


def main(out_dir: str):
    out = Path(out_dir)
    rows = []
    rows += list(semgrep(load(out / "semgrep.json")))
    rows += list(njsscan(load(out / "njsscan.json")))
    rows += list(npm_audit(load(out / "npm-audit.json")))
    rows += list(gitleaks(load(out / "gitleaks-files.json"), "files"))
    rows += list(gitleaks(load(out / "gitleaks-history.json"), "history"))

    triage = {}
    tp = Path("security/triage.csv")
    if tp.exists():
        for t in csv.DictReader(tp.open(encoding="utf-8")):
            triage[t["key"]] = t
    for r in rows:
        r["key"] = f"{r['tool'].split('-')[0] if r['tool'].startswith('gitleaks') else r['tool']}|{r['rule']}|{r['file']}"
        t = triage.get(r["key"], {})
        r["verdict"] = t.get("verdict", "")
        r["link"] = t.get("link", "")

    fields = ["tool", "rule", "file", "line", "severity", "cwe", "verdict", "link", "key"]
    with (out / "findings.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    print(f"# Зведення знахідок: {out_dir}\n")
    by_tool = Counter(r["tool"] for r in rows)
    print("| Інструмент | Знахідок | За рівнем |\n|---|---|---|")
    for tool in sorted(by_tool):
        sev = Counter(r["severity"] for r in rows if r["tool"] == tool)
        sev_s = ", ".join(f"{k}: {sev[k]}" for k in SEV_ORDER if sev.get(k))
        print(f"| {tool} | {by_tool[tool]} | {sev_s} |")
    print(f"| **Разом** | **{len(rows)}** | |\n")
    if any(r["verdict"] for r in rows):
        v = Counter(r["verdict"] or "без тріажу" for r in rows)
        print("Тріаж: " + ", ".join(f"{k}: {n}" for k, n in v.most_common()) + "\n")
    print("| Інструмент | Правило / пакет | Файл:рядок | Рівень | CWE | Вердикт |\n|---|---|---|---|---|---|")
    for r in sorted(rows, key=lambda r: (r["tool"], SEV_ORDER.index(r["severity"]) if r["severity"] in SEV_ORDER else 9, r["file"], r["line"])):
        print(f"| {r['tool']} | {r['rule']} | {r['file']}:{r['line']} | {r['severity']} | {r['cwe']} | {r['verdict']} {r['link']} |")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "reports/current")

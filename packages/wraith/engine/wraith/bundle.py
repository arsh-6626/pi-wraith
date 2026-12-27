"""Submission bundle validation and submission tracker.

A packet can look complete and still fail on a platform: a PoC that imports the
harness, a directive left in the payload, a missing executable bit, or a
report header that still says ``HEAD``.  This module checks those mechanics
before a human sends anything and records the report ID / status afterwards.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from .prove import LEVEL_ORDER
from .util import now, read_json, write_json

WRATH_RE = re.compile(r"(^|\s)(?:import\s+wraith|from\s+wraith\b)|<!--\s*wraith:", re.I)
PLACEHOLDER_RE = re.compile(r"\b(TBD|HEAD|CVE-YYYY-NNNNN|state the commit/tag you tested)\b")


def check_poc(poc_dir: Path) -> list[dict]:
    findings = []
    if not poc_dir.is_dir():
        findings.append({"level": "error", "code": "missing_poc",
                         "message": f"missing PoC directory: {poc_dir}"})
        return findings
    files = [p for p in poc_dir.rglob("*") if p.is_file()]
    code = [p for p in files if p.suffix.lower() in (".py", ".js", ".mjs", ".ts", ".sh", ".go")]
    for p in code:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if WRATH_RE.search(text):
            findings.append({"level": "error", "code": "wraith_import_or_directive",
                             "path": str(p.relative_to(poc_dir)),
                             "message": "PoC contains a WRAITH import or directive marker"})
    run_sh = poc_dir / "run.sh"
    if not run_sh.exists():
        findings.append({"level": "error", "code": "missing_run_sh",
                         "message": "PoC has no run.sh"})
    elif not os.access(run_sh, os.X_OK):
        findings.append({"level": "warning", "code": "run_sh_not_executable",
                         "message": "run.sh is not executable (chmod +x)"})
    if not any(p.name in ("expected.txt", "poc-run.txt") for p in files):
        findings.append({"level": "warning", "code": "missing_expected_output",
                         "message": "no expected.txt or poc-run.txt in PoC"})
    return findings


def validate(run_dir: Path) -> dict:
    run_dir = Path(run_dir)
    findings: list[dict] = []
    proofs = read_json(run_dir / "proof.json", []) or []
    proof = max(proofs, key=lambda p: (
        LEVEL_ORDER.index(p.get("level", "P0")), p.get("cvss_score") or 0)) if proofs else {}
    plan_id = str(proof.get("plan_id") or "")
    pocs = []
    base = run_dir / "poc"
    if plan_id and (base / plan_id).is_dir():
        pocs.append(base / plan_id)
    elif base.is_dir() and (base / "poc.py").is_file():
        pocs.append(base)
    if not pocs and base.is_dir():
        pocs = [p for p in base.iterdir() if p.is_dir()]
    if not pocs:
        findings.append({"level": "error", "code": "missing_poc", "message": "no PoC directory found"})
    for poc in pocs:
        findings.extend(check_poc(poc))
    for name in ("advisory.md", "cve.json", "disclosure-gate.json"):
        if not (run_dir / name).exists() and not (run_dir / "packet" / name).exists():
            findings.append({"level": "warning", "code": "missing_file",
                             "path": name, "message": f"missing {name}"})
    adv = (run_dir / "advisory.md")
    if adv.exists():
        text = adv.read_text(encoding="utf-8", errors="replace")
        if "TBD" in text and "Report sent" in text:
            findings.append({"level": "info", "code": "disclosure_timeline_tbd",
                             "message": "disclosure timeline still has TBD entries"})
        m = re.search(r"Affected version:\*?\*?\s*([^\n]+)", text)
        if m and PLACEHOLDER_RE.search(m.group(1)):
            findings.append({"level": "warning", "code": "placeholder_version",
                             "message": f"affected version looks like a placeholder: {m.group(1)[:80]}"})
    sub = run_dir / "packet" / "SUBMISSION.md"
    if sub.exists():
        stext = sub.read_text(encoding="utf-8", errors="replace")
        for need in ("Affected", "Vector", "Weakness"):
            if need.lower() not in stext.lower():
                findings.append({"level": "warning", "code": "missing_report_field",
                                 "field": need, "message": f"SUBMISSION.md lacks {need}"})
    cve_path = run_dir / "cve.json"
    if cve_path.exists():
        try:
            cve = json.loads(cve_path.read_text(encoding="utf-8"))
            if "CVE-YYYY-NNNNN" in json.dumps(cve):
                findings.append({"level": "info", "code": "cve_id_placeholder",
                                 "message": "cve.json still uses the CVE-YYYY-NNNNN template"})
        except json.JSONDecodeError:
            findings.append({"level": "error", "code": "invalid_cve_json",
                             "message": "cve.json is not valid JSON"})
    errors = [f for f in findings if f["level"] == "error"]
    warnings = [f for f in findings if f["level"] == "warning"]
    return {
        "checked_at": now(),
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "findings": findings,
    }


def record_submission(run_dir: Path, *, report_id: str, url: str = "",
                      status: str = "submitted", channel: str = "",
                      notes: str = "") -> dict:
    run_dir = Path(run_dir)
    event = {
        "t": now(),
        "report_id": report_id,
        "url": url,
        "status": status,
        "channel": channel,
        "notes": notes,
    }
    path = run_dir / "submissions.jsonl"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, ensure_ascii=False) + "\n")
    disp = read_json(run_dir / "disposition.json", {"run_id": run_dir.name, "events": []}) or {}
    disp.setdefault("events", []).append({
        "t": now(), "status": status, "by": "submission-tracker",
        "note": f"{channel or 'report'} {report_id} {url}".strip(),
        "ref": report_id,
    })
    disp["current"] = status
    write_json(run_dir / "disposition.json", disp)
    return {"event": event, "tracker": str(path), "count": sum(
        1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())}


def submission_status(ledger: Path) -> list[dict]:
    if not ledger.exists():
        return []
    out = []
    for line in ledger.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out

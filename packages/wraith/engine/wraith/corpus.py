"""Disposition corpus: the labeled asset the research produces.

Every run ends with a maintainer outcome (fixed / rejected / duplicate /
no-response). Individually those are emails; aggregated they are the only
ground truth about which static paths are real, which targets yield, and which
tactics get fixed. This is the metric that compounds.
"""
from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

from .prove import LEVEL_ORDER
from .util import read_json

ACCEPT = {"fixed", "acknowledged"}
REJECT = {"rejected", "wontfix", "disputed"}
PENDING = {"reported", "no-response"}


@dataclass
class Entry:
    run_id: str
    target: str
    tactic: str = ""
    level: str = "P0"
    cvss: float = 0.0
    state: str = "open"
    days_open: float | None = None
    stopped: str = ""
    events: list = field(default_factory=list)
    cve: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _target_name(target: dict) -> str:
    repo = (target.get("manifest") or {}).get("repo_url") or target.get("origin") or target.get("root") or "?"
    return repo.rstrip("/").split("/")[-1].replace(".git", "")


def _days_between(a: str, b: str | None) -> float | None:
    try:
        t0 = datetime.fromisoformat(a.replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(b.replace("Z", "+00:00")) if b else datetime.now(timezone.utc)
        return round((t1 - t0).total_seconds() / 86400, 1)
    except Exception:
        return None


def collect(runs_root: Path) -> list[Entry]:
    entries: list[Entry] = []
    if not runs_root.exists():
        return entries
    for run_dir in sorted(p for p in runs_root.iterdir() if p.is_dir()):
        proofs = read_json(run_dir / "proof.json", []) or []
        proof = max(proofs, key=lambda p: (LEVEL_ORDER.index(p.get("level", "P0")), p.get("cvss_score", 0))) if proofs else {}
        disp = read_json(run_dir / "disposition.json", {}) or {}
        target = read_json(run_dir / "target.json", {}) or {}
        manifest = read_json(run_dir / "manifest.json", {}) or {}
        events = disp.get("events", [])
        state = disp.get("current", "open")
        first = events[0]["t"] if events else manifest.get("started")
        last = events[-1]["t"] if events else None
        pursuit = read_json(run_dir / "pursuit.json", {}) or {}
        cve = read_json(run_dir / "cve.json", {}) or {}
        cve_id = (cve.get("cveMetadata") or {}).get("cveId", "")
        entries.append(Entry(
            run_id=run_dir.name,
            target=_target_name(target),
            tactic=proof.get("tactic", ""),
            level=proof.get("level", "P0"),
            cvss=float(proof.get("cvss_score") or 0.0),
            state=state,
            days_open=_days_between(first, last) if first else None,
            stopped=pursuit.get("stop_reason", "") or "legacy-pre-instrumentation",
            events=events,
            cve=cve_id if cve_id and cve_id != "CVE-YYYY-NNNNN" else "",
        ))
    return entries


def summarize(entries: list[Entry]) -> dict:
    by_tactic: dict[str, dict] = {}
    for e in entries:
        t = by_tactic.setdefault(e.tactic or "none", {"n": 0, "accepted": 0, "rejected": 0,
                                                      "pending": 0, "open": 0})
        t["n"] += 1
        if e.state in ACCEPT:
            t["accepted"] += 1
        elif e.state in REJECT:
            t["rejected"] += 1
        elif e.state in PENDING:
            t["pending"] += 1
        else:
            t["open"] += 1
    for t in by_tactic.values():
        decided = t["accepted"] + t["rejected"]
        t["fix_acceptance"] = round(t["accepted"] / decided, 3) if decided else None

    decided_all = [e for e in entries if e.state in ACCEPT | REJECT]
    overall = (round(sum(1 for e in decided_all if e.state in ACCEPT) / len(decided_all), 3)
               if decided_all else None)
    days = [e.days_open for e in entries if e.state in ACCEPT and e.days_open is not None]
    by_reason: dict[str, int] = {}
    for e in entries:
        by_reason[e.stopped or "unknown"] = by_reason.get(e.stopped or "unknown", 0) + 1
    return {
        "runs": len(entries),
        "by_stop_reason": by_reason,
        "findings_p3_plus": sum(1 for e in entries if LEVEL_ORDER.index(e.level) >= 3),
        "dispositions": {
            "accepted": sum(1 for e in entries if e.state in ACCEPT),
            "rejected": sum(1 for e in entries if e.state in REJECT),
            "pending": sum(1 for e in entries if e.state in PENDING),
            "open": sum(1 for e in entries if e.state not in ACCEPT | REJECT | PENDING),
        },
        "fix_acceptance": overall,
        "median_days_to_fix": sorted(days)[len(days) // 2] if days else None,
        "by_tactic": by_tactic,
    }


def render(entries: list[Entry]) -> str:
    s = summarize(entries)
    lines = [
        f"runs: {s['runs']}   P3+: {s['findings_p3_plus']}   "
        f"fix-acceptance: {s['fix_acceptance'] if s['fix_acceptance'] is not None else 'n/a'}   "
        f"median days to fix: {s['median_days_to_fix'] if s['median_days_to_fix'] is not None else 'n/a'}",
        "",
        f"{'target':<24} {'level':<4} {'tactic':<12} {'state':<12} {'stopped':<24} cve",
        "-" * 88,
    ]
    for e in sorted(entries, key=lambda x: (-LEVEL_ORDER.index(x.level), -x.cvss, x.target)):
        lines.append(f"{e.target[:23]:<24} {e.level:<4} {e.tactic[:11]:<12} {e.state:<12} "
                     f"{(e.stopped or '-')[:23]:<24} {e.cve}")
    if s["by_tactic"]:
        lines += ["", "by tactic:", f"  {'tactic':<16}{'n':>3}{'acc':>5}{'rej':>5}{'pend':>6}{'accept%':>9}"]
        for k, v in sorted(s["by_tactic"].items()):
            acc = f"{v['fix_acceptance']*100:.0f}%" if v["fix_acceptance"] is not None else "-"
            lines.append(f"  {k[:15]:<16}{v['n']:>3}{v['accepted']:>5}{v['rejected']:>5}{v['pending']:>6}{acc:>9}")
    return "\n".join(lines)


def to_csv(entries: list[Entry]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["run_id", "target", "level", "cvss", "tactic", "state", "days_open", "cve"])
    for e in entries:
        w.writerow([e.run_id, e.target, e.level, e.cvss, e.tactic, e.state,
                    e.days_open if e.days_open is not None else "", e.cve])
    return buf.getvalue()

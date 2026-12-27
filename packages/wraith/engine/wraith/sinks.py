"""Per-run sink coverage: distinguish breadth from one sink tried many ways.

The proof file records every trial, so a run can look rich while only ever
touching one ``(tool, tactic/boundary)`` pair.  This module aggregates the
planned sinks and graded trials into ``sink_coverage.json``.
"""
from __future__ import annotations

from pathlib import Path

from .prove import LEVEL_ORDER
from .util import now, read_json, read_jsonl, write_json


def _sink_key(obj: dict) -> tuple[str, str]:
    return (str(obj.get("tool") or ""), str(obj.get("tactic") or ""))


def compute_sink_coverage(run_dir: Path) -> dict:
    run_dir = Path(run_dir)
    plans = read_jsonl(run_dir / "plans.jsonl")
    proofs = read_json(run_dir / "proof.json", []) or []
    boot = read_json(run_dir / "boot.json", {}) or {}
    tool_names = [str(t.get("name") or "") for t in (boot.get("tools") or [])
                  if isinstance(t, dict) and t.get("name")]
    planned: dict[tuple[str, str], dict] = {}
    for p in plans:
        if not isinstance(p, dict):
            continue
        key = _sink_key(p)
        if not key[0] or not key[1]:
            continue
        entry = planned.setdefault(key, {
            "tool": key[0], "tactic": key[1], "sink": p.get("sink") or "",
            "planned_plans": 0, "finding_ids": [], "sources": [],
        })
        entry["planned_plans"] += 1
        fid = str(p.get("finding_id") or "")
        if fid and fid not in entry["finding_ids"]:
            entry["finding_ids"].append(fid)
        notes = str(p.get("notes") or "")
        src = "matrix" if notes.startswith("matrix probe") or fid.startswith("MATRIX-") else (
            "bounds" if p.get("finding_id", "").startswith("BOUND-") else "static")
        if src not in entry["sources"]:
            entry["sources"].append(src)

    tested: dict[tuple[str, str], dict] = {}
    for pr in proofs:
        if not isinstance(pr, dict):
            continue
        key = _sink_key(pr)
        if not key[0] or not key[1]:
            continue
        level = str(pr.get("level") or "P0")
        e = tested.setdefault(key, {
            "tool": key[0], "tactic": key[1], "trials": 0,
            "best_level": "P0", "best_cvss": 0.0, "strategies": [],
            "proofs": 0, "status": "tried",
        })
        e["trials"] += 1
        e["proofs"] += 1
        if LEVEL_ORDER.index(level) > LEVEL_ORDER.index(e["best_level"]):
            e["best_level"] = level
        cvss = float(pr.get("cvss_score") or 0)
        if cvss > e["best_cvss"]:
            e["best_cvss"] = cvss
        st = str(pr.get("strategy") or "")
        if st and st not in e["strategies"]:
            e["strategies"].append(st)

    rows: list[dict] = []
    all_keys = list(dict.fromkeys(list(planned) + list(tested)))
    for key in all_keys:
        row = dict(planned.get(key) or {"tool": key[0], "tactic": key[1],
                                        "sink": "", "planned_plans": 0,
                                        "finding_ids": [], "sources": ["unplanned"]})
        t = tested.get(key)
        if t:
            row.update({k: v for k, v in t.items() if k not in ("tool", "tactic")})
            row["status"] = ("proven" if LEVEL_ORDER.index(t["best_level"]) >= 4 else "tried")
        else:
            row.update({"trials": 0, "best_level": "P0", "best_cvss": 0.0,
                        "strategies": [], "proofs": 0, "status": "planned"})
        rows.append(row)

    rows.sort(key=lambda r: (-LEVEL_ORDER.index(str(r.get("best_level") or "P0")),
                             -float(r.get("best_cvss") or 0),
                             r.get("tool") or "", r.get("tactic") or ""))
    tested_keys = [k for k in all_keys if k in tested]
    proven = [k for k in tested_keys
              if LEVEL_ORDER.index(str(tested[k].get("best_level") or "P0")) >= 4]
    untested = [k for k in planned if k not in tested]
    tools_tested = sorted({k[0] for k in tested_keys})
    return {
        "run_id": run_dir.name,
        "generated_at": now(),
        "summary": {
            "tools_available": len(tool_names),
            "tools_tested": len(tools_tested),
            "planned_plans": len(plans),
            "proofs": len(proofs),
            "distinct_sinks_planned": len(planned),
            "distinct_sinks_tested": len(tested_keys),
            "distinct_sinks_proven": len(proven),
            "untested_planned_sinks": len(untested),
            "single_sink_run": len(tested_keys) <= 1,
            "proven_sinks": [f"{k[0]}:{k[1]}" for k in proven],
            "untested_sinks": [f"{k[0]}:{k[1]}" for k in untested],
        },
        "sinks": rows,
    }


def write_sink_coverage(run_dir: Path) -> dict:
    out = compute_sink_coverage(run_dir)
    write_json(Path(run_dir) / "sink_coverage.json", out)
    return out

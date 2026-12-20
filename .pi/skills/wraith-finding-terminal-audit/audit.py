#!/usr/bin/env python3
"""Terminal-finding audit: is every CIA axis proven and every escalation candidate blocked?

Usage:
    WRAITH_RUNS=<runs-root> python3 audit.py <run_id> --blockers <blockers.json>

Writes <run_dir>/terminal.json. Exit 0 when terminal, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ENGINE = Path(__file__).resolve().parents[3] / "packages" / "wraith" / "engine"
if str(ENGINE) not in sys.path:
    sys.path.insert(0, str(ENGINE))

from wraith.escalation import analyze  # noqa: E402
from wraith.util import write_json  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("run_id")
    ap.add_argument("--blockers", required=True)
    ap.add_argument("--out")
    args = ap.parse_args()

    runs_root = Path(os.environ.get("WRAITH_RUNS", Path.home() / ".wraith" / "runs"))
    run_dir = Path(args.run_id)
    if not run_dir.is_dir():
        run_dir = runs_root / args.run_id
    if not run_dir.is_dir():
        print(json.dumps({"error": f"run not found: {args.run_id}"}))
        return 1

    blockers = json.loads(Path(args.blockers).read_text(encoding="utf-8"))
    esc = analyze(run_dir)
    candidates = esc.get("candidates") or []
    unblocked = []
    covered = []
    for c in candidates:
        key = f"{c.get('axis')}:{c.get('tool')}"
        if key in blockers:
            covered.append({"candidate": key, "blocker": blockers[key]})
        else:
            unblocked.append(key)

    missing_axes = esc.get("missing") or []
    terminal = not missing_axes and not unblocked and esc.get("level") in ("P4", "P5")
    result = {
        "run_id": run_dir.name,
        "level": esc.get("level"),
        "cvss": esc.get("cvss"),
        "vector": esc.get("vector"),
        "cia_now": esc.get("cia_now"),
        "missing_axes": missing_axes,
        "terminal": terminal,
        "candidates_blocked": covered,
        "unblocked_candidates": unblocked,
        "blockers_file": str(Path(args.blockers).resolve()),
    }
    write_json(Path(args.out) if args.out else run_dir / "terminal.json", result)
    print(json.dumps(result, indent=2))
    return 0 if terminal else 1


if __name__ == "__main__":
    raise SystemExit(main())

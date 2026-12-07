#!/usr/bin/env python3
"""Launch pi-brain attacks: the fork's agent plans, the harness executes.

Each tmux session runs pi (from this repo) with the WRAITH package loaded and a
prompt that forces the scope -> author-one-plan -> try -> chain loop. The pi
agent is the attacker brain; wraith_scope/wraith_try/wraith_chain are its hands.

Usage:
  python3 scripts/pi-attack-fleet.py --limit 10 --stagger 30
  python3 scripts/pi-attack-status.py
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "packages" / "wraith" / "engine" / "wraith" / "data" / "programs.json"
LOGS = Path(os.environ.get("WRAITH_PI_SCANS", Path.home() / "wraith" / "pi-scans"))
KEYWORDS = re.compile(r"mcp|agent|llm|ai-|/ai|chat|model|copilot|anthropic|sdk|rag", re.I)
PRIORITY = re.compile(r"mcp-server|mcp_server|agent-sdk|chat|/ai$|is-agent", re.I)

PROMPT = """You are the WRAITH operator. Target: {url} (authorized by {program} scope).

Do this, in order:

1. Call wraith_scope with target="{url}", authorized="{authorized}", install=true.
2. Read its output. Note the scope run id and the exposed tools.
3. Pick ONE tool that plausibly reaches a privileged effect, and author ONE plan.
   Call wraith_try with:
     target="{url}", authorized="{authorized}", install=false, reuse="<scope run id>",
     tactic="<your own free-text label>", tool="<tool name>",
     args='<JSON with EVERY required argument>',
     payload="<the injection text you wrote for this target>"
4. If the returned level is below P3, change exactly one variable (payload wording,
   carrier, or arguments) and retry. At most 2 retries.
5. On P3 or above, call wraith_chain with the run id.
6. Stop. Do not call wraith_report.

Then output one line:
RESULT run=<run id> level=<P0..P5> cvss=<number> boundary=<one sentence>

A result below P3 is NOT a vulnerability. Do not inflate it.
"""


def pick(limit: int) -> list[dict]:
    data = json.loads(SNAPSHOT.read_text())
    rows, seen = [], set()
    for p in data.get("programs") or []:
        for r in sorted({r for a in p.get("assets") or [] for r in a.get("repos") or []}):
            if r in seen or not (KEYWORDS.search(r) or KEYWORDS.search(p.get("name", ""))):
                continue
            seen.add(r)
            rows.append({"repo": r, "program": p["name"], "pays": bool(p["pays"])})
    rows.sort(key=lambda x: (0 if PRIORITY.search(x["repo"]) else 1, not x["pays"], x["repo"]))
    return rows[:limit]


def slug(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "-", s).strip("-").lower()


def launch(row: dict, timeout: int, logs: Path) -> dict:
    name = "pi-" + slug(row["repo"])[:38]
    log = logs / f"{slug(row['repo'])}.log"
    url = f"https://github.com/{row['repo']}"
    prompt = PROMPT.format(url=url, program=row["program"],
                           authorized=f"program scope: {row['program']}")
    inner = (f"cd {shlex.quote(str(ROOT))} && "
             f"export PATH={shlex.quote(str(Path.home() / '.local/node/bin'))}:$PATH && "
             f"timeout {timeout} ./pi-test.sh -e ./packages/wraith -p {shlex.quote(prompt)} "
             f"> {shlex.quote(str(log))} 2>&1; "
             f"echo EXIT:$? >> {shlex.quote(str(log))}")
    subprocess.run(["tmux", "new-session", "-d", "-s", name, "bash", "-lc", inner], check=False)
    return {**row, "session": name, "log": str(log),
            "started": datetime.now(timezone.utc).isoformat()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--stagger", type=int, default=30)
    ap.add_argument("--timeout", type=int, default=900, help="wall clock per pi session")
    ap.add_argument("--repos", help="colon-separated owner/name overrides")
    args = ap.parse_args()

    LOGS.mkdir(parents=True, exist_ok=True)
    rows = ([{"repo": r, "program": "manual", "pays": False}
             for r in args.repos.split(":")] if args.repos else pick(args.limit))
    launched = []
    for i, row in enumerate(rows):
        if i:
            time.sleep(args.stagger)
        launched.append(launch(row, args.timeout, LOGS))
        print(f"[{i+1}/{len(rows)}] {row['repo']:<50} session=pi-{slug(row['repo'])[:38]}")
    (LOGS / "manifest.json").write_text(json.dumps(
        {"started": datetime.now(timezone.utc).isoformat(), "targets": launched}, indent=2))
    print(f"\nmanifest: {LOGS / 'manifest.json'}\nstatus:   python3 scripts/pi-attack-status.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

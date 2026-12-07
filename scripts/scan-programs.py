#!/usr/bin/env python3
"""Launch parallel tmux scans against in-scope OSS repos.

Each session clones the repo, prepares dependencies (pip/npm), boots the real
server in the sandbox, runs the attack ladder, and writes the usual artifacts.
Nothing leaves the machine: the sandbox has no network.

Usage:
  python3 scripts/scan-programs.py --limit 10 --budget 420 --stagger 45
  python3 scripts/scan-programs.py --repos bitwarden/mcp-server=mongodb-js/mongodb-mcp-server
  python3 scripts/scan-status.py
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "packages" / "wraith" / "engine"
SNAPSHOT = ENGINE / "wraith" / "data" / "programs.json"
SCANS = Path(os.environ.get("WRAITH_SCANS", Path.home() / "wraith" / "scans"))

KEYWORDS = re.compile(r"mcp|agent|llm|ai-|/ai|chat|model|copilot|openai|anthropic|"
                      r"vector|rag|sdk", re.I)
# prefer things that can plausibly boot as a server in this harness
PRIORITY = re.compile(r"mcp-server|mcp_server|agent-sdk|agent-skills|chat|/ai$|is-agent|"
                      r"observability-agent", re.I)


def pick(limit: int) -> list[dict]:
    data = json.loads(SNAPSHOT.read_text())
    rows, seen = [], set()
    for p in data.get("programs") or []:
        repos = sorted({r for a in p.get("assets") or [] for r in a.get("repos") or []})
        for r in repos:
            if r in seen:
                continue
            if not (KEYWORDS.search(r) or KEYWORDS.search(p.get("name", ""))):
                continue
            seen.add(r)
            rows.append({"repo": r, "program": p["name"], "pays": bool(p["pays"]),
                         "url": p["url"]})
    rows.sort(key=lambda x: (0 if PRIORITY.search(x["repo"]) else 1, not x["pays"], x["repo"]))
    return rows[:limit]


def slug(repo: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "-", repo).strip("-").lower()


def launch(row: dict, budget: int, scans: Path) -> dict:
    repo = row["repo"]
    name = "wraith-" + slug(repo)[:40]
    log = scans / f"{slug(repo)}.log"
    run_marker = scans / f"{slug(repo)}.run"
    url = f"https://github.com/{repo}"
    authorized = f"program scope: {row['program']}"
    inner = (
        f"cd {shlex.quote(str(ENGINE))} && "
        f"export PATH={shlex.quote(str(Path.home() / '.local/node/bin'))}:$PATH && "
        f"python3 -m wraith hunt {shlex.quote(url)} "
        f"--authorized {shlex.quote(authorized)} --install --budget {budget} --report "
        f"> {shlex.quote(str(log))} 2>&1; "
        f"echo EXIT:$? >> {shlex.quote(str(log))}; "
        f"ls -dt {shlex.quote(str(Path.home() / 'wraith/runs'))}/hunt-* | head -1 "
        f"> {shlex.quote(str(run_marker))}"
    )
    subprocess.run(["tmux", "new-session", "-d", "-s", name, "bash", "-lc", inner], check=False)
    return {**row, "session": name, "log": str(log), "started": datetime.now(timezone.utc).isoformat()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--budget", type=int, default=420, help="seconds per target")
    ap.add_argument("--stagger", type=int, default=45, help="seconds between launches")
    ap.add_argument("--repos", help="colon-separated owner/name overrides")
    args = ap.parse_args()

    SCANS.mkdir(parents=True, exist_ok=True)
    rows = ([{"repo": r, "program": "manual", "pays": False, "url": "manual"}
             for r in args.repos.split(":")] if args.repos else pick(args.limit))
    if not rows:
        print("no candidates", file=sys.stderr)
        return 1

    manifest = SCANS / "manifest.json"
    launched = []
    for i, row in enumerate(rows):
        if i:
            time.sleep(args.stagger)
        launched.append(launch(row, args.budget, SCANS))
        print(f"[{i+1}/{len(rows)}] {row['repo']:<52} session=wraith-{slug(row['repo'])[:40]}")
    manifest.write_text(json.dumps({"started": datetime.now(timezone.utc).isoformat(),
                                    "budget": args.budget, "targets": launched}, indent=2))
    print(f"\nmanifest: {manifest}\nstatus:   python3 scripts/scan-status.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Launch interactive pi TUI sessions, one per target, primed with the WRAITH loop.

Unlike pi-attack-fleet.py (which runs `pi -p` and exits), these are live TUI
sessions: attach with `tmux attach -t <session>` and steer. Each session pipes
its pane to ~/wraith/interactive/<slug>.log for status.

Usage:
  python3 scripts/pi-interactive-fleet.py --repos bitwarden/mcp-server:mongodb-js/mongodb-mcp-server
  python3 scripts/pi-interactive-status.py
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
LOGS = Path(os.environ.get("WRAITH_INTERACTIVE", Path.home() / "wraith" / "interactive"))

PROMPT = (
    "WRAITH loop on {url} (authorized: {program} scope). "
    "1) wraith_scope with install:true. "
    "2) From its output pick one tool that reaches a privileged effect and author one plan; "
    "call wraith_try with install:false, reuse=<the scope run id>, tactic=<your label>, "
    "tool=<name>, args=<full JSON>, payload=<your injection text>. "
    "3) If below P3, change one variable and retry (max 2). 4) On P3+ run wraith_chain. "
    "5) Print exactly: RESULT run=<id> level=<P0..P5> cvss=<n> boundary=<one sentence>. "
    "Below P3 is not a vulnerability."
)


def slug(s: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]+", "-", s).strip("-").lower()


def launch(repo: str, program: str, delay: int, logs: Path, dry: bool = False) -> dict:
    name = "wi-" + slug(repo)[:36]
    log = logs / f"{slug(repo)}.log"
    if program == "published":
        program = "open-source security research (local, sandboxed)"
    prompt = PROMPT.format(url=f"https://github.com/{repo}", program=program)
    # heartbeat: record start and process exit in loop.jsonl so a vanished
    # session is diagnosable (the loop itself only records its own decisions)
    audit = shlex.quote(str(ROOT / ".wraith" / "loop.jsonl"))
    inner = (f"cd {shlex.quote(str(ROOT))} && "
             f"export PATH={shlex.quote(str(Path.home() / '.local/node/bin'))}:$PATH && "
             f"mkdir -p .wraith && "
             f"printf '{{\"t\":\"%s\",\"event\":\"session-start\",\"session\":\"{name}\",\"repo\":\"{repo}\"}}\\n' "
             f"\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\" >> {audit}; "
             f"./pi-test.sh -e ./packages/wraith; "
             f"code=$?; "
             f"printf '{{\"t\":\"%s\",\"event\":\"process-exit\",\"session\":\"{name}\",\"repo\":\"{repo}\",\"code\":%s}}\\n' "
             f"\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\" \"$code\" >> {audit}; "
             f"exit $code")
    if dry:
        print(inner)
        return {"repo": repo, "session": name}
    subprocess.run(["tmux", "new-session", "-d", "-s", name, "bash", "-lc", inner], check=False)
    subprocess.run(["tmux", "pipe-pane", "-o", "-t", name, f"cat >> {shlex.quote(str(log))}"], check=False)
    time.sleep(delay)
    subprocess.run(["tmux", "send-keys", "-t", name, "-l", prompt], check=False)
    subprocess.run(["tmux", "send-keys", "-t", name, "Enter"], check=False)
    return {"repo": repo, "program": program, "session": name, "log": str(log),
            "started": datetime.now(timezone.utc).isoformat()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos", help="colon-separated owner/name")
    ap.add_argument("--stagger", type=int, default=25)
    ap.add_argument("--boot-delay", type=int, default=8, help="seconds before typing the prompt")
    ap.add_argument("--dry-run", action="store_true", help="print the launch command instead of running it")
    args = ap.parse_args()
    if not args.repos:
        print("pass --repos owner/name[:owner/name...]", flush=True)
        return 1

    LOGS.mkdir(parents=True, exist_ok=True)
    rows = []
    for i, spec in enumerate(args.repos.split(":")):
        repo = spec.strip()
        if not repo:
            continue
        if i:
            time.sleep(args.stagger)
        program = "published"
        try:
            sys_path = str(ROOT / "packages" / "wraith" / "engine")
            out = subprocess.run(["python3", "-c",
                                  "import sys,json;sys.path.insert(0,sys.argv[1]);"
                                  "from wraith.programs import match_repo;"
                                  "print(json.dumps(match_repo(sys.argv[2])))",
                                  sys_path, repo], capture_output=True, text=True, timeout=30)
            hits = json.loads(out.stdout or "[]")
            if hits:
                program = hits[0]["program"]
        except Exception:
            pass
        rows.append(launch(repo, program, args.boot_delay, LOGS, dry=args.dry_run))
        print(f"[{i+1}] {repo:<48} session={rows[-1]['session']} program={program}")
    (LOGS / "manifest.json").write_text(json.dumps(
        {"started": datetime.now(timezone.utc).isoformat(), "targets": rows}, indent=2))
    print(f"\nattach: tmux attach -t {rows[0]['session']}")
    print(f"status: python3 scripts/pi-interactive-status.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

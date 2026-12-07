#!/usr/bin/env python3
"""Status of the pi-brain attack fleet: session, RESULT line, run artifacts."""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

LOGS = Path(os.environ.get("WRAITH_PI_SCANS", Path.home() / "wraith" / "pi-scans"))
RUNS = Path.home() / "wraith" / "runs"
RESULT = re.compile(r"RESULT run=(\S+) level=(P\d) cvss=([\d.]+)", re.I)
LEVEL = re.compile(r'"level"\s*:\s*"(P\d)"')
RUNID = re.compile(r'"run_id"\s*:\s*"([^"]+)"')


def alive(name: str) -> bool:
    return subprocess.run(["tmux", "has-session", "-t", name], capture_output=True).returncode == 0


def scan(log: Path) -> tuple[str, str, str, str]:
    try:
        text = log.read_text(errors="replace")
    except OSError:
        return "-", "-", "-", ""
    level, run, cvss = "-", "-", "-"
    m = RESULT.search(text)
    if m:
        run, level, cvss = m.group(1), m.group(2), m.group(3)
    else:
        levels = LEVEL.findall(text)
        if levels:
            level = max(levels)
        ids = RUNID.findall(text)
        if ids:
            run = ids[-1]
    tail = " | ".join(l.strip() for l in text.splitlines()[-2:] if l.strip())[:100]
    return level, run, cvss, tail


def main() -> int:
    manifest = LOGS / "manifest.json"
    if not manifest.exists():
        print("no manifest; run scripts/pi-attack-fleet.py first")
        return 1
    rows = json.loads(manifest.read_text())["targets"]
    print(f"{'session':<40} {'live':<5} {'level':<4} {'cvss':<5} {'run':<32} tail")
    print("-" * 128)
    for t in rows:
        level, run, cvss, tail = scan(Path(t["log"]))
        print(f"{t['session'][:39]:<40} {str(alive(t['session'])):<5} {level:<4} {cvss:<5} {run:<32} {tail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

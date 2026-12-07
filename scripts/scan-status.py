#!/usr/bin/env python3
"""Status of the tmux scan fleet: session, run, proof level, exit."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

SCANS = Path(os.environ.get("WRAITH_SCANS", Path.home() / "wraith" / "scans"))
RUNS = Path.home() / "wraith" / "runs"


def session_alive(name: str) -> bool:
    return subprocess.run(["tmux", "has-session", "-t", name],
                          capture_output=True).returncode == 0


def tail(path: Path, n: int = 3) -> str:
    try:
        lines = path.read_text(errors="replace").splitlines()
        return " | ".join(l.strip() for l in lines[-n:] if l.strip())[:160]
    except OSError:
        return ""


def main() -> int:
    manifest = SCANS / "manifest.json"
    if not manifest.exists():
        print("no manifest; run scripts/scan-programs.py first")
        return 1
    rows = json.loads(manifest.read_text())["targets"]
    print(f"{'session':<42} {'live':<5} {'level':<4} {'status':<11} {'run':<34} tail")
    print("-" * 130)
    for t in rows:
        slug = Path(t["log"]).stem
        run_file = SCANS / f"{slug}.run"
        run_dir = None
        if run_file.exists():
            run_dir = Path(run_file.read_text().strip())
        level, status = "-", "-"
        if run_dir and (run_dir / "pursuit.json").exists():
            p = json.loads((run_dir / "pursuit.json").read_text())
            level, status = p.get("level", "-"), p.get("status", "-")
        print(f"{t['session'][:41]:<42} {str(session_alive(t['session'])):<5} "
              f"{level:<4} {status:<11} {(run_dir.name if run_dir else '-'):<34} {tail(Path(t['log']))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

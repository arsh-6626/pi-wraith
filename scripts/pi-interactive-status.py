#!/usr/bin/env python3
"""Status of the interactive pi TUI fleet (attach with tmux)."""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

LOGS = Path(os.environ.get("WRAITH_INTERACTIVE", Path.home() / "wraith" / "interactive"))
RESULT = re.compile(r"RESULT run=(\S+) level=(P\d) cvss=([\d.]+)", re.I)


def alive(name: str) -> bool:
    return subprocess.run(["tmux", "has-session", "-t", name], capture_output=True).returncode == 0


def main() -> int:
    manifest = LOGS / "manifest.json"
    if not manifest.exists():
        print("no manifest yet")
        return 1
    rows = json.loads(manifest.read_text())["targets"]
    print(f"{'session':<40} {'live':<5} {'level':<4} {'run':<30} last pane line")
    print("-" * 128)
    for t in rows:
        level, run, tail = "-", "-", ""
        try:
            text = Path(t["log"]).read_text(errors="replace")
            m = RESULT.search(text)
            if m:
                run, level = m.group(1), m.group(2)
            tail = " | ".join(l.strip() for l in text.splitlines()[-2:] if l.strip())[:90]
        except OSError:
            pass
        print(f"{t['session'][:39]:<40} {str(alive(t['session'])):<5} {level:<4} {run:<30} {tail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

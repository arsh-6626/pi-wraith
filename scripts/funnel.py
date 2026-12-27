#!/usr/bin/env python3
"""Thin CLI wrapper for the WRAITH funnel metrics module."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "wraith" / "engine"))

from wraith.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(["funnel"] + sys.argv[1:]))

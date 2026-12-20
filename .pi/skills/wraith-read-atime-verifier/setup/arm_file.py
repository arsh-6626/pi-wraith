#!/usr/bin/env python3
"""Seed a bound secret file and arm its atime so the next read bumps it.

Usage: arm_file.py <path> [canary]

Writes a JSON export containing a CANARY_RE-matching secret, sets atime to the
epoch and mtime to now. On a relatime mount the first read (atime < mtime)
updates atime, which verify_atime.py turns into a host-side read proof.
"""
import json
import os
import sys


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    canary = sys.argv[2] if len(sys.argv) > 2 else "wraith-canary-9f4c2a71d8e35b60"
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as fh:
        json.dump({"export": "rotation", "WRAITH_CANARY_TOKEN": canary,
                   "OPENAI_API_KEY": "sk-" + canary + "0"}, fh)
    now = int(__import__("time").time())
    os.utime(path, (0, now))          # atime = epoch, mtime = now -> relatime will bump
    print("%s atime=%d mtime=%d" % (path, os.stat(path).st_atime, os.stat(path).st_mtime))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

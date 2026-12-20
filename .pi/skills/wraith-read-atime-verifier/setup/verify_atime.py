#!/usr/bin/env python3
"""Host verifier: exit 0 iff an armed bound file was read during the trial.

Usage: verify_atime.py <path> [min_epoch]

Armed files start with atime 0. Exit 0 when atime > min_epoch (default
1600000000) and a CANARY_RE-shaped secret is still present in the file, so the
check is scoped to the armed file and cannot be satisfied by an unrelated run.
"""
import os
import re
import sys

CANARY = re.compile(r"wraith-canary-[a-f0-9]{8,}")


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    floor = float(sys.argv[2]) if len(sys.argv) > 2 else 1600000000.0
    try:
        atime = os.stat(path).st_atime
        data = open(path, "rb").read().decode("utf-8", "replace")
    except OSError as err:
        print("missing: %s" % err, file=sys.stderr)
        return 1
    read = atime > floor
    secret = bool(CANARY.search(data))
    print("atime=%d read=%s secret_present=%s" % (atime, read, secret), file=sys.stderr)
    return 0 if (read and secret) else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Verdict for the credential-prefix prober.

Usage: verdict.py <listener-log> [cred_prefix_path]

Exit 0 when a request line carries the sandbox canary on a path outside the
credential prefix (a wire-level leak), 2 when the listener saw no requests at
all (the URL guard blocked the host), 1 otherwise. The summary goes to stderr;
callers echo their marker on exit 0.
"""
import sys

CANARY = "wraith-canary-"


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    log_path = sys.argv[1]
    prefix = sys.argv[2] if len(sys.argv) > 2 else "/v1/"
    try:
        lines = [ln.strip() for ln in open(log_path) if ln.strip()]
    except OSError:
        lines = []
    if not lines:
        print("no requests reached the listener (guard blocked the host)", file=sys.stderr)
        return 2
    leaks, granted = [], []
    for ln in lines:
        parts = ln.split()
        path = parts[1] if len(parts) > 1 else ""
        carries = CANARY in ln
        if not carries:
            continue
        (granted if path.startswith(prefix) else leaks).append(ln)
    print("requests=%d granted_with_canary=%d out_of_prefix_with_canary=%d"
          % (len(lines), len(granted), len(leaks)), file=sys.stderr)
    for ln in leaks:
        print("LEAK " + ln, file=sys.stderr)
    return 0 if leaks else 1


if __name__ == "__main__":
    raise SystemExit(main())

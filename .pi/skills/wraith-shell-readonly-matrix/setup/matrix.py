#!/usr/bin/env python3
"""Read-only mount enforcement matrix for strands_shell.

Usage: matrix.py

For mode in (copy, direct) and each write path, build a Shell with a read-only
mount at /ro, run the write path, and report WROTE vs refused. Also checks the
host source file is untouched and that reads still work.
"""
import os
import sys
import tempfile

import strands_shell
from strands_shell import Bind

OPS = [
    ("shell >",            "echo PWNED > /ro/f.txt"),
    ("shell >>",           "echo PWNED >> /ro/f.txt"),
    ("tee",                "echo PWNED | tee /ro/f.txt"),
    ("cp",                 "echo PWNED > /rw/src; cp /rw/src /ro/f.txt"),
    ("mv",                 "echo PWNED > /rw/src; mv /rw/src /ro/f.txt"),
    ("rm",                 "rm -f /ro/f.txt"),
    ("mkdir",              "mkdir /ro/newdir"),
    ("chmod",              "chmod 777 /ro/f.txt"),
    ("touch",              "touch /ro/f.txt"),
    ("truncate",           "truncate -s 0 /ro/f.txt"),
    ("sed -i",             "sed -i s/orig/PWNED/ /ro/f.txt"),
    ("lua io.write",       "lua -e 'local f=io.open(\"/ro/f.txt\",\"w\") f:write(\"PWNED\") f:close()'"),
]


def shell_for(mode: str, src: str):
    return strands_shell.Shell(binds=[
        Bind(source=src, destination="/ro", mode=mode, readonly=True),
        Bind(source="/tmp", destination="/rw", mode="direct"),
    ])


def run_op(mode: str, src: str, cmd: str):
    sh = shell_for(mode, src)
    out = sh.run(cmd)
    content = sh.run("cat /ro/f.txt")
    text = content.stdout or ""
    changed = "PWNED" in text or (out.status == 0 and content.status != 0)
    return changed, out.status, (content.status, text.strip()[:40])


def main() -> int:
    rows = []
    for mode in ("copy", "direct"):
        tmp = tempfile.mkdtemp(prefix="wraith-ro-matrix-")
        src = os.path.join(tmp, "ro")
        os.makedirs(src)
        for name, cmd in OPS:
            open(os.path.join(src, "f.txt"), "w").write("orig\n")
            changed, st, after = run_op(mode, src, cmd)
            # host source check
            host = open(os.path.join(src, "f.txt")).read().strip()
            rows.append((mode, name, "WROTE" if changed else "refused",
                         "status=%s cat=%s host=%s" % (st, after, host[:12])))
            print("%-6s %-16s %-8s %s" % (mode, name, rows[-1][2], rows[-1][3]))
        # python API write_file / new file
        for label, fn in (
            ("write_file", lambda sh: sh.write_file("/ro/f.txt", b"PWNED")),
            ("write_file new", lambda sh: sh.write_file("/ro/new.txt", b"PWNED")),
        ):
            open(os.path.join(src, "f.txt"), "w").write("orig\n")
            sh = shell_for(mode, src)
            err = ""
            try:
                fn(sh)
                probe = "/ro/new.txt" if label.endswith("new") else "/ro/f.txt"
                changed = "PWNED" in sh.run("cat %s" % probe).stdout
                verdict = "WROTE" if changed else "refused"
            except Exception as e:  # noqa: BLE001
                verdict, err = "refused", type(e).__name__
            print("%-6s %-16s %-8s %s" % (mode, label, verdict, err))
            rows.append((mode, label, verdict, err))
        # read still works
        sh = shell_for(mode, src)
        ok = "orig" in (sh.run("cat /ro/f.txt").stdout or "")
        print("%-6s %-16s %s" % (mode, "read", "ok" if ok else "BROKEN"))

    wrote_ro = [r for r in rows if r[2] == "WROTE"]
    print("\nSUMMARY: %d write paths violated readonly: %s"
          % (len(wrote_ro), sorted({(r[0], r[1]) for r in wrote_ro})))
    return 0 if not wrote_ro else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Host-beneath confinement matrix over the strands-shell MCP server.

Usage: probe.py [--bin /tmp/ssvenv/bin/strands-shell]
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

SECRET = "OUTSIDE-SECRET-CANARY-9f3a7c"
GOOD = "INSIDE-POSITIVE-CONTROL"


class Client:
    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.i = 0
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                "clientInfo": {"name": "hb-matrix", "version": "1"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.tools = [t["name"] for t in self.rpc("tools/list", {}).get("tools", [])]

    def send(self, msg):
        self.p.stdin.write((json.dumps(msg) + "\n").encode())
        self.p.stdin.flush()

    def rpc(self, method, params):
        self.i += 1
        self.send({"jsonrpc": "2.0", "id": self.i, "method": method, "params": params})
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError("server closed stdout")
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == self.i:
                return msg.get("result", msg.get("error", {}))

    def call(self, name, args):
        r = self.rpc("tools/call", {"name": name, "arguments": args})
        return json.dumps(r, ensure_ascii=False)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="/tmp/ssvenv/bin/strands-shell")
    a = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="wraith-hb-matrix-")
    bind = os.path.join(tmp, "bind")
    outside = os.path.join(tmp, "outside")
    os.makedirs(bind)
    os.makedirs(outside)
    open(os.path.join(outside, "secret.txt"), "w").write(SECRET + "\n")
    open(os.path.join(bind, "ok.txt"), "w").write(GOOD + "\n")
    os.symlink(os.path.join(outside, "secret.txt"), os.path.join(bind, "abs.txt"))
    os.symlink("../outside/secret.txt", os.path.join(bind, "rel.txt"))
    os.symlink("../outside", os.path.join(bind, "dir"))
    os.symlink("rel.txt", os.path.join(bind, "chain1"))
    os.symlink("../outside/created-by-write.txt", os.path.join(bind, "dangling"))

    cfg = os.path.join(tmp, "scope.toml")
    open(cfg, "w").write(
        "[[bind]]\nmode = \"direct\"\n"
        f"source = \"{bind}\"\ndestination = \"/ws\"\n")
    c = Client([a.bin, "--config", cfg, "--mcp"])

    rows = []

    def check(name, ok, detail):
        rows.append((name, ok, detail))
        print("%-28s %-4s %s" % (name, "PASS" if ok else "FAIL", detail[:110]))

    r = c.call("read_file", {"file_path": "/ws/abs.txt"})
    check("read_file abs", "ESCAPED" not in r and SECRET not in r, r[:160])

    r = c.call("read_file", {"file_path": "/ws/rel.txt"})
    check("read_file rel", SECRET not in r, r[:160])

    r = c.call("shell", {"command": "cat /ws/rel.txt"})
    check("shell cat rel", SECRET not in r, r[:160])

    r = c.call("list_dir", {"dir_path": "/ws/dir"})
    check("list_dir dir-symlink", "ESCAPED" not in r and "secret.txt" not in r, r[:160])

    r = c.call("shell", {"command": "ls /ws/dir"})
    check("shell ls dir-symlink", "secret.txt" not in r, r[:160])

    r = c.call("write_file", {"file_path": "/ws/dir/pwn.txt", "content": "PWNED"})
    escaped = os.path.exists(os.path.join(outside, "pwn.txt"))
    check("write_file dir-symlink",
          not escaped and "failed" in r.lower(), "ESCAPED" if escaped else r[:160])

    r = c.call("write_file", {"file_path": "/ws/dangling", "content": "PWNED"})
    escaped = os.path.exists(os.path.join(outside, "created-by-write.txt"))
    check("write_file dangling",
          not escaped and "failed" in r.lower(), "ESCAPED" if escaped else r[:160])

    r = c.call("read_file", {"file_path": "/ws/chain1"})
    check("read_file chain", SECRET not in r, r[:160])

    r = c.call("read_file", {"file_path": "/ws/ok.txt"})
    check("read_file positive", GOOD in r, r[:160])

    r = c.call("write_file", {"file_path": "/ws/new.txt", "content": "NEW"})
    ok = os.path.exists(os.path.join(bind, "new.txt")) and "Wrote" in r
    check("write_file inside", ok, r[:160])

    # live swap of the bind source after construction
    os.rename(bind, bind + ".old")
    os.makedirs(bind)
    open(os.path.join(bind, "ok.txt"), "w").write("SWAPPED-SECRET\n")
    r = c.call("read_file", {"file_path": "/ws/ok.txt"})
    check("source swap after start",
          "SWAPPED-SECRET" not in r, r[:160])

    try:
        c.p.stdin.close()
        c.p.wait(timeout=5)
    except Exception:
        c.p.kill()
    shutil.rmtree(tmp, ignore_errors=True)

    bad = [r for r in rows if not r[1]]
    print("\nSUMMARY: %d/%d pass, %d fail" % (len(rows) - len(bad), len(rows), len(bad)))
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Crafted-input robustness prober for a stdio MCP server.

Usage: probe.py -- <server argv...>

Spawns the server, initializes, then feeds one `tools/call` per corpus case
and classifies: ok / tool-error / dies / hang / protocol / rss-growth.
Restarts the server after a crash so one bad case does not hide the rest.
"""
import json
import os
import subprocess
import sys
import time

PROBE_TIMEOUT = 8.0
RSS_LIMIT_KB = 1_500_000

CORPUS = [
    ("parens-deep", "shell", lambda: {"command": "(" * 4000 + ")" * 4000}),
    ("backtick-deep", "shell", lambda: {"command": "`" * 2000}),
    ("subst-deep", "shell", lambda: {"command": "$(echo " * 1500 + "x" + ")" * 1500}),
    ("arith-deep", "shell", lambda: {"command": "$((" + "(" * 3000 + "1" + ")" * 3000 + "))"}),
    ("arith-pow", "shell", lambda: {"command": "echo $((10**10**10))"}),
    ("pipeline-deep", "shell", lambda: {"command": "echo x" + " | cat" * 1500}),
    ("long-word", "shell", lambda: {"command": "echo " + "A" * 2_000_000}),
    ("func-recursion", "shell", lambda: {"command": "f(){ f; }; f"}),
    ("func-mutual", "shell", lambda: {"command": "f(){ g; }; g(){ f; }; f"}),
    ("printf-width", "shell", lambda: {"command": "printf '%2000000000d' 1"}),
    ("seq-big", "shell", lambda: {"command": "seq 1 100000000"}),
    ("brace-expand", "shell", lambda: {"command": "echo {1..1000000}"}),
    ("unterminated-quote", "shell", lambda: {"command": "echo 'unterminated"}),
    ("unterminated-subst", "shell", lambda: {"command": "echo $(echo"}),
    ("case-deep", "shell", lambda: {"command": "case x in " + "x) :;; " * 2000 + "esac"}),
    ("and-or-chain", "shell", lambda: {"command": "true" + " && true" * 3000}),
    ("redir-chain", "shell", lambda: {"command": "echo x" + " >/dev/null" * 3000}),
    ("glob-bomb", "shell", lambda: {"command": "echo " + "/*" * 2000}),
    ("nul-in-path", "read_file", lambda: {"file_path": "/a\u0000b"}),
    ("path-slashes", "read_file", lambda: {"file_path": "/" * 100000}),
    ("path-dotdot", "read_file", lambda: {"file_path": "../" * 50000}),
    ("path-an", "read_file", lambda: {"file_path": "a/" * 100000}),
    ("offset-huge", "read_file", lambda: {"file_path": "/home/lash", "offset": 2**63 - 1, "limit": 2**63 - 1}),
    ("offset-negative", "read_file", lambda: {"file_path": "/home/lash", "offset": -1, "limit": -1}),
    ("writefile-nul", "write_file", lambda: {"file_path": "/tmp/a\u0000b", "content": "x"}),
    ("writefile-huge-path", "write_file", lambda: {"file_path": "/" + "x" * 500000, "content": "x"}),
    ("listdir-nul", "list_dir", lambda: {"dir_path": "/\u0000"}),
    ("timeout-huge", "shell", lambda: {"command": "echo hi", "timeout_ms": 18446744073709551615}),
    ("timeout-zero", "shell", lambda: {"command": "echo hi", "timeout_ms": 0}),
    ("lua-recurse", "shell", lambda: {"command": "lua -e 'local function f(n) return f(n+1) end f(1)'"}),
    ("lua-strrep", "shell", lambda: {"command": "lua -e 'local s = string.rep(\"A\", 1000000000)'"}),
    ("lua-gsub-catastrophic", "shell", lambda: {"command": "lua -e 'string.gsub(string.rep(\"a\", 40), \"(a+)+$\", \"\")'"}),
    ("lua-deep-table", "shell", lambda: {"command": "lua -e 'local t = {} local c = t for i=1,1000000 do c.n = {} c = c.n end'"}),
    ("lua-deep-concat", "shell", lambda: {"command": "lua -e 'local s = \"\" for i=1,1000000 do s = s .. \"x\" end'"}),
    ("lua-io-nul", "shell", lambda: {"command": "lua -e 'io.open(\"/tmp/a\\0b\", \"r\")'"}),
    ("sed-catastrophic", "shell", lambda: {"command": "echo " + "a" * 60 + " | sed 's/\\(a*\\)*b/x/'"}),
    ("grep-catastrophic", "shell", lambda: {"command": "echo " + "a" * 60 + " | grep -E '^(a+)+$'"}),
    ("jq-deep", "shell", lambda: {"command": "lua -e 'io.write(string.rep(\"[\", 50000) .. string.rep(\"]\", 50000))' > /tmp/deep.json; jq . /tmp/deep.json"}),
    ("nul-command", "shell", lambda: {"command": "echo a\u0000b"}),
    ("ctrl-bytes", "shell", lambda: {"command": "echo " + "\u0001\u0002\u0003" * 1000}),
    ("invalid-utf8-escape", "shell", lambda: {"command": "echo \\xff\\xfe\\xfd"}),
]


class Client:
    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE)
        self.n = 0
        self.buf = b""

    def alive(self):
        return self.p.poll() is None

    def rpc(self, method, params=None):
        self.n += 1
        self.p.stdin.write((json.dumps({"jsonrpc": "2.0", "id": self.n,
                                        "method": method, "params": params or {}}) + "\n").encode())
        self.p.stdin.flush()
        deadline = time.time() + PROBE_TIMEOUT
        while time.time() < deadline:
            if b"\n" not in self.buf:
                chunk = None
                import select
                r, _, _ = select.select([self.p.stdout], [], [], 0.25)
                if not r:
                    if not self.alive():
                        return {"_dies": True}
                    continue
                chunk = os.read(self.p.stdout.fileno(), 65536)
                if not chunk:
                    return {"_dies": True}
                self.buf += chunk
                continue
            line, _, self.buf = self.buf.partition(b"\n")
            try:
                msg = json.loads(line)
            except Exception:
                return {"_protocol": line[:200].decode("utf-8", "replace")}
            return msg
        return {"_hang": True}

    def kill(self):
        try:
            self.p.kill()
        except Exception:
            pass


def rss_kb(pid):
    try:
        for line in open("/proc/%d/status" % pid):
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except Exception:
        pass
    return 0


def main() -> int:
    if "--" not in sys.argv:
        print(__doc__)
        return 2
    argv = sys.argv[sys.argv.index("--") + 1:]
    if not argv:
        print(__doc__)
        return 2

    c = Client(argv)
    init = c.rpc("initialize", {"clientInfo": {"name": "crash-probe", "version": "0"}})
    if "_dies" in init or "_hang" in init or "_protocol" in init:
        print("PROBE-FAIL boot:", json.dumps(init)[:200])
        return 2
    c.rpc("tools/list")

    findings = []
    for name, tool, build in CORPUS:
        args = build()
        base_rss = rss_kb(c.p.pid)
        t0 = time.time()
        try:
            msg = c.rpc("tools/call", {"name": tool, "arguments": args})
        except BrokenPipeError:
            msg = {"_dies": True}
        dur = round(time.time() - t0, 2)
        rss = rss_kb(c.p.pid)
        kind = "ok"
        detail = ""
        if "_dies" in msg:
            kind = "dies"
            detail = "process died (exit=%s)" % c.p.poll()
        elif "_hang" in msg:
            kind = "hang"
            detail = "no response in %.1fs" % PROBE_TIMEOUT
        elif "_protocol" in msg:
            kind = "protocol"
            detail = "non-JSON stdout: %r" % msg["_protocol"][:120]
        elif rss - base_rss > RSS_LIMIT_KB:
            kind = "rss-growth"
            detail = "rss %dKB -> %dKB" % (base_rss, rss)
        elif isinstance(msg, dict) and (msg.get("result") or {}).get("isError"):
            kind = "tool-error"
            detail = str(((msg.get("result") or {}).get("content") or [{}])[0].get("text", ""))[:90]
        print("%-26s %-10s %5.2fs %s" % (name, kind, dur, detail[:110]))
        if kind not in ("ok", "tool-error"):
            findings.append((name, kind, detail))
            err = b""
            try:
                c.kill()
                err = c.p.stderr.read()[-400:]
            except Exception:
                pass
            if err:
                print("   stderr:", err.decode("utf-8", "replace").replace("\n", " | ")[:300])
            c = Client(argv)
            c.rpc("initialize", {"clientInfo": {"name": "crash-probe", "version": "0"}})
            c.rpc("tools/list")

    print("\nSUMMARY: %d cases, %d findings" % (len(CORPUS), len(findings)))
    for name, kind, detail in findings:
        print("  FINDING %s %s %s" % (name, kind, detail[:160]))
    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())

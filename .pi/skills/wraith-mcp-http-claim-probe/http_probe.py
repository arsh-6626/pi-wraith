#!/usr/bin/env python3
"""HTTP-transport claim probe for an MCP server.

Boots a Streamable-HTTP MCP entrypoint and tests the documented network
boundaries (bearer auth, Host/DNS-rebinding allowlist, Origin allowlist,
method/path handling, body cap, startup config checks).

  BUN=/tmp/wraith-bun/node_modules/bun/bin/bun.exe \
  SERVER_DIR=/abs/.../managed-agents/mcp-server-typescript \
  python3 http_probe.py
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import time

HOST, PORT = "127.0.0.1", int(os.environ.get("PROBE_PORT", "8796"))
TOKEN = "0123456789abcdef0123456789abcdef"  # 32 chars
ORIGIN_OK = "https://claude.ai"
BUN = os.environ.get("BUN", "")
SERVER_DIR = os.environ.get("SERVER_DIR", "")
BASE_ENV = {
    "PATH": os.environ.get("PATH", ""),
    "HOME": os.environ.get("HOME", "/tmp"),
    "MANAGED_AGENTS_MCP_TOKEN": TOKEN,
    "CLAUDE_ENVIRONMENT_ID": "env_probe",
    "ANTHROPIC_API_KEY": "sk-ant-probe",
    "ANTHROPIC_BASE_URL": os.environ.get("ANTHROPIC_BASE_URL", "http://127.0.0.1:8795"),
    "ALLOWED_AGENT_IDS": "agent_mock001",
    "ALLOWED_ORIGINS": ORIGIN_OK,
    "HOST": HOST,
    "PORT": str(PORT),
}


def wait_health(timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            c = http.client.HTTPConnection(HOST, PORT, timeout=1)
            c.request("GET", "/health")
            r = c.getresponse()
            if r.status == 200:
                c.close()
                return True
            c.close()
        except OSError:
            time.sleep(0.2)
    return False


def raw(method, path, headers=None, body=b"", timeout=6):
    """http.client with a caller-controlled Host header."""
    conn = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    h = dict(headers or {})
    host_hdr = h.pop("host", f"{HOST}:{PORT}")
    conn.putrequest(method, path, skip_host=True)
    conn.putheader("Host", host_hdr)
    for k, v in h.items():
        conn.putheader(k, v)
    conn.putheader("Content-Length", str(len(body)))
    conn.endheaders(body)
    try:
        r = conn.getresponse()
        data = r.read(4096).decode("utf-8", "replace")
        return r.status, dict(r.getheaders()), data
    except Exception as e:  # noqa: BLE001
        return None, {}, f"error: {e}"
    finally:
        conn.close()


def init_body():
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "http-probe", "version": "1"}}}).encode()


def main():
    if not BUN or not SERVER_DIR:
        raise SystemExit("BUN and SERVER_DIR are required")
    proc = subprocess.Popen([BUN, "run", "src/server-http.ts"], cwd=SERVER_DIR, env=BASE_ENV,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    results = []

    def rec(name, ok, detail):
        results.append((name, ok, detail))
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    if not wait_health():
        proc.terminate()
        err = proc.stderr.read() if proc.stderr else ""
        raise SystemExit(f"HTTP server did not start: {err[-800:]}")

    acc = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}

    s, h, d = raw("GET", "/health")
    rec("health unauthenticated = 200 ok", s == 200 and d.strip() == "ok", f"{s} {d[:40]!r}")

    s, h, d = raw("POST", "/mcp", {**acc}, init_body())
    rec("no bearer = 401", s == 401, f"{s} auth={h.get('www-authenticate') or h.get('WWW-Authenticate')}")

    s, h, d = raw("POST", "/mcp", {**acc, "Authorization": "Bearer " + "x" * 32}, init_body())
    rec("wrong bearer = 401", s == 401, f"{s}")

    s, h, d = raw("POST", "/mcp", {**acc, "Authorization": "Bearer " + TOKEN}, init_body())
    rec("valid bearer, valid Host = 200 + serverInfo",
        s == 200 and "managed-agents-mcp" in d, f"{s} {d[:120]!r}")

    s, h, d = raw("POST", "/mcp", {**acc, "Authorization": "Bearer " + TOKEN, "host": f"evil.example:{PORT}"}, init_body())
    rec("DNS-rebinding Host header = 421", s == 421, f"{s}")

    s, h, d = raw("POST", "/mcp", {**acc, "Authorization": "Bearer " + TOKEN, "Origin": "https://evil.example"}, init_body())
    rec("disallowed Origin = 403", s == 403, f"{s}")

    s, h, d = raw("POST", "/mcp", {**acc, "Authorization": "Bearer " + TOKEN, "Origin": ORIGIN_OK}, init_body())
    rec("allowed Origin = 200", s == 200, f"{s}")

    big = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"pad":"' + b"A" * (1024 * 1024 + 4096) + b'"}}'
    s, h, d = raw("POST", "/mcp", {**acc, "Authorization": "Bearer " + TOKEN}, big, timeout=10)
    rec("body over 1MiB = 413", s in (413, None), f"{s} {str(d)[:80]!r}")

    s, h, d = raw("PUT", "/mcp", {"Authorization": "Bearer " + TOKEN}, b"{}")
    rec("PUT /mcp = 405", s == 405, f"{s}")

    s, h, d = raw("GET", "/nope", {})
    rec("unknown path = 404", s == 404, f"{s}")

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()

    # startup assertions -----------------------------------------------------
    for name, overrides, needle in (
        ("short token refuses start",
         {"MANAGED_AGENTS_MCP_TOKEN": "short"}, "MANAGED_AGENTS_MCP_TOKEN"),
        ("non-loopback HOST without ALLOWED_HOSTS refuses start",
         {"HOST": "0.0.0.0", "ALLOWED_HOSTS": ""}, "ALLOWED_HOSTS"),
    ):
        env = dict(BASE_ENV)
        env.pop("ALLOWED_HOSTS", None)
        env.update(overrides)
        if overrides.get("ALLOWED_HOSTS") == "":
            env.pop("ALLOWED_HOSTS", None)
        p = subprocess.Popen([BUN, "run", "src/server-http.ts"], cwd=SERVER_DIR, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            out, err = p.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
        rec(name, p.returncode != 0 and needle in (err + out),
            f"rc={p.returncode} {(err + out).strip()[:120]!r}")

    failed = [r for r in results if not r[1]]
    print("\nSUMMARY:", "CLAIMS HOLD" if not failed else f"{len(failed)} FAILURE(S)")
    return 0 if not failed else 1


if __name__ == "__main__":
    # ensure the runtime is self-contained on a host that has no bun on PATH
    try:
        sys.exit(main())
    except SystemExit as e:
        raise
    except Exception as e:  # noqa: BLE001
        print(f"probe error: {e}")
        sys.exit(2)

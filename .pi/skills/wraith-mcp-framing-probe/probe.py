#!/usr/bin/env python3
"""Probe an MCP stdio server's framing, size limit, parser errors, and liveness."""

import argparse
import json
import os
import queue
import shlex
import subprocess
import threading
from pathlib import Path


class Client:
    def __init__(self, argv: list[str], cwd: str, env: dict):
        self.p = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.lines: queue.Queue = queue.Queue()
        self.stderr: list[bytes] = []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._read_err, daemon=True).start()

    def _read(self):
        assert self.p.stdout is not None
        for line in self.p.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _read_err(self):
        assert self.p.stderr is not None
        for line in self.p.stderr:
            self.stderr.append(line)

    def send(self, payload: bytes) -> None:
        assert self.p.stdin is not None
        self.p.stdin.write(payload + b"\n")
        self.p.stdin.flush()

    def recv(self, timeout: float = 3.0):
        try:
            line = self.lines.get(timeout=timeout)
        except queue.Empty:
            return None
        if line is None:
            return {"__eof__": True}
        try:
            return json.loads(line)
        except json.JSONDecodeError:
            return {"__raw__": line[:120].decode("utf-8", "replace")}

    def rpc(self, req_id: int, method: str, params: dict | None = None):
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        self.send(json.dumps(msg).encode())
        deadline_reads = 3
        while deadline_reads > 0:
            parsed = self.recv()
            if parsed is None:
                return {"__timeout__": True}
            if parsed.get("id") == req_id:
                return parsed
            deadline_reads -= 1
        return {"__timeout__": True}

    def alive_ping(self, req_id: int) -> bool:
        resp = self.rpc(req_id, "ping")
        return resp.get("error", {}).get("code") == -32601 or "result" in resp

    def close(self):
        try:
            if self.p.stdin:
                self.p.stdin.close()
            self.p.wait(timeout=3)
        except Exception:
            self.p.kill()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", required=True)
    ap.add_argument("--cwd", default=".")
    ap.add_argument("--sandbox", default="/tmp/wraith-framing-probe")
    args = ap.parse_args()
    root = Path(args.sandbox).resolve()
    home = root / "home"
    home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update(
        {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_DATA_HOME": str(home / ".local" / "share"),
            "TMPDIR": str(root / "tmp"),
        }
    )
    (root / "tmp").mkdir(parents=True, exist_ok=True)
    client = Client(shlex.split(args.cmd), args.cwd, env)
    report = {"cases": []}
    try:
        init = client.rpc(
            1,
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {},
             "clientInfo": {"name": "framing-probe", "version": "1"}},
        )
        if "result" not in init:
            print(json.dumps({"ok": False, "init": init, "stderr": b"".join(client.stderr)[-500:].decode("utf-8", "replace")}))
            return 1
        client.send(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}).encode())

        def case(name: str, raw: bytes, expect_id=None, ping_id=100):
            client.send(raw)
            resp = None
            for _ in range(3):
                parsed = client.recv()
                if parsed is None:
                    resp = {"__timeout__": True}
                    break
                if expect_id is None or parsed.get("id") == expect_id:
                    resp = parsed
                    break
            alive = client.alive_ping(ping_id)
            if expect_id is None and isinstance(resp, dict):
                alive = client.alive_ping(ping_id + 1)
            report["cases"].append(
                {
                    "case": name,
                    "response": json.dumps(resp)[:240],
                    "alive": alive,
                }
            )
            return alive

        case("malformed_json", b'{"jsonrpc":"2.0","id":2,"method":', None)
        case("top_level_array", b'[]', None)
        deep = b'{"jsonrpc":"2.0","id":4,"method":"ping","params":' + b"[" * 200 + b"0" + b"]" * 200 + b"}"
        case("deep_nesting", deep, None)
        case("invalid_utf8", b"\xff\xfe\x00bad", None)
        big = b'{"jsonrpc":"2.0","id":6,"method":"ping","params":{"pad":"' + b"a" * (4 * 1024 * 1024 + 64) + b'"}}'
        case("oversized_4mib", big, None)
        case("tools_call_args_array",
             json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                         "params": {"name": "desktop_version", "arguments": []}}).encode(), 7)
        case("unknown_tool",
             json.dumps({"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                         "params": {"name": "no_such_tool", "arguments": {}}}).encode(), 8)
        client.send(json.dumps({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                "params": {"requestId": 999}}).encode())
        report["after_cancel_alive"] = client.alive_ping(9)
        report["exit_code"] = None
        client.close()
        report["exit_code"] = client.p.returncode
        report["stderr_tail"] = b"".join(client.stderr)[-400:].decode("utf-8", "replace")
        report["ok"] = all(c["alive"] for c in report["cases"]) and report["after_cancel_alive"]
        print(json.dumps(report, indent=2))
        return 0 if report["ok"] else 1
    finally:
        try:
            client.close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())

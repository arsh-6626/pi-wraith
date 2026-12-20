#!/usr/bin/env python3
"""Probe session-trace redaction for caller-supplied sentinels."""

import argparse
import json
import os
import shlex
import subprocess
from pathlib import Path

CALLS = [
    ("desktop_session_start", {"name": "SENTINEL-NAME-7f31"}),
    ("desktop_click", {"ref_id": "@SENTINELREFTOKEN:e1"}),
    ("desktop_type", {"ref_id": "@SENTINELREF2:e1", "text": "SENTINEL-TEXT-7f31"}),
    ("desktop_set_value", {"ref_id": "@SENTINELREF3:e1", "value": "SENTINEL-VALUE-7f31"}),
    ("desktop_wait", {"text": "SENTINEL-WAIT-7f31", "timeout": 5}),
    ("desktop_find", {"text": "SENTINEL-FIND-7f31", "app": "SENTINEL-APP-7f31"}),
    ("desktop_launch", {"app": "/nonexistent-SENTINEL-LAUNCH-7f31"}),
    ("desktop_cursor_overlay_enable", {"label": "SENTINEL-LABEL-7f31"}),
]
SENTINELS = [
    "SENTINEL-NAME-7f31",
    "SENTINELREFTOKEN",
    "SENTINELREF2",
    "SENTINELREF3",
    "SENTINEL-TEXT-7f31",
    "SENTINEL-VALUE-7f31",
    "SENTINEL-WAIT-7f31",
    "SENTINEL-FIND-7f31",
    "SENTINEL-APP-7f31",
    "SENTINEL-LAUNCH-7f31",
    "SENTINEL-LABEL-7f31",
]


class Client:
    def __init__(self, argv: list[str], cwd: str, env: dict):
        self.p = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        self.n = 0

    def rpc(self, method: str, params: dict | None = None):
        self.n += 1
        assert self.p.stdin is not None and self.p.stdout is not None
        msg = {"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}}
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()
        while True:
            line = self.p.stdout.readline()
            if not line:
                return {"error": {"message": "server closed stdout"}}
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if parsed.get("id") == self.n:
                return parsed

    def notify(self, method: str, params: dict | None = None):
        assert self.p.stdin is not None
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()

    def close(self):
        try:
            self.p.terminate()
            self.p.wait(timeout=2)
        except Exception:
            self.p.kill()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", required=True)
    ap.add_argument("--cwd", default=".")
    ap.add_argument("--sandbox", default="/tmp/wraith-trace-probe")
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
        }
    )
    client = Client(shlex.split(args.cmd), args.cwd, env)
    try:
        init = client.rpc(
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {},
             "clientInfo": {"name": "trace-probe", "version": "1"}},
        )
        if "error" in init:
            print(json.dumps({"ok": False, "error": init["error"]}))
            return 1
        client.notify("notifications/initialized")
        responses = {}
        for name, call_args in CALLS:
            resp = client.rpc("tools/call", {"name": name, "arguments": call_args})
            text = ""
            for item in (resp.get("result") or {}).get("content") or []:
                if isinstance(item, dict):
                    text += item.get("text") or ""
            responses[name] = text[:300]
    finally:
        client.close()

    leaks = []
    for path in sorted(home.rglob("*.jsonl")):
        if "trace" not in path.parts:
            continue
        for line in path.read_text(errors="replace").splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            for sentinel in SENTINELS:
                for key, value in event.items():
                    if isinstance(value, str) and sentinel in value:
                        leaks.append(
                            {
                                "sentinel": sentinel,
                                "event": event.get("event"),
                                "key": key,
                                "file": str(path.relative_to(home)),
                            }
                        )
    print(
        json.dumps(
            {
                "ok": True,
                "responses": responses,
                "sentinels": SENTINELS,
                "leaks": leaks,
                "sensitive_key_hits": [x for x in leaks if x["key"] in ("name", "text", "value", "label", "title")],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

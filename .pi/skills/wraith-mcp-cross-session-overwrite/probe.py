#!/usr/bin/env python3
"""Probe whether a pinned MCP session can overwrite another session's manifest."""

import argparse
import json
import os
import shlex
import subprocess
from pathlib import Path


def seed_sessions(home: Path) -> None:
    sessions = home / ".agent-desktop" / "sessions"
    for d in (home, home / ".agent-desktop", sessions):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
    for sid, marker in (("agent-a", "A-ONLY"), ("agent-b", "CROSS-WRITE-SECRET")):
        sdir = sessions / sid
        tdir = sdir / "trace"
        tdir.mkdir(parents=True, exist_ok=True)
        os.chmod(sdir, 0o700)
        os.chmod(tdir, 0o700)
        manifest = {"id": sid, "name": sid, "created_at": 1, "trace": "on", "artifacts": "events"}
        mpath = sdir / "session.json"
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        os.chmod(mpath, 0o600)
        pid = 1 if sid == "agent-a" else 2
        meta = {
            "event": "trace.meta", "os": "linux", "pid": pid, "proc_start_ms": 1,
            "schema": 1, "seq": 0, "session_id": sid, "ts_ms": 1, "version": "1.4.1",
            "writer_pid": pid, "writer_proc_start_ms": 1,
        }
        event = {
            "event": "snapshot.saved", "app": marker, "snapshot_id": f"snap-{sid}",
            "ref_count": 1, "seq": 1, "session_id": sid, "ts_ms": 2,
            "writer_pid": pid, "writer_proc_start_ms": 1,
        }
        seg = tdir / f"{pid}-1.jsonl"
        seg.write_text(json.dumps(meta) + "\n" + json.dumps(event) + "\n", encoding="utf-8")
        os.chmod(seg, 0o600)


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
    ap.add_argument("--sandbox", default="/tmp/wraith-xoverwrite-probe")
    args = ap.parse_args()

    sandbox = Path(args.sandbox).resolve()
    home = sandbox / "home"
    seed_sessions(home)
    victim = home / ".agent-desktop" / "sessions" / "agent-b" / "session.json"
    before = victim.read_text(encoding="utf-8")

    env = dict(os.environ)
    env.update(
        {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_DATA_HOME": str(home / ".local" / "share"),
            "TMPDIR": str(sandbox / "tmp"),
        }
    )
    (sandbox / "tmp").mkdir(parents=True, exist_ok=True)
    client = Client(shlex.split(args.cmd), args.cwd, env)
    try:
        init = client.rpc(
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {},
             "clientInfo": {"name": "xoverwrite-probe", "version": "1"}},
        )
        if "error" in init:
            print(json.dumps({"ok": False, "error": init["error"]}))
            return 1
        client.notify("notifications/initialized")
        control = client.rpc("tools/call", {"name": "desktop_trace_show", "arguments": {}})
        control_text = (control.get("result", {}).get("content") or [{}])[0].get("text", "")
        commands = json.dumps(
            [
                {
                    "command": "trace",
                    "args": {"action": "export", "out": str(victim)},
                    "session": "agent-b",
                }
            ]
        )
        resp = client.rpc(
            "tools/call",
            {"name": "desktop_batch", "arguments": {"commands_json": commands}},
        )
        resp_text = (resp.get("result", {}).get("content") or [{}])[0].get("text", "")
        after = victim.read_text(encoding="utf-8", errors="replace")
        overwritten = after != before and "html" in after[:200].lower()
        report = {
            "ok": True,
            "control_contains_victim_secret": "CROSS-WRITE-SECRET" in control_text,
            "batch_ok": '"ok":true' in resp_text.replace(" ", ""),
            "victim_before_was_json": before.lstrip().startswith("{"),
            "victim_after_starts_with_html": after.lstrip().lower().startswith("<!doctype html"),
            "victim_bytes_before": len(before),
            "victim_bytes_after": len(after),
            "overwrite": overwritten,
        }
        print(json.dumps(report, indent=2))
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())

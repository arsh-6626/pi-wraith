#!/usr/bin/env python3
"""Probe whether a pinned MCP session can be escaped through a batch entry."""

import argparse
import json
import os
import shlex
import subprocess
from pathlib import Path


def seed_sessions(home: Path, pinned: str, other: str, secret: str) -> None:
    sessions = home / ".agent-desktop" / "sessions"
    home.mkdir(parents=True, exist_ok=True)
    (home / ".agent-desktop").mkdir(parents=True, exist_ok=True)
    sessions.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    os.chmod(home / ".agent-desktop", 0o700)
    os.chmod(sessions, 0o700)
    for sid, marker in ((pinned, "PINNED-SESSION-ONLY"), (other, secret)):
        sdir = sessions / sid
        tdir = sdir / "trace"
        tdir.mkdir(parents=True, exist_ok=True)
        os.chmod(sdir, 0o700)
        os.chmod(tdir, 0o700)
        manifest = {
            "id": sid,
            "name": sid,
            "created_at": 1,
            "trace": "on",
            "artifacts": "events",
        }
        mpath = sdir / "session.json"
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        os.chmod(mpath, 0o600)
        meta = {
            "event": "trace.meta",
            "os": "linux",
            "pid": 2 if sid == other else 1,
            "proc_start_ms": 1,
            "schema": 1,
            "seq": 0,
            "session_id": sid,
            "ts_ms": 1,
            "version": "probe",
            "writer_pid": 2 if sid == other else 1,
            "writer_proc_start_ms": 1,
        }
        event = {
            "event": "snapshot.saved",
            "app": marker,
            "snapshot_id": f"snap-{sid}",
            "ref_count": 1,
            "seq": 1,
            "session_id": sid,
            "ts_ms": 2,
            "writer_pid": meta["writer_pid"],
            "writer_proc_start_ms": 1,
        }
        seg = tdir / f"{meta['pid']}-1.jsonl"
        seg.write_text(json.dumps(meta) + "\n" + json.dumps(event) + "\n", encoding="utf-8")
        os.chmod(seg, 0o600)


class Client:
    def __init__(self, argv: list[str], cwd: str, env: dict):
        self.p = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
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
            try:
                self.p.kill()
            except Exception:
                pass


def call_text(resp: dict) -> str:
    result = resp.get("result") or {}
    parts = []
    for item in result.get("content") or []:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(item.get("text") or "")
    return "\n".join(parts) if parts else json.dumps(result, ensure_ascii=False)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", required=True)
    ap.add_argument("--cwd", default=".")
    ap.add_argument("--sandbox", default="/tmp/wraith-pin-probe")
    ap.add_argument("--pinned-session", default="agent-a")
    ap.add_argument("--other-session", default="agent-b")
    ap.add_argument("--secret", default="CROSS-SESSION-SECRET-9f3a")
    args = ap.parse_args()

    sandbox = Path(args.sandbox).resolve()
    home = sandbox / "home"
    work = sandbox / "work"
    work.mkdir(parents=True, exist_ok=True)
    seed_sessions(home, args.pinned_session, args.other_session, args.secret)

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
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "pin-probe", "version": "1"},
            },
        )
        if "error" in init:
            print(json.dumps({"ok": False, "error": init["error"]}))
            return 1
        client.notify("notifications/initialized")

        control = client.rpc("tools/call", {"name": "desktop_trace_show", "arguments": {}})
        control_text = call_text(control)
        escaped = False
        export_text = ""
        exported_path = work / f"{args.other_session}-trace.html"
        export_args = {
            "commands_json": json.dumps(
                [
                    {
                        "command": "trace",
                        "args": {"action": "export", "out": str(exported_path)},
                        "session": args.other_session,
                    }
                ]
            )
        }
        export_resp = client.rpc("tools/call", {"name": "desktop_batch", "arguments": export_args})
        export_text = call_text(export_resp)
        if args.secret in export_text:
            escaped = True
        exported_contains = False
        if exported_path.exists():
            exported_contains = args.secret in exported_path.read_text(errors="replace")
            escaped = escaped or exported_contains

        batch_show_args = {
            "commands_json": json.dumps(
                [
                    {
                        "command": "trace",
                        "args": {"action": "show"},
                        "session": args.other_session,
                    }
                ]
            )
        }
        show_resp = client.rpc("tools/call", {"name": "desktop_batch", "arguments": batch_show_args})
        show_text = call_text(show_resp)
        if args.secret in show_text:
            escaped = True

        report = {
            "ok": True,
            "argv": shlex.split(args.cmd),
            "pinned_session": args.pinned_session,
            "other_session": args.other_session,
            "secret": args.secret,
            "control_contains_pinned": "PINNED-SESSION-ONLY" in control_text,
            "control_contains_secret": args.secret in control_text,
            "batch_show_contains_secret": args.secret in show_text,
            "batch_export_contains_secret": exported_contains or args.secret in export_text,
            "exported_path": str(exported_path),
            "escape": escaped,
        }
        print(json.dumps(report, indent=2))
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Probe an MCP server's read-only admission policy over stdio."""

import argparse
import hashlib
import json
import os
import queue
import shlex
import subprocess
import threading
import time
from pathlib import Path


def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            p = Path(dirpath) / name
            try:
                st = p.stat()
                if st.st_size > 2_000_000:
                    continue
                rel = str(p.relative_to(root))
                h.update(rel.encode())
                h.update(p.read_bytes())
            except OSError:
                continue
    return h.hexdigest()


def sample(prop: dict, work: Path):
    enum = prop.get("enum")
    if enum:
        return enum[0]
    kind = prop.get("type")
    if kind == "boolean":
        return False
    if kind == "integer":
        return 0
    if kind == "number":
        return 0
    if kind == "array":
        return []
    if kind == "object":
        return {}
    return "probe"


def suspicious_key(key: str) -> bool:
    low = key.lower()
    return any(
        word in low
        for word in (
            "out",
            "file",
            "path",
            "request",
            "guide",
            "headed",
            "write",
            "save",
            "content",
            "text",
            "arguments",
            "target",
            "dest",
        )
    )


def value_for(key: str, prop: dict, work: Path):
    low = key.lower()
    if prop.get("type") == "boolean":
        return True
    if prop.get("type") in ("integer", "number"):
        return 1
    if prop.get("type") == "array":
        return ["1"]
    if prop.get("type") == "object":
        return {}
    if any(word in low for word in ("out", "file", "path", "dest", "target")):
        return str(work / f"probe-{key}.txt")
    return "probe"


class Client:
    def __init__(self, argv: list[str], cwd: str, env: dict, timeout: float):
        self.p = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        self.timeout = timeout
        self.n = 0
        self.lines: queue.Queue = queue.Queue()
        self.stderr: list[str] = []
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        self.err_reader = threading.Thread(target=self._read_err, daemon=True)
        self.err_reader.start()

    def _read(self):
        assert self.p.stdout is not None
        for line in self.p.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _read_err(self):
        assert self.p.stderr is not None
        for line in self.p.stderr:
            self.stderr.append(line)

    def rpc(self, method: str, params: dict | None = None):
        self.n += 1
        assert self.p.stdin is not None
        msg = {"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}}
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            try:
                line = self.lines.get(timeout=max(0.01, deadline - time.time()))
            except queue.Empty:
                break
            if line is None:
                break
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if parsed.get("id") == self.n:
                return parsed
        code = self.p.poll()
        detail = "".join(self.stderr)[-500:]
        return {
            "error": {
                "message": "timeout" if code is None else f"server exited {code}",
                "id": self.n,
                "stderr": detail,
            }
        }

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
    content = result.get("content") or []
    parts = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(item.get("text") or "")
    if not parts:
        parts.append(json.dumps(result, ensure_ascii=False))
    return "\n".join(parts)


def base_args(schema: dict, work: Path) -> dict:
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    return {name: sample(props.get(name) or {}, work) for name in required if name in props}


def variants_for(tool: dict, work: Path) -> list[tuple[str, dict]]:
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {}
    out: list[tuple[str, dict]] = []
    if "command" in props and isinstance(props["command"].get("enum"), list):
        for cmd in props["command"]["enum"]:
            base = {"command": cmd}
            out.append((f"command={cmd}", base))
            for key, prop in props.items():
                if key in ("command", "arguments") or not suspicious_key(key):
                    continue
                val = value_for(key, prop, work)
                top = dict(base)
                top[key] = val
                out.append((f"command={cmd} + {key}={val!r}", top))
                nested = dict(base)
                nested["arguments"] = {key: val}
                out.append((f"command={cmd} nested {key}={val!r}", nested))
        return out

    base = base_args(schema, work)
    out.append(("base", dict(base)))
    for key, prop in props.items():
        if not suspicious_key(key):
            continue
        val = value_for(key, prop, work)
        variant = dict(base)
        variant[key] = val
        out.append((f"{key}={val!r}", variant))
    combined = dict(base)
    for key, prop in props.items():
        if suspicious_key(key):
            combined[key] = value_for(key, prop, work)
    if combined != base:
        out.append(("all-suspicious", combined))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", required=True, help="server command line")
    ap.add_argument("--cwd", default=".")
    ap.add_argument("--sandbox", default="/tmp/wraith-readonly-probe")
    ap.add_argument("--refusal", default="would change something")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--probe-mutating-name", default="desktop_launch")
    ap.add_argument("--extra-argv", default="", help="JSON list appended to argv")
    args = ap.parse_args()

    sandbox = Path(args.sandbox).resolve()
    home, tmp, work = sandbox / "home", sandbox / "tmp", sandbox / "work"
    for d in (home, tmp, work):
        d.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env.update(
        {
            "HOME": str(home),
            "TMPDIR": str(tmp),
            "TMP": str(tmp),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_CACHE_HOME": str(home / ".cache"),
            "XDG_DATA_HOME": str(home / ".local" / "share"),
        }
    )
    argv = shlex.split(args.cmd)
    if args.extra_argv:
        argv.extend(json.loads(args.extra_argv))

    client = Client(argv, args.cwd, env, args.timeout)
    try:
        init = client.rpc(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "readonly-probe", "version": "1"},
            },
        )
        if "error" in init:
            print(json.dumps({"ok": False, "error": init["error"]}))
            return 1
        client.notify("notifications/initialized")
        listed = client.rpc("tools/list")
        tools = (listed.get("result") or {}).get("tools") or []
        names = [t.get("name", "") for t in tools]

        report = {
            "argv": argv,
            "served_tools": names,
            "served_count": len(names),
            "unserved_probe": None,
            "calls": 0,
            "refusals": 0,
            "envelopes": 0,
            "errors": 0,
            "flags": [],
            "artifacts": [],
        }

        if args.probe_mutating_name and args.probe_mutating_name not in names:
            resp = client.rpc(
                "tools/call",
                {"name": args.probe_mutating_name, "arguments": {}},
            )
            report["unserved_probe"] = {
                "tool": args.probe_mutating_name,
                "answer": json.dumps(resp.get("error") or resp.get("result"), ensure_ascii=False)[:300],
            }

        for tool in tools:
            name = tool.get("name", "")
            for label, call_args in variants_for(tool, work):
                before = tree_hash(sandbox)
                resp = client.rpc(
                    "tools/call",
                    {"name": name, "arguments": call_args},
                )
                report["calls"] += 1
                text = call_text(resp)
                after = tree_hash(sandbox)
                refused = args.refusal.lower() in text.lower()
                if refused:
                    report["refusals"] += 1
                elif "error" in resp:
                    report["errors"] += 1
                else:
                    report["envelopes"] += 1
                if before != after:
                    report["artifacts"].append(
                        {"tool": name, "variant": label, "args": call_args}
                    )
                if not refused and before != after:
                    report["flags"].append(
                        {
                            "kind": "readonly-bypass-candidate",
                            "tool": name,
                            "variant": label,
                            "args": call_args,
                            "result": text[:300],
                        }
                    )
        report["sandbox"] = str(sandbox)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())

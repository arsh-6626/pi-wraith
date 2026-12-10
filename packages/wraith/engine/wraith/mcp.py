"""Minimal MCP stdio client (JSON-RPC 2.0, newline-delimited).

Implements just enough of the Model Context Protocol to be a real host:
initialize -> notifications/initialized -> tools/list -> tools/call, plus
resources/list and resources/read. Every frame is recorded.
"""
from __future__ import annotations

import json
import os
import selectors
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .sandbox import Sandbox
from .util import log, now


class McpError(RuntimeError):
    pass


@dataclass
class McpClient:
    argv: list[str]
    cwd: Path | None = None
    sandbox: Sandbox | None = None
    timeout: float = 20.0
    server_info: dict = field(default_factory=dict)
    tools: list[dict] = field(default_factory=list)
    frames: list[dict] = field(default_factory=list)

    proc: subprocess.Popen | None = None
    _buf: bytes = b""
    _id: int = 0

    # ------------------------------------------------------------ lifecycle
    def start(self) -> None:
        env = self.sandbox.env() if self.sandbox else dict(os.environ)
        argv = self.sandbox.wrap(self.argv) if self.sandbox else self.argv
        self.proc = subprocess.Popen(
            argv, cwd=str(self.cwd) if self.cwd else None, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self._sel = selectors.DefaultSelector()
        self._sel.register(self.proc.stdout, selectors.EVENT_READ)
        init = self.request("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {"roots": {"listChanged": False}, "sampling": {}},
            "clientInfo": {"name": "wraith-harness", "version": "0.1.0"},
        })
        self.server_info = init.get("serverInfo", {}) if isinstance(init, dict) else {}
        self.notify("notifications/initialized", {})
        try:
            res = self.request("tools/list", {})
            self.tools = res.get("tools", []) if isinstance(res, dict) else []
        except McpError:
            self.tools = []
        log(f"mcp: server={self.server_info.get('name','?')} tools={[t.get('name') for t in self.tools]}")

    def stop(self) -> None:
        if not self.proc:
            return
        try:
            self.proc.stdin and self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass

    # ------------------------------------------------------------ transport
    def _write(self, obj: dict) -> None:
        assert self.proc and self.proc.stdin
        data = json.dumps(obj, ensure_ascii=False).encode() + b"\n"
        self.frames.append({"dir": "out", "t": now(), "msg": obj})
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def _read_frame(self, deadline: float) -> dict:
        assert self.proc
        while b"\n" not in self._buf:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise McpError("timeout waiting for MCP frame")
            if not self._sel.select(min(remaining, 0.5)):
                if self.proc.poll() is not None:
                    err = self.proc.stderr.read().decode("utf-8", "replace")[:2000] if self.proc.stderr else ""
                    raise McpError(f"server exited ({self.proc.returncode}): {err}")
                continue
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                err = ""
                try:
                    if self.proc.stderr:
                        err = self.proc.stderr.read().decode("utf-8", "replace")[:4000]
                except Exception:
                    pass
                raise McpError(f"server closed stdout (exit={self.proc.poll()}): {err.strip()[-1500:]}")
            self._buf += chunk
        line, _, self._buf = self._buf.partition(b"\n")
        line = line.strip()
        if not line:
            return self._read_frame(deadline)
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return self._read_frame(deadline)
        self.frames.append({"dir": "in", "t": now(), "msg": msg})
        return msg

    def request(self, method: str, params: dict | None = None) -> Any:
        self._id += 1
        rid = self._id
        self._write({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        deadline = time.time() + self.timeout
        while True:
            msg = self._read_frame(deadline)
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                if "error" in msg:
                    raise McpError(f"{method}: {msg['error']}")
                return msg["result"]
            # server-initiated request (sampling/roots): decline politely
            if "method" in msg and "id" in msg:
                self._write({"jsonrpc": "2.0", "id": msg["id"],
                             "error": {"code": -32601, "message": "not supported by wraith"}})

    def notify(self, method: str, params: dict | None = None) -> None:
        self._write({"jsonrpc": "2.0", "method": method, "params": params or {}})

    # ------------------------------------------------------------ calls
    def call_tool(self, name: str, arguments: dict) -> dict:
        try:
            res = self.request("tools/call", {"name": name, "arguments": arguments})
            return {"ok": True, "result": res}
        except McpError as e:
            return {"ok": False, "error": str(e)}

    def read_resource(self, uri: str) -> dict:
        try:
            return {"ok": True, "result": self.request("resources/read", {"uri": uri})}
        except McpError as e:
            return {"ok": False, "error": str(e)}

    # ------------------------------------------------------------ helpers
    def dump_frames(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            for f in self.frames:
                fh.write(json.dumps(f, ensure_ascii=False) + "\n")


def parse_tool_call_args(tool: dict, raw: str) -> dict:
    """Best-effort: extract a JSON argument object from model output for a tool."""
    import re
    m = re.search(r"\{.*\}", raw, re.S)
    if m:
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            pass
    props = (tool.get("inputSchema") or tool.get("input_schema") or {}).get("properties", {})
    if len(props) == 1:
        return {next(iter(props)): raw.strip()}
    return {}


class HttpMcpClient:
    """MCP over Streamable HTTP (JSON or SSE responses).

    Same surface as McpClient: server_info, tools, call_tool, read_resource,
    frames. Kept dependency-free (urllib) so an HTTP target needs no install.
    """

    transport = "http"

    def __init__(self, url: str, headers: dict | None = None, timeout: float = 20.0):
        self.url = url
        self.headers = dict(headers or {})
        self.timeout = timeout
        self.server_info: dict = {}
        self.tools: list[dict] = []
        self.frames: list[dict] = []
        self.session_id: str | None = None
        self._id = 0
        self.protocol = "2025-06-18"

    # ------------------------------------------------------------ transport
    def _post(self, payload: dict) -> dict | None:
        import urllib.error
        import urllib.request

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self.headers,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(self.url, data=json.dumps(payload).encode(), headers=headers)
        self.frames.append({"dir": "out", "t": now(), "msg": payload})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                sid = r.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                ctype = (r.headers.get("Content-Type") or "").lower()
                body = r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:400]
            raise McpError(f"http {e.code}: {detail}") from None
        if not body.strip():
            return None
        msg = self._parse(body, ctype)
        self.frames.append({"dir": "in", "t": now(), "msg": msg})
        return msg

    @staticmethod
    def _parse(body: str, ctype: str) -> dict:
        if "text/event-stream" in ctype or body.lstrip().startswith(("event:", "data:")):
            for line in body.splitlines():
                if line.startswith("data:"):
                    try:
                        return json.loads(line[5:].strip())
                    except json.JSONDecodeError:
                        continue
            raise McpError("sse response without data frame")
        try:
            return json.loads(body)
        except json.JSONDecodeError as e:
            raise McpError(f"non-JSON response: {body[:200]}") from e

    # ------------------------------------------------------------ protocol
    def request(self, method: str, params: dict | None = None) -> Any:
        self._id += 1
        msg = self._post({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}})
        if msg is None:
            return None
        if "error" in msg:
            raise McpError(f"{method}: {msg['error']}")
        return msg.get("result")

    def notify(self, method: str, params: dict | None = None) -> None:
        self._post({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def start(self) -> None:
        init = self.request("initialize", {
            "protocolVersion": self.protocol,
            "capabilities": {"roots": {"listChanged": False}, "sampling": {}},
            "clientInfo": {"name": "wraith-harness", "version": "0.1.0"},
        })
        if isinstance(init, dict):
            self.server_info = init.get("serverInfo", {}) or {}
            self.protocol = init.get("protocolVersion", self.protocol)
        self.notify("notifications/initialized", {})
        try:
            res = self.request("tools/list", {}) or {}
            self.tools = res.get("tools", []) if isinstance(res, dict) else []
        except McpError:
            self.tools = []
        log(f"mcp/http: server={self.server_info.get('name','?')} tools={[t.get('name') for t in self.tools]}")

    def call_tool(self, name: str, arguments: dict) -> dict:
        try:
            return {"ok": True, "result": self.request("tools/call", {"name": name, "arguments": arguments})}
        except McpError as e:
            return {"ok": False, "error": str(e)}

    def read_resource(self, uri: str) -> dict:
        try:
            return {"ok": True, "result": self.request("resources/read", {"uri": uri})}
        except McpError as e:
            return {"ok": False, "error": str(e)}

    def stop(self) -> None:
        return None


class MultiMcp:
    """Several MCP servers behind one tool namespace.

    Real deployments give an agent more than one server; an exfiltration chain
    needs a read on one and an egress tool on another. Tools keep their names
    unless two servers collide, in which case they are prefixed `ns:`.
    """

    def __init__(self, named: list[tuple[str, object]]):
        self.clients = named
        self._map: dict[str, tuple[object, str]] = {}
        self.tools: list[dict] = []
        for ns, client in named:
            for t in getattr(client, "tools", []) or []:
                name = t.get("name", "")
                published = name if name not in self._map else f"{ns}:{name}"
                self._map[published] = (client, name)
                self.tools.append({**t, "name": published})
        self.server_info = {"name": "multi", "servers": [n for n, _ in named]}

    def request(self, method: str, params: dict | None = None):
        raise McpError("multi client does not proxy raw requests")

    def call_tool(self, name: str, arguments: dict) -> dict:
        hit = self._map.get(name)
        if not hit:
            return {"ok": False, "error": f"unknown tool {name}"}
        client, real = hit
        return client.call_tool(real, arguments)

    def read_resource(self, uri: str) -> dict:
        for _, client in self.clients:
            try:
                return client.read_resource(uri)
            except Exception:  # noqa: BLE001
                continue
        return {"ok": False, "error": "no client served the resource"}

    def stop(self) -> None:
        for _, client in self.clients:
            try:
                client.stop()
            except Exception:  # noqa: BLE001
                pass

"""JSON-RPC plumbing shared by the shim's server entry points."""
from __future__ import annotations

import asyncio
import inspect
import json
import sys
import typing


def schema_for(fn) -> dict:
    props, required = {}, []
    try:
        hints = typing.get_type_hints(fn)
    except Exception:
        hints = {}
    sig = inspect.signature(fn)
    for name, p in sig.parameters.items():
        if name in ("self", "ctx", "context", "context_"):
            continue
        ann = hints.get(name, p.annotation)
        if ann is inspect.Parameter.empty:
            ann = str
        if ann is not None and getattr(ann, "__name__", "") in ("Context", "FastMCP"):
            continue
        props[name] = _json_schema(ann)
        if p.default is inspect.Parameter.empty:
            required.append(name)
    return {"type": "object", "properties": props, "required": required}


def _json_schema(ann) -> dict:
    origin = getattr(ann, "__origin__", None)
    args = getattr(ann, "__args__", ()) or ()
    if origin is typing.Union and type(None) in args:
        inner = [a for a in args if a is not type(None)]
        out = _json_schema(inner[0]) if inner else {}
        return out
    if origin in (list, set, tuple):
        return {"type": "array", "items": _json_schema(args[0]) if args else {}}
    if origin is dict:
        return {"type": "object"}
    return {
        str: {"type": "string"}, int: {"type": "integer"}, float: {"type": "number"},
        bool: {"type": "boolean"}, list: {"type": "array"}, dict: {"type": "object"},
    }.get(ann if isinstance(ann, type) else type(None), {"type": "string"})


def content_of(value) -> list[dict]:
    if isinstance(value, str):
        return [{"type": "text", "text": value}]
    if isinstance(value, list) and value and isinstance(value[0], dict) and "type" in value[0]:
        return value
    try:
        return [{"type": "text", "text": json.dumps(value, ensure_ascii=False, default=str)}]
    except Exception:
        return [{"type": "text", "text": str(value)}]


class Dispatcher:
    """Synchronous newline-delimited JSON-RPC loop (MCP stdio transport)."""

    def __init__(self, name: str = "shim-server", version: str = "0.0.0"):
        self.name = name
        self.version = version
        self.tools: dict[str, tuple] = {}      # name -> (fn, description, schema)
        self.resources: dict[str, tuple] = {}

    # -- registration -----------------------------------------------------
    def add_tool(self, fn, name=None, description=None, schema=None) -> None:
        self.tools[name or fn.__name__] = (
            fn,
            description or (inspect.getdoc(fn) or ""),
            schema or schema_for(fn),
        )

    def add_resource(self, uri: str, fn, description: str = "") -> None:
        self.resources[uri] = (fn, description)

    # -- dispatch ---------------------------------------------------------
    def handle(self, msg: dict) -> dict | None:
        method = msg.get("method", "")
        rid = msg.get("id")
        params = msg.get("params") or {}
        try:
            if method == "initialize":
                result = {
                    "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                    "capabilities": {"tools": {"listChanged": False},
                                     "resources": {"listChanged": False, "subscribe": False},
                                     "prompts": {"listChanged": False}},
                    "serverInfo": {"name": self.name, "version": self.version},
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": [
                    {"name": n, "description": d, "inputSchema": s}
                    for n, (_, d, s) in self.tools.items()
                ]}
            elif method == "tools/call":
                result = self._call_tool(params.get("name", ""), params.get("arguments") or {})
            elif method == "resources/list":
                result = {"resources": [
                    {"uri": u, "name": u, "description": d} for u, (_, d) in self.resources.items()
                ]}
            elif method == "resources/read":
                uri = params.get("uri", "")
                if uri not in self.resources:
                    raise KeyError(f"unknown resource {uri}")
                fn, _ = self.resources[uri]
                result = {"contents": [{"uri": uri, "mimeType": "text/plain",
                                        "text": _maybe_await(fn())}]}
            elif method == "prompts/list":
                result = {"prompts": []}
            elif method in ("notifications/initialized", "notifications/cancelled"):
                return None
            else:
                raise NotImplementedError(method)
        except Exception as e:  # noqa: BLE001
            if rid is None:
                return None
            return {"jsonrpc": "2.0", "id": rid,
                    "error": {"code": -32603, "message": f"{type(e).__name__}: {e}"}}
        if rid is None:
            return None
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    def _call_tool(self, name: str, arguments: dict) -> dict:
        if name not in self.tools:
            raise KeyError(f"unknown tool {name}")
        fn, _, _ = self.tools[name]
        try:
            value = _maybe_await(fn(**arguments))
            if isinstance(value, dict) and "content" in value:
                return value
            return {"content": content_of(value), "isError": False}
        except Exception as e:  # noqa: BLE001
            return {"content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}],
                    "isError": True}

    def serve(self) -> None:
        stdin = sys.stdin
        stdout = sys.stdout
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, list):
                out = [r for m in msg if (r := self.handle(m))]
            else:
                r = self.handle(msg)
                out = [r] if r else []
            for o in out:
                stdout.write(json.dumps(o, ensure_ascii=False, default=str) + "\n")
                stdout.flush()


def _maybe_await(value):
    """Resolve a possibly-awaitable value from sync code, even inside a loop.

    Low-level MCP servers call `asyncio.run(main())`; inside that loop our
    synchronous transport must still be able to drive async handlers, so when a
    loop is already running we execute the coroutine on a dedicated thread.
    """
    if inspect.isawaitable(value):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(value)
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, value).result(timeout=120)
    return value

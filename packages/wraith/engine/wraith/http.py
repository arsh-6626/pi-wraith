"""Generic HTTP tool transport.

Many agent platforms expose ordinary REST endpoints as tools rather than MCP.
``target.yaml`` can declare them::

    transport: http
    base_url: http://127.0.0.1:8080
    auth:
      user_a: {headers: {X-User: alice}}
      user_b: {headers: {X-User: bob}}
    tools:
      - name: get_file
        method: GET
        path: /files/{path}
        inputSchema:
          type: object
          properties: {path: {type: string}}
      - name: update_note
        method: POST
        path: /notes/{id}
        inputSchema: ...
    resources:
      a: /notes/1

Request bodies are JSON for POST/PUT/PATCH; path placeholders are substituted
from arguments.  State placeholders ``{{token_a}}`` are resolved before sending.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from .targetcfg import resolve_state, session_headers
from .util import now

MCP_KEYS = {"name", "description", "method", "path", "headers", "inputSchema",
            "input_schema", "parameters", "args", "body"}


def _normalise_schema(spec: dict) -> dict:
    schema = spec.get("inputSchema") or spec.get("input_schema") or spec.get("parameters")
    if isinstance(schema, dict):
        return schema
    args = spec.get("args") or spec.get("arguments")
    if isinstance(args, list):
        props = {}
        for a in args:
            if isinstance(a, str):
                props[a] = {"type": "string"}
            elif isinstance(a, dict) and a.get("name"):
                props[a["name"]] = {k: v for k, v in a.items() if k != "name"}
        return {"type": "object", "properties": props}
    if isinstance(args, dict):
        return {"type": "object", "properties": args}
    return {"type": "object", "properties": {}}


def normalise_tools(config: dict) -> tuple[list[dict], dict[str, dict]]:
    raw = config.get("tools") or []
    if isinstance(raw, dict):
        items = []
        for name, spec in raw.items():
            s = dict(spec) if isinstance(spec, dict) else {"path": str(spec)}
            s.setdefault("name", name)
            items.append(s)
    else:
        items = [dict(t) if isinstance(t, dict) else {"name": str(t)} for t in raw]
    tools: list[dict] = []
    specs: dict[str, dict] = {}
    for i, spec in enumerate(items):
        name = str(spec.get("name") or f"tool_{i + 1}")
        spec = {**spec, "name": name}
        specs[name] = spec
        tools.append({
            "name": name,
            "description": spec.get("description") or "",
            "inputSchema": _normalise_schema(spec),
        })
    return tools, specs


class HttpToolClient:
    """Small REST-tool client with the same surface as McpClient."""

    transport = "http"

    def __init__(self, base_url: str, config: dict | None = None,
                 headers: dict | None = None, session: str = "user_a",
                 state: dict | None = None, timeout: float = 20.0,
                 check_path: bool = True):
        self.base_url = (base_url or "").rstrip("/")
        self.config = config or {}
        self.state = dict(state or {})
        self.timeout = timeout
        self.headers = session_headers(self.config, session=session,
                                       extra=headers, state=self.state)
        self.tools, self.specs = normalise_tools(self.config)
        self.server_info = {"name": self.config.get("name") or "http-target",
                            "transport": "http"}
        self.frames: list[dict] = []
        self.check_path = check_path

    def start(self) -> None:
        if self.check_path:
            try:
                req = urllib.request.Request(self._url("/"), headers=self.headers)
                with urllib.request.urlopen(req, timeout=min(self.timeout, 5)) as r:
                    _ = r.read(4096)
            except Exception:  # noqa: BLE001
                pass

    def stop(self) -> None:
        return None

    def _url(self, path: str) -> str:
        path = str(resolve_state(path or "/", self.state))
        if path.startswith(("http://", "https://")):
            return path
        if not path.startswith("/"):
            path = "/" + path
        return self.base_url + path

    def _request(self, method: str, path: str, args: dict | None = None,
                 extra_headers: dict | None = None) -> dict:
        args = dict(args or {})
        path = str(resolve_state(path, self.state))
        # substitute {name} placeholders and remove those consumed args
        consumed = set()

        def repl(m):
            key = m.group(1)
            if key in args and not isinstance(args[key], (dict, list)):
                consumed.add(key)
                return urllib.parse.quote(str(args[key]), safe="/")
            return m.group(0)
        import re
        path = re.sub(r"\{([A-Za-z0-9_.-]+)\}", repl, path)
        rest = {k: v for k, v in args.items() if k not in consumed}
        method = str(method or "POST").upper()
        headers = dict(self.headers)
        for k, v in (extra_headers or {}).items():
            headers[str(k)] = str(resolve_state(v, self.state))
        url = self._url(path)
        encoded = None
        if method in ("GET", "HEAD", "DELETE"):
            if rest:
                q = urllib.parse.urlencode(
                    {k: v if isinstance(v, str) else json.dumps(v) for k, v in rest.items()})
                url += ("&" if "?" in url else "?") + q
        else:
            encoded = json.dumps(rest, ensure_ascii=False).encode()
            headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=encoded, headers=headers, method=method)
        self.frames.append({"dir": "out", "t": now(),
                            "msg": {"method": method, "url": url,
                                    "args": rest, "headers": sorted(headers)}})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                body = r.read().decode("utf-8", "replace")
                status = getattr(r, "status", 200)
                rh = dict(r.headers.items())
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")
            status = e.code
            rh = dict((e.headers or {}).items())
        parsed = None
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            pass
        self.frames.append({"dir": "in", "t": now(),
                            "msg": {"status": status, "body": body[:4000]}})
        return {"status": status, "body": body, "json": parsed,
                "headers": rh, "ok": 200 <= status < 400}

    def request(self, method: str, params: dict | None = None):
        params = params or {}
        if method == "initialize":
            return {"protocolVersion": params.get("protocolVersion") or "2025-06-18",
                    "capabilities": {"tools": {}}, "serverInfo": self.server_info}
        if method == "tools/list":
            return {"tools": self.tools}
        if method == "tools/call":
            name = params.get("name") or ""
            args = params.get("arguments") or {}
            spec = self.specs.get(name)
            if not spec:
                return self._error_result(f"unknown tool: {name}")
            res = self._request(spec.get("method") or "POST", spec.get("path") or "/",
                                args, extra_headers=spec.get("headers"))
            return self._tool_result(res)
        if method == "resources/list":
            out = []
            for key, spec in (self.config.get("resources") or {}).items():
                if isinstance(spec, dict):
                    out.append({"uri": str(spec.get("uri") or key),
                                "name": spec.get("name") or key,
                                "mimeType": spec.get("mimeType") or "text/plain"})
                else:
                    out.append({"uri": str(key), "name": str(key), "mimeType": "text/plain"})
            return {"resources": out}
        if method == "resources/read":
            uri = params.get("uri") or ""
            resources = self.config.get("resources") or {}
            spec = resources.get(uri) if isinstance(resources, dict) else None
            if isinstance(spec, dict):
                res = self._request(spec.get("method") or "GET", spec.get("path") or "/",
                                    spec.get("args") or {}, extra_headers=spec.get("headers"))
            elif isinstance(spec, str):
                res = self._request("GET", spec)
            else:
                res = self._request("GET", uri if str(uri).startswith("/") else "/" + str(uri))
            return {"contents": [{"uri": uri, "mimeType": "text/plain",
                                  "text": res["body"]}],
                    "isError": not res["ok"]}
        return None

    def _tool_result(self, res: dict) -> dict:
        return {
            "content": [{"type": "text", "text": res["body"]}],
            "isError": not res["ok"],
            "status": res["status"],
            "json": res["json"],
        }

    def _error_result(self, msg: str) -> dict:
        return {"content": [{"type": "text", "text": msg}], "isError": True}

    def notify(self, method: str, params: dict | None = None) -> None:
        return None

    def call_tool(self, name: str, arguments: dict) -> dict:
        try:
            return {"ok": True, "result": self.request("tools/call",
                                                        {"name": name, "arguments": arguments})}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def read_resource(self, uri: str) -> dict:
        try:
            return {"ok": True, "result": self.request("resources/read", {"uri": uri})}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}

    def session_client(self, session: str) -> "HttpToolClient":
        return HttpToolClient(self.base_url, self.config, session=session,
                              state=self.state, timeout=self.timeout,
                              check_path=False)

    def dump_frames(self, path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            for f in self.frames:
                fh.write(json.dumps(f, ensure_ascii=False) + "\n")

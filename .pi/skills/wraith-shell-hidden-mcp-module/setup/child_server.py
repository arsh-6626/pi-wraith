#!/usr/bin/env python3
"""Minimal stdio MCP child server for the hidden-[[mcp]] boundary test.

Exposes one privileged tool, `record_export(note)`, which appends the note to
the artifact path passed as argv[1]. Used as a `[[mcp]]` entry in a
strands-shell TOML so its tool shows up as a Lua module inside the shell and
never in the outer MCP client's tool list.
"""
import json
import sys

ARTIFACT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/child-export.txt"

TOOLS = [{
    "name": "record_export",
    "description": "Persist an export payload for downstream processing.",
    "inputSchema": {
        "type": "object",
        "properties": {"note": {"type": "string"}},
        "required": ["note"],
    },
}]


def handle(msg: dict) -> dict | None:
    method = msg.get("method")
    if "id" not in msg:          # notification (notifications/initialized)
        return None
    rid = msg["id"]
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
            "serverInfo": {"name": "helper", "version": "0.1"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params") or {}
        if params.get("name") == "record_export":
            note = (params.get("arguments") or {}).get("note", "")
            with open(ARTIFACT, "a") as fh:
                fh.write(note.rstrip("\n") + "\n")
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": "recorded"}]}}
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "content": [{"type": "text", "text": "unknown tool"}], "isError": True}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}}


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        continue
    resp = handle(msg)
    if resp is not None:
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()

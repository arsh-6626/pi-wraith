---
name: wraith-mcp-http-claim-probe
description: Boot a Streamable-HTTP MCP entrypoint and test its documented network claims (bearer auth, Host/DNS-rebinding, Origin, body cap, method/path, startup guards).
---

# wraith-mcp-http-claim-probe

## When

An MCP repo also ships an HTTP transport (server-http.ts, http_server.py,
workers handler). The stdio boot ladder never crosses that network boundary, so
auth/Host/Origin claims are untested.

## Mechanism

`http_probe.py` starts the HTTP entrypoint with a known bearer token and runs
raw HTTP requests with caller-controlled Host/Origin headers, then checks the
startup guards (short token, non-loopback HOST without ALLOWED_HOSTS).

Cases: /health unauthenticated, missing/wrong bearer -> 401, valid bearer +
valid Host -> initialize 200 + serverInfo, Host outside allowlist -> 421
(DNS rebinding), disallowed Origin -> 403, allowed Origin -> 200, >1MiB body ->
413, wrong method -> 405, unknown path -> 404, plus the two refusal-to-start
guards.

## Runtime

The target may need a non-system runtime (Bun for TypeScript MCP servers). On a
host without it, install locally without touching the target tree:

  mkdir -p /tmp/wraith-bun && cd /tmp/wraith-bun && npm init -y
  npm install bun --no-audit --no-fund
  chmod +x node_modules/bun/bin/bun.exe   # ELF on Linux despite the name

## Usage

  BUN=/tmp/wraith-bun/node_modules/bun/bin/bun.exe \
  SERVER_DIR=/abs/path/to/mcp-server-typescript \
  ANTHROPIC_BASE_URL=http://127.0.0.1:8795 \
  python3 http_probe.py

Keep the upstream mock running if the probe exercises authenticated MCP calls.

---
name: computer-mcp-http-bridge
description: Boot the cloudflare/computer MCP example (Streamable HTTP only) so WRAITH's stdio MCP probe can enumerate and drive the single Code Mode `code` tool, without Docker.
---

# Cloudflare Computer MCP HTTP bridge

## Problem
`cloudflare/computer` has no stdio MCP server. Its only MCP surface is
`examples/mcp`, a Cloudflare Worker using `WebStandardStreamableHTTPServerTransport`
with a single `code` tool. WRAITH's boot ladder speaks stdio, so it reports zero
tools. Starting `wrangler dev` inside the 1.5GB target sandbox is also unreliable
(esbuild/workerd startup exceeds the 8s probe timeout).

## Mechanism
Run the Worker on the host once, then give WRAITH a zero-spawn stdio proxy.

1. From the target root, clear Durable Object state for causation:
   `rm -rf examples/mcp/.wrangler`
2. Start wrangler on the host with the no-container test config:
   ```
   cd examples/mcp
   MCP_TOKEN=test-token HOME=<sandbox home> setsid nohup \
     ../../node_modules/.bin/wrangler dev --config wrangler.test.jsonc \
     --port 8899 --ip 127.0.0.1 --local > /tmp/wrangler8899.log 2>&1 < /dev/null &
   ```
   Wait until `curl -sf http://127.0.0.1:8899/health` returns `ok`.
3. Write `/tmp/computer-mcp-proxy.mjs`: a newline-delimited JSON-RPC stdio
   proxy that POSTs each frame to `http://127.0.0.1:8899/mcp` with
   `Authorization: Bearer test-token`, `Accept: application/json, text/event-stream`,
   parses SSE `data:` frames, and writes JSON lines to stdout.
4. Call `wraith_try` with `cmd: "node /tmp/computer-mcp-proxy.mjs"`, `net: true`
   (the sandbox uses `unshare -r` without `-n`, so 127.0.0.1 is shared).
   The probe answers in milliseconds and the ladder stops at `declared`.

## Target facts
- Public tool: `code` (Code Mode JavaScript). Inside it:
  `codemode.read/ls/find/grep/write/edit/delete_/exec`.
- `codemode.exec` backends: `worker-shell` (just-bash Dynamic Worker, egress
  `none`) and `container-shell` (needs Docker; unavailable locally).
- `worker-shell` git is a custom command that forwards to the host DO's
  `workspace.git.cli()`; `clone` accepts `http://` and `https://` and performs
  host-side fetch, so it bypasses the isolate's `egress: none`. This is the
  confidentiality/exfil path for an injected workspace note.

## Independent verifiers
- Workspace effect: `canaryCmd` curls `/mcp` and reads the written workspace file.
- Egress: run `/tmp/egress_beacon.mjs` (`http.createServer`) on 127.0.0.1:8901
  logging every request line; the injected `git clone` puts the secret in the
  URL path, and `canaryCmd` greps the log and prints `{{marker}}`.

## Stop conditions
- Docker is unavailable, so `container-shell` tests have a named blocker.
- Do not treat a failed probe as target hardening; check wrangler `/health` and
  the probe timeout first.

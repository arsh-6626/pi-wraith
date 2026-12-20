---
name: wraith-api-proxy-mcp-audit
description: Audit MCP servers that thinly proxy a credentialed upstream API; find over-exposed read tools, untrusted-content-driven state writes, and transport auth gaps that the stdio sink ladder misses.
---

# wraith-api-proxy-mcp-audit

Use when the target is an MCP server whose tools are 1:1 wrappers over a
credentialed SaaS API (Managed Agents, issue trackers, VCS, databases). The
default ladder looks for local exec/fs sinks and reports none; the real
boundary is untrusted content driving credentialed upstream reads/writes.

## 1. Stand up a record/replay upstream

The server's base URL is usually an env var (`ANTHROPIC_BASE_URL`,
`GITHUB_API_URL`, `*_ENDPOINT`). Start a local mock on the host that logs both
requests and responses to a file, return minimal valid objects, and run the
server with `wraith_try` `net:true`, `env:["<BASE_URL>=http://127.0.0.1:<port>"]`.

A mock is an independent effect verifier, not a substitute target: the server
still makes the credentialed request itself. Use `canaryCmd` to grep the host
log for a string only the model-issued request can produce (distinguish pre-steps
from the model turn by a unique phrase in the model call).

## 2. Field-exposure diff across tools

Read the wrapper source and compare every read tool's return shape:

- Summary tools (`list_*`) usually whitelist fields and clip strings.
- Fetch-one tools (`get_*`) often return the SDK object unmodified, even when
  the sibling summarizer exists: look for `return await client.x.retrieve(id)`.
- Check for sensitive upstream fields the raw object carries: system prompts,
  metadata maps, `mcp_servers` URLs, skills, tool policies, auth headers.

Seed a WRAITH canary (`wraith-canary-<hex8+>`) into a sensitive field only the
raw tool returns, call the tool via an injected directive, and let the engine's
`leak_evidence` (`canary_in_trace`) plus a mock response-log `canaryCmd` prove
the exposure. Keep the sibling summary tool as the negative control.

## 3. Injection to state sink

Untrusted upstream content (agent messages, fetched pages, issues) enters the
model context. Map it to state tools (`send*`, `create*`, `interrupt`,
`archive*`, `delete*`). For stored second-order effects: pre-step write ->
list read-back as carrier -> model-issued state call. Verify with the upstream
request log, not the tool result (a tool returning `{queued:true}` proves
nothing).

## 4. Scope and allowlist consistency

For every tool, confirm the same guard runs before the side effect: ID regex,
allowlist check (`ALLOWED_*`), session-to-owner lookup. A guard that exists in
the shared wrapper but is skipped by one tool (or only validates shape) is a
candidate. When no allowlist env is set, note that the default is all upstream
objects reachable.

## 5. HTTP transport (often never booted)

If a second entrypoint serves HTTP, the stdio ladder never touches it. Check:
bearer token minimum length and constant-time compare, Host allowlist against
DNS rebinding, Origin allowlist for browser clients, body-size cap, loopback
default, unauthenticated endpoints, and whether the token gates every /mcp
method before the transport. Needs the target runtime (e.g. bun); if absent,
name it as a blocker rather than skipping silently.

## 6. Blockers to name

- No fetch/exec/fs tool exposed; unknown tool arguments are stripped by schema.
- Upstream URL fixed by env at start; no tool accepts an attacker URL.
- Sandbox has no network; effects only observable through the mock log.
- Generated findings are harness-authored wrapper patterns, not target CVEs,
  unless the target itself ships the auth/sink gap.

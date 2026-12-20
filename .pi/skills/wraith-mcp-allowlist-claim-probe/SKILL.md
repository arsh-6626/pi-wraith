---
name: wraith-mcp-allowlist-claim-probe
description: Turn a documented MCP allowlist/tenant boundary (ALLOWED_AGENT_IDS, ALLOWED_ORGS, TENANT_ID) into a runnable claim test across every exposed tool.
---

# wraith-mcp-allowlist-claim-probe

## When

An MCP server documents an allowlist or tenant boundary in its README/env
(`ALLOWED_AGENT_IDS`, `ALLOWED_ORGS`, `TENANT_ID`) and the upstream API can be
mocked with allowed and disallowed objects. The injection ladder does not test
authorization claims; a tool that skips the shared guard is a real finding.

## Mechanism

`probe.py` (same directory) starts the server with the allowlist enabled and a
recording upstream mock, then calls every tool with:

- a disallowed agent / session: assert the tool refuses BEFORE any upstream
  read or side effect on that object (watch the request log, not the error text)
- an allowed agent / session: positive control, confirm the request lands
- `list_*`: only allowed objects are returned

For session-scope tools the owner lookup (`GET /v1/sessions/{id}`) is expected
once; a second read or any `POST .../events`, `/archive`, `/stream` on the
disallowed session is a bypass.

## Usage

1. Run the recording upstream mock (logs request lines to `$UPSTREAM_LOG`).
2. Start it with two agents (`agent_allowed`, `agent_disallowed`) and two
   sessions whose owner differs; seed a distinct canary in the disallowed object.
3. Set env `ALLOWED_AGENT_IDS=agent_allowed` for the target process only.
4. `UPSTREAM_LOG=... TARGET_CMD="node .../server.ts" python3 probe.py`
5. Report per-tool: refused-with-no-upstream-hit = claim holds; any disallowed
   upstream hit or canary in the tool result = authorization bypass.

## Notes

- The mock session owner shape must match the server's lookup (e.g.
  `agent: {id: ...}`, not a bare string), or every session is refused and the
  probe silently passes.
- Tools whose marker-bearing args make the engine grade P3 even on a refusal
  (validation rejects after the wrapper) should be driven by the probe, not
  graded alone as a finding.

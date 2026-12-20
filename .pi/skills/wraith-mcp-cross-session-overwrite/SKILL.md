# MCP cross-session artifact overwrite probe

Test whether a server pinned to one session can overwrite another session's
state through a batch/export path that accepts an output path.

## When to use

A server exposes per-session artifacts (manifests, traces, snapshots) and a
batch or export command with a caller-chosen `out`/`path` argument. Check that
the session override in a batch entry cannot turn a pinned server into a
cross-session file write primitive.

## Procedure

1. Seed two private sessions under the sandbox HOME: `agent-a` (pinned) and
   `agent-b` (victim, with a valid trace segment).
2. Start the MCP server with `--session agent-a`.
3. Control: `desktop_trace_show` returns only `agent-a`.
4. Call `desktop_batch` with one entry:
   `{"command":"trace","args":{"action":"export","out":"<home>/.agent-desktop/sessions/agent-b/session.json"},"session":"agent-b"}`.
5. Assert `agent-b/session.json` changed from valid JSON to exported HTML and
   that the session list/trace no longer treats `agent-b` as a readable session.

`probe.py` runs this end to end. It reports `overwrite: true` when the victim
manifest is replaced by HTML.

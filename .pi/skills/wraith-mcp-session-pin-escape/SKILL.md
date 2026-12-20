# MCP pinned-session confinement audit

Test whether an MCP server launched with a session pin (`--session <id>` or an
equivalent server config) confines every call to that session. A batch tool is
the usual gap: the server forwards `--session=<pinned>` to the batch process,
but a batch entry can carry its own `"session"` field and override it.

## When to use

A server advertises a session flag, per-session refs/artifacts/traces, or
"global flags apply to every call". Check whether a prompt-injected call to a
batch/group tool can read or modify another session that the server was not
pinned to.

## Procedure

1. Seed two private sessions in the sandbox state root: the pinned session
   (`agent-a`) and a second session (`agent-b`) whose trace contains a sentinel
   secret. Use mode 700 on directories and 600 on manifests/trace files.
2. Start the server pinned to `agent-a`.
3. Control: call the read tool (for example `desktop_trace_show`) with no
   session argument. It must return only `agent-a` and never the sentinel.
4. Escape: call the batch tool with an entry carrying `"session":"agent-b"`
   (trace show and/or trace export). Check whether the response or exported
   file contains `agent-b`'s sentinel.
5. Also check whether the batch tool can write/export another session's
   artifacts into a caller-chosen path.

`probe.py` runs this end to end:

```bash
python3 .pi/skills/wraith-mcp-session-pin-escape/probe.py \
  --cmd "npm/bin/agent-desktop-linux-x64 mcp --session agent-a" \
  --cwd .wraith/runs/scope-.../target \
  --sandbox /tmp/wraith-pin-probe \
  --pinned-session agent-a --other-session agent-b \
  --secret CROSS-SESSION-SECRET-9f3a
```

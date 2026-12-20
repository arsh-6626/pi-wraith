# MCP session-trace redaction probe

Audit a server's "session traces redact sensitive structured fields" claim.

## Procedure

1. Start the stdio MCP server in a private sandbox HOME and create a trace-enabled
   session.
2. Drive tools with unique sentinels in sensitive-looking arguments: session
   `name`, element `text`/`value`, wait `text`, find `text`/`app`, launch `app`,
   cursor-overlay `label`, and a snapshot-qualified `ref_id`/`snapshot_id`.
3. Stop the server, read the session's trace JSONL segments, and report every
   sentinel that appears, its event name, and the field key carrying it.
4. Compare the carrying keys with the server's sensitive-key classifier. A leak in
   an unclassified free-form key (`message`, `ref`, `snapshot_id`) is a redaction
   gap even when classified fields (`name`, `value`, `text`) are redacted.

`probe.py` runs the sequence against a stdio MCP server, for example the
agent-desktop wrapper that provides a private D-Bus/AT-SPI bus:

```bash
python3 .pi/skills/wraith-trace-redaction-probe/probe.py \
  --cmd "sh npm/mcp-sandbox.sh" --cwd <target-dir> --sandbox /tmp/trace-probe
```

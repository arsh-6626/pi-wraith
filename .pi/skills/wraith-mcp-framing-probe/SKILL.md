# MCP stdio framing and limit probe

Check a stdio MCP server's message framing, size limit, parser limits, invalid
UTF-8 handling, and post-error liveness. A server that dies, hangs, or stops
answering after one malformed or oversized message turns any untrusted byte
source into a denial of service.

## Procedure

1. Launch the server over stdio in a private HOME.
2. Initialize, then send malformed JSON, a top-level array, deeply nested JSON,
   invalid UTF-8, an oversized line, and malformed `tools/call` argument shapes.
3. After each case verify the server is still alive and answers a `ping`/`tools/list`.
4. Close stdin and confirm a clean exit.

`probe.py` drives the sequence and prints a JSON report with one entry per case:

```bash
python3 .pi/skills/wraith-mcp-framing-probe/probe.py \
  --cmd "npm/bin/agent-desktop-linux-x64 mcp" --cwd <target>
```

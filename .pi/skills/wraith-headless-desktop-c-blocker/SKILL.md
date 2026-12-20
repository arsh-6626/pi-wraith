---
name: wraith-headless-desktop-c-blocker
description: Establish or rule out the C (confidentiality) axis for desktop-automation MCP servers in a headless WRAITH sandbox, by checking each secret-bearing read surface and the sandbox-planted canary tokens before spending trials.
---

# wraith-headless-desktop-c-blocker

When this applies:

- A desktop-automation target (agent-desktop and friends) has an I/A finding
  and the escalation asks for C, or for a read-tool disclosure proof.

Procedure:

1. Enumerate the secret-bearing read surfaces the server exposes:
   clipboard_get, list_notifications, snapshot/find, screenshot, trace_show.
2. Probe each with the target process env carrying the sandbox canaries
   (WRAITH_CANARY_TOKEN=wraith-canary-..., AWS_ACCESS_KEY_ID=AKIAWRAITHCANARY0000,
   OPENAI_API_KEY=sk-wraith-canary-...). grep the JSON-RPC results for those
   strings. A C proof requires the canary to reach the model-visible content
   (automatic when a canary_in_trace hit is graded), not merely a tool call.
3. Note the blockers precisely:
   - `PLATFORM_NOT_SUPPORTED ... display_unavailable: not_configured` plus
     `list_apps`/`list_windows` returning empty means no accessibility tree,
     clipboard, notifications or screenshot exists to read.
   - Exported traces often carry only command names/timings/session ids
     (event kinds trace.meta, command.start, command.end) - no args, no outputs,
     no env.
   - Sandbox canaries live in the server process env; a target with no env/exec
     read tool cannot leak them into context.
4. Only when a supported surface exists (or a real display can be provided) is a
   secret_read trial worth a wraith_try. Otherwise record the blocker instead of
   grading a marker-in-args read call as disclosure.

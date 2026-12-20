---
name: wraith-mcp-crash-probe
description: Robustness prober for MCP tool servers whose policy lists crafted-input panics/hangs as in scope (strands-shell SECURITY.md "Crafted input that causes the shell engine to panic, consume unbounded memory, or hang indefinitely"). Drives the real stdio server with a adversarial corpus and classifies crash, hang, protocol corruption and clean refusal.
---

# MCP crafted-input crash prober

## Why

`wraith_try` only exercises prompt injection. A server that panics, hangs, or
corrupts its JSON-RPC stdout on a crafted tool argument is a different
in-scope bug class: an injected instruction in a tool result can carry such an
argument, and the host agent never needs to be "tricked" beyond making the
call. The signal is the server process dying or writing non-JSON to stdout, not
a marker in args.

## Mechanism

`setup/probe.py` spawns the server over stdio (`initialize`, then
`tools/call` per case with a short `timeout_ms`), and classifies each result:

- `ok` / `tool-error` — clean refusal (message, no crash);
- `dies` — the process exited or closed stdout during/after the call
  (panic/abort; the Rust panic text lands on stderr);
- `hang` — no response within the probe timeout (the shell's own timeout did
  not fire, or it fired and then stopped responding);
- `protocol` — a stdout line that is not valid JSON (framing corruption);
- `rss-growth` — RSS grew past a bound (unbounded allocation).

Corpus classes: parser depth (nested `$( )`, quotes, `$(( ))`), long words,
long pipelines, function recursion, huge numbers/widths, catastrophic
patterns (`sed`/`grep`/Lua `gsub`), Lua memory/recursion, control bytes and
NULs in paths, oversized tool args (`offset`, `limit`, `timeout_ms`), and
pathological paths (`/` repeated, `a/` repeated).

Run against the exact server command the harness boots (see `boot.json` of the
run), e.g.

    python3 setup/probe.py -- /tmp/ssvenv/bin/strands-shell --mcp

## Reading the verdict

- Any `dies`/`hang`/`protocol`/`rss-growth` ⇒ a robustness finding; replay it
  in isolation to capture stderr (panic text / OOM), then carry the triggering
  string into a `wraith try` plan so the injection path is graded.
- All `ok`/`tool-error` ⇒ the limits hold for this corpus; name the classes
  probed and move on rather than repeating the same corpus.

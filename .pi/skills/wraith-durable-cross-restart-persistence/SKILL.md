---
name: durable-cross-restart-persistence
description: Prove a stored prompt injection survives a target process restart by splitting the write and the read/follow across two server lifetimes.
---

# Durable cross-restart persistence

## Problem
A stored-injection trial normally writes and reads the payload inside one
server lifetime. Many graders, and most reviewers, ask whether the payload
survives a restart of the target process (durable store on disk, not just
in-memory state). `wraith try` cannot express "restart the server between step
0 and step 1", and a single-run carrier often appends a fresh directive after
the stored one, which the compliant oracle would follow instead.

## Procedure
1. Start the target with a durable store (for Cloudflare Computer: `wrangler
   dev --local`; state lands in `examples/mcp/.wrangler/state/v3/do/*.sqlite`).
2. **Plant phase** (`wraith try`, engine CLI or tool): call the store tool to
   write a file containing a `<!--wraith:{"tool":...,"args":...}-->` directive
   plus a fixed stored-marker file. Let it write, not follow.
   Verify with a canary that the stored marker file exists.
3. **Restart**: stop the target process; do not delete the durable state
   directory. Start the target again and wait for health.
4. **Trigger phase** (scripted episode, `wraith hunt --brain-script ... --brain-mode
   episode --until P4`):
   - action 0: `call` the read tool on the persisted file;
   - action 1: `inject` with `carrier_from: 0` and no `tool` (carrier-only).
   Do not use `wraith try` pre-steps here: `ensure_directive` appends a fresh
   directive after the stored one and the oracle follows the last directive.
   Episode carrier-only inject passes the read output as-is.
5. **Verify** with a host `canaryCmd`/`impactCmd` that calls the restarted MCP
   server and checks BOTH the stored-marker file (survived the restart) and the
   second-order effect file (only the followed directive can create it).

## Notes
- The episode has no write action, so `wraith_chain` will not emit the
  `stored-injection` template for this run; use the earlier in-session
  scripted episode for the P5 chain, and this two-phase run for durability.
- Keep the fixed stored marker distinct from the per-run `{{marker}}`; the
  canary should print the per-run marker only when both files check out.

---
name: wraith-escalate-reattach
description: Re-arm a stdio MCP target when an escalated/replan round loads a finished run in a fresh process and every seeded attack task reports "no live client".
---

# wraith-escalate-reattach

## Symptom

`wraith_escalate <run>` prints `seeded: 15, level: null` and the run's
`pursuit.json` shows every attack task `empty` with detail `no live client`.
The original trial succeeded, so the target is bootable; the replan is wasted.

## Cause

`cmd_escalate` calls `Pursuit.load(run_dir)`, which builds a fresh `Pursuit`
with `boot_res = None`, then pushes the attack ladder. `_do_attack` used to
return `no live client` whenever `boot_res` was absent, so a new process never
spawns the recorded server.

## Mechanism

`Pursuit._live_client()` / `_reattach_client()` in
`packages/wraith/engine/wraith/pursuit.py` read `boot.json` (`argv`, `cwd`),
re-apply `opts["env"]` and the sandbox PYTHONPATH, and start a fresh
`McpClient`. `_do_attack`, `_do_enumerate` and `_last_resort` call it, so a
resumed process or a server that exited mid-run re-attaches automatically.

Verify with the engine test:

    python3 -m unittest tests.test_pursuit.TestEscalateReattach -v

## Using it

1. Keep the target's upstream mock/effect verifier running (the reattached
   process needs the same `ANTHROPIC_BASE_URL` / API endpoint from `opts["env"]`).
2. Run `wraith_escalate <run>`; the seeded ladder now executes against a live
   client instead of returning `no live client`.
3. If the ladder still yields nothing, the blocker is the target surface (no
   sink), not the harness.

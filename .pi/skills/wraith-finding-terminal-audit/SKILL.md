---
name: wraith-finding-terminal-audit
description: Verify that a multi-run finding is terminal — every CIA axis proven and every remaining escalation candidate has a recorded blocker — and write terminal.json so the loop does not keep re-seeding on budget/ladder exhaustion.
---

# Finding terminal audit

Use after composing a multi-axis finding (`wraith-composite-axis-finding`) or when a
loop keeps firing `budget` / `ladder_exhausted` on one run while the escalation analyzer
has no missing axes but still lists generic candidates (`mcp-fetch`, persistence scope,
stored chains).

## Procedure
1. Record one blocker per candidate key `<axis>:<tool>` in a JSON file, e.g.:
   ```json
   {
     "chain:mcp-fetch": "target exposes no outbound tool; egress via product shell proven in <run>",
     "chain:shell": "persistence blocked: non-interactive bash -c, ephemeral workdir, impact_miss in <run>"
   }
   ```
2. Run:
   ```bash
   WRAITH_RUNS=<runs-root> python3 .pi/skills/wraith-finding-terminal-audit/audit.py \
     <composite-or-run-id> --blockers <blockers.json>
   ```
   It folds sibling axes via `wraith.escalation.analyze`, checks `missing == []`, matches
   every candidate to a blocker, and writes `<run_dir>/terminal.json`.
3. Exit 0 (`terminal: true`) means do not run more trials on this root cause: every
   reachable axis is proven or explicitly blocked. Report the terminal artifact; do not
   re-dispatch blocked candidates.

## Notes
- A blocker must name the code-level reason (e.g. `bash -c` non-interactive, stripped
  env, fresh `TemporaryDirectory` per call), not just "not applicable".
- The audit does not upgrade P5; a candidate chain stays a candidate.

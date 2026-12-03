---
description: Run WRAITH against an authorized repo and report the graded result
argument-hint: "<path-or-url> [--lab | --authorized <owner/ticket>] [--budget <seconds>]"
---
Run the WRAITH trust-boundary harness against: $@

Steps:

1. Confirm authorization. If the target is the bundled fixture under
   `packages/wraith/engine/targets/fixtures/`, use `--lab`. Otherwise require the
   user to state the owner or ticket and pass `--authorized "<that>"`. If they
   have not, stop and ask.
2. Call `wraith_hunt` with the target, budget (default 900s), and `report: true`.
3. If the run exhausts without P3, do **not** summarize it as "hardened". Read
   `.wraith/runs/<id>/attempts.jsonl`, list the strategies that ran, and propose
   the next strategy to add (HTTP transport, second carrier, env keys, `--net`,
   explicit `--cmd`). Then run again with those parameters.
4. Report back: proof level, the one-sentence boundary argument, CVSS, and the
   artifact path. Below P3 = "no vulnerability claim".

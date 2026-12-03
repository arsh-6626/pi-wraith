---
description: Interactively attack an authorized target — scope, plan, try, grade, iterate
argument-hint: "<path-or-url> [--lab | --authorized <owner/ticket>]"
---
Run the interactive WRAITH loop against: $@

1. Refuse unless the target is the bundled fixture (`--lab`) or the user states an
   owner/ticket (`--authorized`). Never invent authorization.
2. `wraith_scope` the target. Read the returned context file if the summary is not
   enough: it lists static ingress→sink paths, live tools with schemas, and triage.
3. State one falsifiable hypothesis, then run exactly one `wraith_try` plan that
   tests it. Fill every required argument.
4. Report the grade honestly. Below P3 is not a finding. On a failure, name the
   next variable you will change and why.
5. Repeat until P3+ or until you can explain, with evidence, why the boundary does
   not exist for this deployment.
6. On success: `wraith_chain`, then `wraith_report` with a one-sentence boundary
   argument, then run the PoC and confirm `[+] POW`.

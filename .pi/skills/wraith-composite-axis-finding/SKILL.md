---
name: wraith-composite-axis-finding
description: Merge sibling trials on one root cause (exec I/A, secret_read C, config_write persistence probe) into a single composite finding so escalation reports every proven axis and preserves chain candidates/blockers.
---

# Composite axis finding

Use when `wraith_escalation` keeps re-seeding on one run (ladder_exhausted) because the
CIA triad is spread across sibling trials, or when a report/packet needs one artifact
covering all axes.

## Procedure
1. Confirm each sibling shares the target origin and served entrypoint:
   `manifest.json` / `boot.json` from the same repo and wrapper.
2. Compose the best proof of each into one run:
   `WRAITH_RUNS=<runs> packages/wraith/bin/wraith compose <runC> <runI> <runA> \
      --repo <repo-url> --boundary "<one-line boundary>"`
   Compose keeps the highest-level proof per run, unions `levels`/`evidence`/`traffic`,
   unions `chains.json` (candidates stay candidates), and writes a `composite-*` run.
3. Verify:
   - `wraith escalation <composite-id>` -> `cia_now` has C/I/A, `missing: []`
     (composite tactic has no AXES entry; escalation falls back to its CVSS vector).
   - `wraith provenance <composite-id>` -> `harness_authored` matches the sources.
4. Keep blocked axes as candidates in `chains.json`/notes; do not upgrade a candidate
   to P5 unless a second-order execution was actually observed.

Note: compose does not create `episode.jsonl`; a stored-injection P5 chain still needs
the scripted-episode path (see wraith-scripted-episode).

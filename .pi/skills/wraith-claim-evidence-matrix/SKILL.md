# MCP claim-vs-evidence matrix

Consolidate a multi-run target campaign into one claim/evidence matrix so the
loop can stop on a named saturation condition instead of re-running the same
axes.

## When to use

Several runs for one repository have proven P4/P5 findings and probes have
named blockers, but no single file shows the whole picture (claims, proof
levels, axis coverage, chain proofs, blocked paths).

## Procedure

1. Pick the repository slug (for example `agent-desktop`) and the runs root
   (`WRAITH_RUNS`, usually `.wraith/runs`).
2. Run `matrix.py`: it scans every run manifest/target/triage/proof/chains
   file whose origin matches the slug and emits Markdown with:
   - each run's status/level/CVSS, tactic, tool, and P4 evidence kinds;
   - proven chain templates (P5);
   - the triage claim table with `enforced` flags;
   - CIA values read from each best proof's CVSS vector.
3. Compare the table with the triage claims and write the remaining blockers
   beside the matrix. Stop the loop only when every reachable axis has a
   graded proof or a named blocker.

```bash
python3 .pi/skills/wraith-claim-evidence-matrix/matrix.py \
  --slug agent-desktop --runs-root .wraith/runs \
  --out .wraith/runs/scope-.../claims-matrix.md
```

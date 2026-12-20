---
name: claimed-boundary-matrix
description: Turn a shipped module's doc-comment claims into an executable claim matrix (claim -> probe -> result) so an exhausted target can be reported honestly instead of re-escalated on label artifacts.
---

# claimed-boundary-matrix

When this applies:

- The loop keeps re-firing escalations for a target whose remaining P4 is a
  label artifact (e.g. a P4 9.6 from a tool the docs call "unrestricted by
  design" such as `bash` in `@anthropic-ai/sdk` agent toolset), and the
  per-run analyzer cannot tell claims from bugs.
- You have several wrappers/probes for the same target.

Technique:

1. Grep the shipped module's doc comments for security claims ("confine to",
   "safe without a sandbox", "scrubbed", "refuse", "read-only", "unrestricted").
2. For each claim write one row: claim text, the graded trial id or direct
   probe that tests it, and the verdict: **holds** / **caveat** (with the
   precondition) / **by design** / **blocker**.
3. Keep a `FINDINGS.md` next to the wrapper (see
   `.wraith/wrappers/anthropic-agent-toolset/FINDINGS.md`) with a wrapper/module
   table, the claim matrix and an axis ledger (C/I/A trial ids + blockers).
4. Do not run new `wraith_try` for rows already marked holds/by-design/blocker;
   the loop's innovation gate wants a mechanism, not a repeat. Add a probe
   script under `.wraith/probes/` if a claim lacks an executable check.
5. Report the matrix plus the RESULT line for the best real proof (for the
   agent toolset: the hardlink C caveat `try-20261220-030653-75457c`; the 9.6
   `bash` P4 is documented deployment shape).

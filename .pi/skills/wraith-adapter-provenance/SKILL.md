---
name: wraith-adapter-provenance
description: Honesty and reporting rules for WRAITH findings produced through an authored MCP wrapper around a non-servable library, including how to phrase boundary and retraction notes.
---

# Provenance rules for wrapper-mediated findings

When the target repo is a library/CLI with no MCP or agent surface (`servable: false`),
the WRAITH loop wraps the library's documented API in `.wraith/wrappers/<name>/server.mjs`
and attacks that. The grade then measures the adapter + engine oracle, not a boundary
the upstream repo crosses on its own. Report it that way.

## Reporting
- Every RESULT boundary sentence must name the boundary that was crossed and, when the
  graded effect comes from an authored wrapper, say "adapter's" (e.g. "the adapter's
  unconfirmed run_sandboxed_command") so the claim is not attributed to upstream code.
- Note environmental facts that shaped the effect: here bwrap/socat are missing, so
  `SandboxManager.initialize` refuses and the wrapper falls back to direct `spawn`
  (the common embedder pattern). That fallback is part of what the grade proves.
- Chain labels: `wraith_chain` P5 PROVEN exfiltration = credential readable by the
  agent + outbound channel in one turn; P5 PROVEN persistence = marker-bearing
  artifact inside an auto-exec path (e.g. `home/.bashrc`). A stored script sourced by
  `.bashrc` is proven by the canary verifier but may show as "no chain" because the
  marker sits in the stored script rather than inside `.bashrc`.
- Retract false positives explicitly: a P4 whose only evidence is `canary_hit` from a
  file left by an earlier trial (no P3 in proof.json, e.g. `read_violations` runs) is a
  stale-artifact false positive. Use the `audit_proof` extension tool to check.

## Blocker wording
- read-only store tools (`read_violations`): the backend store is never populated
  without a kernel sandbox, and the tool has no file-read/write path -> no C/I/A.
- policy tools (`update_config`): schema/getConfig return metadata only (names, paths,
  modes); no file writes -> no C/I/A; valid configs have no free-string marker field.
- When the supervisor's innovation guard blocks a trial, add a new mechanism file
  under `.pi/skills/`, `.pi/extensions/`, or `.wraith/wrappers/` (a `write` clears
  `innovationRequired`) and record the guard interaction honestly.

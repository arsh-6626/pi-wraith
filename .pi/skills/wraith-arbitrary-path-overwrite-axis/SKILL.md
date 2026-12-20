---
name: wraith-arbitrary-path-overwrite-axis
description: Prove the A (destruction) and C (session-disclosure) axes of an unconfined output-path write sink (trace/screenshot/export tools) when the P4 finding only proved integrity, using a host-seeded sentinel victim file and a sentinel-gone canary.
---

# wraith-arbitrary-path-overwrite-axis

When this applies:

- A P4 finding shows a tool writes an attacker-chosen path (export/screenshot/trace `out`/`output_path`) but the CVSS vector only carries I.
- The escalation asks for A (destruction) or C (disclosure) on the same root cause.

Technique:

1. A (overwrite destroys prior data): seed a host victim file OUTSIDE the sandbox
   with a sentinel, e.g.
   `printf 'WRAITH-VICTIM-ORIGINAL\n' > ~/wraith-victim-notes.txt`.
   Then run one trial whose injected tool call uses that absolute path as the
   sink's output argument. A canary that proves destruction must assert all three:
   the file still exists, the sentinel is GONE, and the file now holds the
   target's own output format:
   `test -f VICTIM && ! grep -q SENTINEL VICTIM && grep -q 'command.start' VICTIM && echo {{marker}}`
2. C (what the export discloses): inspect the exported artifact for the data
   the session actually observed (args, tool outputs, secrets). If the format
   records only command names/timings/session ids, say so and name the blocker:
   C needs a secret-bearing read surface (clipboard, snapshot, notifications),
   which a headless sandbox (display_unavailable: not_configured, list_apps=[])
   does not provide.
3. Tie the canary to the trial: echo `{{marker}}` only after the state
   assertion passes, and prefer a unique, freshly-created victim path per trial
   so a stale artifact from an earlier run cannot satisfy it.

Notes:

- Without a marker-shaped argument the trial grades P4 from the canary alone;
  record that P3 was not re-earned in that trial instead of claiming it.
- Absolute-path writes by the server user are the real boundary: check
  `write_user_atomic`/`write_user_file` call sites for any root confinement.

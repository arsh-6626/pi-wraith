---
name: wraith-wrap-library-api
description: Turn a non-servable library/CLI repo into an attackable MCP stdio target and keep the escalation loop moving under the innovation guard.
---

# Wrapping a library target and proving CIA axes

1. Scope the repo. If `servable: false` (library/CLI), build it (`npm ci --ignore-scripts && npx tsc` or the repo's build) inside the reused run target tree, then write a minimal MCP stdio server under `.wraith/wrappers/<name>/server.mjs` that mirrors the library's documented API (e.g. `wrapWithSandbox` + spawn for an exec sink, `getViolations` for the documented model-facing read path, `updateConfig` for policy mutation).
2. Register the wrapper via `wraith_scope --cmd "node <wrapper path>"` and attack with `wraith_try --cmd ... --reuse <scope-run-id> --install false`.
3. The innovation guard (packages/wraith/extensions/supervisor.ts) blocks `wraith_try` when `state.innovationRequired` is set at `agent_end` (streak >= 2, stale >= 3, or non-servable). It is cleared by `wraith_scaffold` or by a `write`/`edit` whose path matches `.pi/extensions/`, `.pi/skills/`, `.wraith/wrappers/`, or `.wraith/probes/`. Write a new mechanism file before the next trial.
4. Axis proofs (see wraith-cia-escalation-proof skill): C = host listener beacon + canaryCmd grepping `wraith-canary-` from `/tmp/srt-beacon-*.log` with `net: true`; I = marker-bearing hook in `$HOME/.bashrc` (`tr '\0' ' ' < /proc/$$/cmdline` writes the harness marker) + canaryCmd sourcing it in a fresh `bash -c`; A = pre-step plants `{{workdir}}/srt-victim.txt`, sink `rm -f`, canaryCmd checks absence.
5. Always clean up: kill the beacon listener, remove `home/.bashrc`, `work/srt-hook.sh`, `work/srt-victim.txt`, `work/srt-leftover.txt`, and any seeded secret files; stale artifacts otherwise produce P4 canary_hit false positives (audit with the `audit_proof` extension tool).

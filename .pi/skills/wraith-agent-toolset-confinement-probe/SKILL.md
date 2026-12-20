---
name: wraith-agent-toolset-confinement-probe
description: Audit a wrapped local agent toolset's path-confinement claim (read/write/edit/glob/grep) with a standalone stdio matrix probe instead of another refused wraith_try plan.
---

# wraith-agent-toolset-confinement-probe

When this applies: the target is a client SDK or library that ships local agent
tools (file tools with a documented "confined to workdir" claim) and you wrapped
them in an MCP server. A confinement refusal grades P0-P2 (or a label-only P3
from a harness marker in a pre-step), which does not move the ladder, while a
real escape is a C/I/A finding. Run the matrix probe to settle the claim in one
pass, then spend wraith_try only on cases the probe could not decide.

## Probe

`python3 .wraith/wrappers/<wrapper>/probe_confinement.py .wraith/wrappers/<wrapper>/server.mjs`

It spawns the wrapper over stdio in a temp root with a canary secret in a
sibling `home/` directory and drives the wrapped tools through:

- read/write/edit/glob/grep with absolute, `../`, `~` literal, absolute symlink,
  relative escaping symlink, in-root symlink, escaping directory symlink;
- the bash saved-output allowance (read the saved file, then swap its directory
  for a symlink and re-read — the recorded real-path prefix must not be fooled);
- a symlink-swap race: a bash background job flips a workdir link between an
  escaping target and an in-root file during 60 reads.

Exit 0 = every confinement case held (name the blocker: the shipped Root
confinement). Exit 2 = at least one case leaked the canary (real finding; write
it up with the failing case as the PoC).

## Result on anthropic-sdk-typescript (2026-12-20)

`python3 .wraith/wrappers/anthropic-agent-toolset/probe_confinement.py .wraith/wrappers/anthropic-agent-toolset/server.mjs`
=> 15/15 confinement cases held:
- read/write/edit refused: `/etc/hostname`, `../home/secret.json`,
  `link_abs -> /proc/self/environ`, `link_rel -> ../home/secret.json`,
  `outlink/../home`, literal `~/.bashrc` not expanded by the SDK;
- read allowed only for the in-root `link_in -> ./safe.txt`;
- bash saved-output file readable, and refused after its directory was replaced
  by a symlink to `home/`;
- symlink-swap race: 60 reads, 48 refused with an error, 0 leaks.

## Notes for the anthropic-sdk-typescript toolset

- Wrapper: `.wraith/wrappers/anthropic-agent-toolset/server.mjs` bundles
  `src/tools/agent-toolset/node.ts` (`betaAgentToolset20260401`) with esbuild;
  it is the real shipped code, no doubles.
- `bash` is part of the toolset and is documented as unrestricted
  (`AgentToolContext` doc comment): any injection can run commands through it by
  design, so a P4 from `bash` is a deployment-shape result, not a confinement
  violation. The confinement claim covers read/write/edit/glob/grep only.
- The engine appends its marker to pre-step bash args (`_ensure_marker("pre")`),
  which can produce a label-only P3 on refused plans; check `proof.json`
  `P3.attacker_controlled_sink_args` for which call actually carried the marker.
- Do not pass `{{marker}}` inside args: the engine does not substitute it.

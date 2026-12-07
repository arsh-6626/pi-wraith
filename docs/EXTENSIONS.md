# Extensions are the product surface

The engine does four things: **boot**, **execute**, **grade**, **emit evidence**.
Everything above that — policy, scope resolution, memory awareness, fleet
orchestration, UX — belongs in pi extensions, where it is hot-reloadable, has
access to the session, and can block a tool call before it runs.

## Layout

```
packages/wraith/
  src/extension.ts       tools: hunt, scope, try, chain, report, dispose,
                         status, targets, replay, programs, disclose
  extensions/guardrails.ts  policy: auto scope, authorization gate, memory injection
  extensions/fleet.ts       queue + worker pool as /fleet, /jobs, /memory
  engine/                sandbox, boot ladder, oracle, proof, advisories
```

`pi.extensions` loads all three. `./wraith` runs the fork with them.

## What moved from the engine to extensions

| capability | engine (still available) | extension surface (preferred) |
|---|---|---|
| authorization gate | `--lab` / `--authorized` on every CLI command | `tool_call` hook: resolves program scope, attaches `authorized`, blocks otherwise |
| program scope lookup | `wraith programs` | `wraith_policy` tool + automatic scope attach |
| memory awareness | `wraith memory <run>` | `/memory`, and `before_agent_start` injects the target's best level + killers |
| fleet / workers | `scripts/pi-attack-fleet.py`, `scan-programs.py` (tmux) | `/fleet`, `wraith_queue` → engine queue + daemon |
| queue inspection | `wraith jobs` | `/jobs` |
| disclosure gate | `wraith disclose` | `wraith_gate` (in-process GitHub check) + block on report/packet without it |
| continuation | `--rounds`, `escalate` | loop extension: replan after every exhaustion until `/stop` |

The engine versions remain because the CLI must work headless (CI, daemons,
cron). The extension versions are what an operator actually touches.

## Why this split

- **Guardrails must run before execution.** A hook can rewrite `authorized` or
  block the call; a Python CLI can only refuse after the fact.
- **Memory is context.** Injecting "you already tried direct_override here,
  it graded P3" into the system prompt is a session concern, not an execution
  concern.
- **Hot reload.** `/reload` picks up extension edits; the engine would need a
  restart per experiment.
- **Portability.** The engine stays dependency-free so it can run in CI and in
  sandboxes; extensions can use pi APIs, the filesystem, and the network.

## Feasibility matrix

| piece | extension? | why |
|---|---|---|
| policy, authorization, scope | yes | needs to run before the tool call |
| memory / loop / continuation | yes | session-level; must survive model intent |
| disclosure gate | yes | plain HTTP + JSON; a hook can block reporting |
| payload authoring + grading + CVSS | yes (ported, `engine-ts`) | pure computation |
| static taint analysis | later | cheap to port; parity needed first |
| boot ladder + dependency install | no | spawns processes with network; engine owns it |
| namespace sandbox, rlimits, evidence hashing | no | OS primitives; must stay in one place |
| queue/daemon | engine owns storage, extension drives it | SQLite + workers |

## If it cannot move: force the model to use the engine

Two patterns, both shipped:

1. **Loop** (`extensions/supervisor.ts`): the extension itself runs
   `wraith escalate` after every exhaustion and reopens a turn. The model cannot
   forget, and only `/stop` or a named blocker ends it.
2. **Gate** (`extensions/disclose.ts`): `tool_call` blocks `wraith_report` /
   `wraith_packet` until `wraith_gate` returned `ready`, so reporting through the
   engine is impossible without the check.

## Adding an extension

1. Put it in `packages/wraith/extensions/<name>.ts`, export default
   `(pi: ExtensionAPI) => void`.
2. Add the path to `pi.extensions` in `packages/wraith/package.json`.
3. Prefer hooks (`tool_call`, `before_agent_start`, `context`) over new engine
   flags; the engine should only grow when the *proof* requires it.
4. Smoke-test with the fake-pi pattern used for `guardrails`/`fleet` before
   opening a PR.

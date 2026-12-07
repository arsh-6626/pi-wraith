# ARTEX salvage notes

Cloned `jiwoochris/artex-global` (AGPL-3.0, upstream `Autumn-27/ARTEX` is no
longer reachable). Go backend + Next.js frontend, ~390 Go files, 26 MB.

## License boundary

ARTEX is **AGPL-3.0**. This fork is MIT (inherited from pi). Copying ARTEX code
would force the whole product to AGPL, including its network-use clause. So:

- **not taken**: any Go source, prompts verbatim, schema text, UI code.
- **taken**: design ideas, reimplemented from scratch in TypeScript extensions.

If a piece is ever worth copying rather than re-deriving, it has to be a separate
process/repo with its own license, not vendored here.

## What it actually does (from reading the tree)

| mechanism | where | idea |
|---|---|---|
| persistent planner todo | `agent/planner.go` (`renderPlannerTodos`, `TodoStore`) | one plan per task, injected into **every** planner wake-up, with hard rules: only dispatch steps whose prerequisites are done, mark satisfied ones completed, never re-dispatch pending/in-progress |
| trigger-driven planning | `TriggerEvent` (`done`, `finding`, `goal`, `goal_deleted`, `goal_edited`, `cancelled`) | each planning round is caused by a concrete change, not a rescan |
| dual graph | `db/schema.sql`: `assets`, `exploration_nodes/edges/anchors` | "what the target is" vs "how far it was tested", linked by anchors |
| findings vs nodes | `agent/finding_workflow.go` | a finding has its own id and must carry evidence (commands, output, traffic refs); a node is where it was found |
| traffic binding | `intercept/`, `bind_finding_traffic` | a finding is only worth reporting when the recorded traffic proves it |
| guard | `guard/` | out-of-scope / approval gate before execution |
| skills | `skills/playwright-cli`, `scopesentry`, `api-recon` | markdown skills bound to tools — same shape as pi skills |
| wrap-up / terminal reason | `agent/wrapup.go`, `terminalreason.go` | every stop has an enumerated reason |

## Adopted here

1. **`extensions/todo.ts`** — per-session shared plan (`.wraith/todo.json`), tool
   `wraith_todo` (add/start/done/list/clear), `/todo` command.
2. **Loop injection** — `extensions/supervisor.ts` now injects the rendered plan
   into every forced turn, and seeds a first step when the agent never wrote one.
   This is the "plan survives exhaustion" property, reimplemented.
3. **Evidence-before-report** — already enforced: packet/report blocked until a
   P4 artifact exists and the gate is clean.
4. **Guard** — `extensions/guardrails.ts` (scope/authorization), same role.
5. **Attribution** — memory + `attempts.jsonl` cover "what has been tried" in
   place of the exploration graph's anchors.

## Taken since

- **Trigger events**: the loop message now opens with the cause
  (`Trigger: agent settled below target (last tool, best level, attempts)`)
  instead of a generic nudge.
- **Terminal reason enum**: `pursuit.json` and the CLI summary carry
  `stop_reason` — `target_reached | ladder_exhausted | budget | operator |
  no_servable_entrypoint`. `/loop status` shows the loop's own reason.
  (`ARTEX`'s `terminalreason.go` idea, reimplemented.)

## Still worth taking (not yet built)

- ~~Trigger events~~, ~~terminal reason~~: done above.
- **Terminal reason enum (extended)**: `stop_reason: target_reached | blocker:<kind> |
  budget | operator | duplicate | no_servable_entrypoint`. Makes "why did it
  stop" queryable instead of prose.
- **Traffic binding**: done. `traffic.jsonl` records, per trial, the tool call
  that carried the marker with its arguments, output and hash; `proof.json`
  carries them under `evidence.traffic`; `wraith packet` ships
  `traffic.json`; `wraith_traffic`/`/traffic` read them back.
- **Finding vs node ids**: we already separate `plan_id` from `finding_id`
  (`WRAITH-…`), worth keeping explicit in the packet.

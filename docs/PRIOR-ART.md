# Prior art: why they don't give up, and where we did

Read 2026-12-07 from the projects' own docs.

## ARTEX (`Autumn-27/ARTEX`, `jiwoochris/artex-global`)

- **Dual graph**: an *asset graph* ("what the target is") and an *exploration
  graph* ("how far it has been tested"), linked by anchors, both in PostgreSQL.
- **Planner loop + N worker goroutines per task**, with a **shared multi-round
  todolist**: the planner re-plans every round from what workers learned.
- Engine handles intent assignment, timeouts, pause and drain per task.
- MITM proxy, OAST callbacks, approval gate.

Why it doesn't give up: the todo list is never "done" while the exploration
graph has untested anchors; a new round is planned from the graph, not from a
static recipe. State lives in Postgres, so a restart resumes.

## PentAGI (`vxcontrol/pentagi`)

- DB hierarchy **Task → SubTask → Action → Memory** (PostgreSQL + pgvector), so
  execution is resumable at any level.
- **Execution monitoring** and optional **intelligent task planning**: a
  supervisor reviews what happened and re-issues tasks.
- **Smart memory**: long-term storage of research results and successful
  approaches for future flows.
- Optional knowledge graph (Graphiti/Neo4j) for hosts, services, findings.
- 20+ tools inside a Docker sandbox.

Why it doesn't give up: memory is a first-class table, and monitoring can
re-plan. A failed action is a row, not a dead end.

## Strix (`usestrix/strix`)

- Multi-agent orchestration, agents in Docker, explicit **PoC validation**
  before a finding is reported ("not false positives like static scanners").

## What that says about ours

| capability | ARTEX | PentAGI | WRAITH before | WRAITH now |
|---|---|---|---|---|
| persistent attempt memory | exploration graph | memory table | per-run `attempts.jsonl` | **`~/.wraith/memory/<target>.json`** |
| untried-combination tracking | anchors | tasks | none | **`memory.untried()`** |
| replan after exhaustion | planner round | supervisor | stop → exhaustion report | **`--rounds` replan** |
| asset structure | asset graph | knowledge graph | `repo-graph.json` | same |
| restart/resume | Postgres | Postgres | `resume` from `pursuit.json` | same |
| sub-agents | workers | specialists | `pi-crack` | same |
| OAST / callbacks | yes | todo (post-exploit) | no (sandbox network off) | **gap** |
| parallel workers per target | yes | yes | no | **gap** |

## The two gaps we just closed

1. **No memory between runs.** Every hunt started from zero and re-tried the
   same payload family. Now each attempt (tool × carrier × family × mutator ×
   level) is written to a per-target memory file, and the planner context
   carries `best_level`, `killers` and the untried list.
2. **Exhaustion was terminal.** A dead ladder went straight to the last-resort
   sweep. Now, while budget remains, `--rounds` seeds new rounds from the
   untried combinations in memory — the same idea as ARTEX's multi-round
   todolist and PentAGI's re-planning, scoped to what this harness can execute.

## Deliberate differences

- We stay **source-only, local, network-off**. OAST callbacks and live-target
  exploitation are what ARTEX/Strix do; that is a different authorization and
  evidence model, and it is why our findings are reproducible from a PoC bundle.
- We keep the **deterministic oracle**. Their agents decide both what to try and
  what counts; we only let the model decide what to try.

## Still missing (honest list)

- Long-lived daemon with a real task queue (we have a run queue + resume).
- Parallel workers inside one target (pi sessions are parallel across targets).
- OAST/callback server for blind injection classes (DNS/HTTP beacons) — needs an
  explicit `--net` scope decision, not a default.

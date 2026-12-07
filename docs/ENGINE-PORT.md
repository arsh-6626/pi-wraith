# Porting the engine into pi

Yes, the engine can be an extension — but the port is incremental and gated by
parity, not a rewrite. `/docs/EXTENSIONS.md` covers policy-level extensions;
this file tracks the *engine* port.

## Why port at all

- one process: a trial no longer shells out to `python3 -m wraith`
- one language: payload synthesis, grading and the MCP client share types with the tools
- no `PYTHONPATH`/env plumbing, no JSON parsing at the boundary
- pi's nested model calls become available for the brain

## Ported so far (`packages/wraith/engine-ts/wraith.ts`)

| piece | notes |
|---|---|
| MCP stdio client | initialize / tools.list / tools.call, ndjson |
| deterministic oracle | directive extraction, last-instruction-wins |
| payload synthesis | 5 families, 4 mutators, schema-driven arg fill, marker attribution |
| trial runner | boot one command, one model turn, tool dispatch |
| grading | P0–P3 + artifact scan for P4 |
| CVSS 3.1 | scope-changed base score, rounds up to one decimal |

Exposed as `extensions/native.ts` → `wraith_native_try` (in-process, no Python).

## Still Python (on purpose, for now)

static surface analysis · boot ladder (deps, shims, docs-derived flags) ·
namespace sandbox + rlimits · brain/episode · pi-crack · memory/replan ·
queue + daemon · report / CVE JSON / packet / disclosure gate · replay.

These are either expensive to re-verify (grading, evidence) or rely on process
and OS behaviour that is cheaper to keep in one place.

## The parity gate

`packages/wraith/engine-ts/parity.ts` runs the same plan through both engines on
the lab fixture and fails if the grade differs:

```
ts: {"level":"P4","cvss":9.6}
py: {"level":"P4","cvss":9.6}
parity ok
```

CI runs it on every push. Every ported piece extends this file with a case
before the Python version is deleted.

## Order of porting (next)

1. surface analysis (regex + call graph) — feeds the graph the brain reads
2. boot ladder — needs the shim, which is Python; port the shim or call it
3. brain/episode — reuse pi's provider layer instead of `WRAITH_MODEL_URL`
4. memory/queue — SQLite via a Node driver
5. report/packet — pure templating, easiest to move last

Only after 1–5 does `engine/` become a reference implementation rather than the
runtime.

# Git workflow

WRAITH is developed like the security software it is: every change is attributable
and every claim is checkable.

## Branches

| prefix | use |
|---|---|
| `feat/<issue>-<slug>` | new capability |
| `fix/<issue>-<slug>` | bug |
| `perf/<issue>-<slug>` | analysis cost |
| `chore/<slug>` | tooling, docs, CI |

`main` is the release line. Work lands through a pull request.

## Commits

Conventional Commits, one concern per commit, body explains *why*:

```
fix(surface): one BFS per source scope instead of per (source, sink)

A 429-file repo took minutes because every source ran its own BFS.

Fixes #10
```

Rules:

- A commit that fixes an issue references it (`Fixes #N`) in the body.
- Do not mix a behaviour change with a refactor or a docs sweep.
- If a change was found by running the harness against a real target, name the
  target and the run id in the body. That is how the research log stays honest.

## Pull requests

The template asks for the run id and the proof level. A PR is mergeable when:

1. `cd packages/wraith/engine && python3 -m unittest discover -s tests -v` passes;
2. `CI / build-check` passes (typecheck + biome);
3. `wraith-engine` passes;
4. for behaviour changes, an end-to-end run reaches the same or a better proof
   level than before (or the change is a deliberate negative result).

## Releases

`CHANGELOG` style is not used yet; the research log (`docs/RESEARCH-LOG.md`) and
the issue history are the audit trail. When the engine gets external users, tag
`v0.x.0` on `main` and summarise the closed issues.

## Why this matters here

A false positive costs more than a missed target: it burns credibility with a
maintainer and pollutes the disposition corpus. Small commits and issue-linked
PRs make it cheap to find the change that introduced one.

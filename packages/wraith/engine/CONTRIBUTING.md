# Contributing

This is a security research harness. Two rules override everything else:

1. **Never test a system you do not own or have written authorization to test.**
   `hunt` refuses to run without `--lab` or `--authorized`.
2. **Never send a report automatically.** WRAITH produces packets; a human sends
   them.

## Workflow

- Every change starts as an issue. Bugs are labelled `bug`, capability gaps
  `enhancement`, and anything that changes the proof ladder `proof-ladder`.
- Branches: `fix/<issue>-<slug>`, `feat/<issue>-<slug>`.
- Commits: Conventional Commits, body references the issue (`Fixes #12`).
- A PR is mergeable only if `python3 -m unittest discover -s tests -v` passes from
  `packages/wraith/engine` on a machine without Docker (the default runtime is
  `unshare`, with a rlimit fallback).

## Definition of done for a bug

1. A failing test exists that reproduces it.
2. The fix makes that test pass.
3. The end-to-end lab run still reaches P4 (`tests/test_e2e.py`).

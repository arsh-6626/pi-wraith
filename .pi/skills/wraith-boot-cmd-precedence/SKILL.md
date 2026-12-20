---
name: boot-cmd-precedence
description: Fix and work around the per-target boot-hint cache that silently serves an earlier wrapper's tool surface when wraith_scope/wraith_try is given a new --cmd.
---

# boot-cmd-precedence

Symptom:

- `wraith_scope --cmd <new wrapper>` returns the OLD wrapper's tool list (e.g.
  `bash read write edit glob grep` instead of `memory`), and `boot.json` argv
  names the previous wrapper + a previous run's sandbox workdir.
- Cause: `pursuit.py` loaded the per-target boot hint from memory
  (`self.mem.data["boot"]`) and `boot.boot()` tried that cached candidate
  before the declared candidate.

Fix (already applied in `packages/wraith/engine/wraith/pursuit.py`):

```python
hint = None
# An explicit --cmd is the operator's chosen entrypoint: never let a
# cached boot hint from an earlier (or another session's) wrapper win
# over it and silently serve the old tool surface.
if getattr(self, "mem", None) is not None and not self.s.opts.get("cmd"):
    hint = (self.mem.data.get("boot") or None)
```

Verify: `cd packages/wraith/engine && python3 -m unittest tests.test_wraith`
(105 tests OK). Re-run `wraith_scope` with the new `cmd`: the tool list and
`boot.json` argv must match the new wrapper and the current sandbox workdir
(not a stale `scope-*/work`).

Also remember: `wraith_try` must pass the same `cmd`; `reuse` only reuses the
target tree + sandbox, not the launch command.

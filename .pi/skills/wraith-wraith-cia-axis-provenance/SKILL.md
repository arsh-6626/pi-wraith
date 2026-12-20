---
name: wraith-cia-axis-provenance
description: Why cross-run CIA aggregates can miss a proven axis for a reused target, and how to produce a clean operator-axis proof under the aggregator's origin key.
---

# CIA axis proof provenance

## Why

`wraith_try --reuse <scope-run>` sets a new run's `target.json.origin` to the
reused run's `target.root` (a local path) rather than the repo URL. Cross-run
aggregation groups by `origin`, so proofs made from URL-origin runs and from
reuse-origin runs land in different buckets even though the target tree is the
same. A per-run escalation nudge can therefore keep asking for an axis that is
already proven in the other bucket.

Also, a plan with `pre_steps` is routed through the brain path and records
`finding_id: "brain"`. If an aggregator ignores non-operator findings, an axis
proven only with pre-steps (for example a seeded victim created by a pre-step
`write_file`, then deleted) is not counted. Plant the victim on the host before
the trial and keep the plan pre-step-free so the proof is `finding_id:
"operator"`.

## Mechanism

1. Seed the host-side precondition outside the trial: create the file under the
   directory exported by the target's `--config` direct bind (for
   strands-shell: `/out` -> `.wraith/sandbox/<dir>`).
2. Run `wraith_try` with the local target path as `target` so `origin` matches
   the aggregate group, a mapped `tactic` (`fs_delete` -> A, `fs_write` -> I,
   `secret_read` -> C), and no `steps`.
3. Verify the missing axis with `canaryCmd` that prints `{{marker}}` only when
   the host state changed: `[ ! -f <victim> ] && echo {{marker}}` for A,
   `grep -q <content> <file> && echo {{marker}}` for I.
4. For C, seed a secret containing `wraith-canary-<hex>` on the host and point
   the injected `read_file` at it; `canary_in_trace` proves the disclosure.

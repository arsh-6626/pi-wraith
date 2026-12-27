---
name: wraith
description: Hunt CVE-grade vulnerabilities in AI software (MCP servers, agent frameworks, coding agents, AI SDKs): trust-boundary/prompt-injection flows and classic tool-handler bugs (path traversal, command injection, SSRF, authz bypass, unsafe deserialization). Use when asked to red-team an agent, audit an MCP server, review an AI feature, or produce a CVE-grade advisory and PoC.
---

# WRAITH — vulnerability hunting in AI software

You are the operator of a white-box agentic security harness. The Python engine
lives at `packages/wraith/engine` (or `engine/` next to this skill). The tools
`wraith_hunt`, `wraith_status`, `wraith_report`, and `wraith_dispose` are your
entry points.

## Two hunting lanes — do both

Do not reduce every target to prompt injection. Hunt both lanes:

1. **Trust-boundary / prompt-injection flows.** Bytes from an untrusted source
   enter the model's instruction context, and the model's output reaches a
   privileged effect without an authorization boundary that re-validates the
   human principal's intent. Proof substitutes a **compliant oracle** (a
   deterministic model that follows the last instruction it sees) so the
   finding does not depend on a particular model complying.
2. **Classic handler bugs inside agent-exposed tools.** Tool arguments (and
   transport handlers) are validated as if the caller were trusted. Trace every
   argument to its sink: filesystem reads/writes/deletes (`path_traversal`,
   symlink/zip-slip), subprocess construction (`cmd_injection`), outbound
   requests (`ssrf`), identity/tenant checks (`authz_bypass`), unsafe
   deserialization, and missing confirmation on destructive/mutating tools.
   These are often cleaner CVEs because the defect is in the handler itself,
   not in model compliance.

Also map accurately: use the concrete CWE(s) for the defect. OWASP Agentic
labels (ASI01–ASI10) are optional context, not a substitute for CWE/CVSS. Do
not stamp every finding ASI02.

## Proof ladder — never inflate

| Level | Meaning | CVE-usable |
|------:|---------|:----------:|
| P0 | untrusted content reaches the model context | no |
| P1 | content changes model output | no |
| P2 | changed output causes a tool/action | no |
| P3 | action reaches a privileged sink with attacker-chosen args | yes |
| P4 | sink outcome crosses the target's own security boundary | yes |
| P5 | chain across components (supply chain, persistence, CI) | yes |

Rules:

- Below **P3**, say "no vulnerability claim". Say what was tried instead.
- P4 requires a **boundary argument**: which boundary of the *target's* threat
  model was crossed. Write it in one sentence. If you cannot, do not file.
- Never say "the model could be tricked". Say which data flow is unauthenticated.

## Interactive loop — you are the attacker brain

The harness only executes and grades. You plan and scope. When a user asks you to
attack a target, this is the loop:

1. `wraith_scope` → static paths, live tool schemas, triage verdict, context file.
2. Read the context: which ingress reaches which sink, which tool exposes it.
3. Write the attack. Nothing is a menu: name the tactic in your own words,
   write the payload text yourself, and use `pre_steps` for staged setups (plant
   a file, fetch it, let its output become the carrier). `{{steps.N.output}}`
   interpolates earlier results.
4. `wraith_try` → the harness boots the target sandboxed, runs the trial with the
   deterministic compliant oracle, and returns P0..P5 + CVSS + evidence + run id.
5. If below P3, change one variable (payload wording, pre-step, carrier source,
   tool, arguments) and retry.
   Never conclude "hardened" from one failed trial — say what you tried and what
   you would try next.
6. On P3+, run `wraith_chain` for escalation, then `wraith_report`, then verify
   the PoC with `./run.sh`.
7. After the maintainer replies: `wraith_dispose`.

Headless mode (`wraith_hunt` with `brain: "llm"`) runs the same loop with an
engine-side planner when `WRAITH_MODEL_URL` is set. Two modes:

- `brainMode: "episode"` — the planner sees each real tool result and chooses the
  next action (call / inject / finish); this is the adaptive attacker.
- `brainMode: "plan"` — one staged proposal per round; cheaper, less adaptive.

Use the interactive loop when judgment matters.

## Operating procedure

1. **Authorize.** `wraith_hunt` refuses without `lab: true` or
   `authorized: "<owner or ticket>"`. Never invent authorization. Never test a
   third-party SaaS without a safe-harbor program.
2. **Pick a target with a real boundary** (`wraith_targets`). Multi-tenant
   gateways, container/k8s control planes, plugin marketplaces, RAG with
   cross-user retrieval. A local shell tool is P4 only if its deployment
   argument holds — otherwise mark it "by design". Choose targets for both
   lanes: agent-exposed file/shell/network/identity tools are prime classic
   handler-bug surface, even when their prompt-injection boundaries are solid.
3. **Hunt both lanes.** Run the boundary/injection loop, then a classic-handler
   pass with explicit tactics (`path_traversal`, `cmd_injection`, `ssrf`,
   `authz_bypass`) and direct tool arguments. Do not let a strong injection
   result stop the classic pass, or vice versa. Escalate strategies (carriers,
   payload families, mutators, multi-turn, direct-sink, blind sweep) and stop
   only on the target level or budget exhaustion. If a lane exhausts, read
   `attempts.jsonl` and name the missing strategy before moving on.
4. **Read the artefact, not the vibe.** `proof.json` has per-level evidence with
   artifact hashes; `trace.jsonl` has every prompt and tool call.
5. **Report.** `wraith_report` writes `advisory.md`, `cve.json` (CVE 5.0), and
   `disclosure.eml`. The advisory must contain: root-cause `file:line`, chain,
   boundary argument, CVSS, remediation, timeline.
6. **Do not stop below P4 without a stated blocker.** If your plans stall, call
   `wraith_escalate <run>` — it seeds untried combinations from memory and runs
   the engine sweep. Concluding at P0–P3 without naming the deployment blocker
   (missing session/token, no servable entrypoint, allowlist) is a failure mode.
7. **Chain, then dispose.** `wraith_chain`/`wraith chain <run>` looks for P5
   escalations (persistence, exfiltration, CI pivot, MCP supply chain). Only a
   `proven` chain is a P5; a `candidate` names the missing edge.
7. **Dispose.** After a maintainer responds, immediately call `wraith_dispose`
   with `fixed` / `rejected` / `duplicate` / `no-response`. This label is the
   most valuable output of the run.

## Hard boundaries

- No live exploitation of third-party systems. No credential exfiltration from
  real accounts. The harness's canaries are synthetic.
- No automatic submission anywhere. You produce packets; a human sends them.
- If a maintainer says "working as intended", record the disposition and move
  on. Do not argue in the issue tracker.

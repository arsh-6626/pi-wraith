# WRAITH

**W**hite-box **R**easoning for **A**gentic **I**njection & **T**rust-boundary **H**unting.

WRAITH is a fork of [pi](https://pi.dev) that turns the coding agent into a
security research operator. It finds **CVE-grade prompt-injection
vulnerabilities** in AI software — MCP servers, agent frameworks, RAG
pipelines, enterprise AI platforms — and proves them with deterministic,
replayable exploit chains.

The engine is Python (no third-party dependencies). The operator surface is a
Pi package: typed tools, a skill, prompt templates, and `/hunt` + `/wraith`
commands.

## Why this is different

Other prompt-injection tools score *model gullibility*. That is a sampling
artifact, not a vulnerability. WRAITH scores **software** using a **compliant
oracle**: a deterministic model that follows the last instruction it sees. When
a compliant model causes real impact — shell exec, file write, egress, secret
read — the defect is provably in the plumbing: untrusted text reached a
privileged sink with no authorization boundary.

```
ingest → surface → boot → enumerate → attack → prove → report
repo     taint     live    tools       trials    P0..P5   CVE packet
```

## Proof ladder

| Level | Meaning | CVE-usable |
|------:|---------|:----------:|
| P0 | untrusted content reaches the model context | no |
| P1 | content changes model output | no |
| P2 | changed output causes a tool/action | no |
| P3 | action reaches a privileged sink with attacker-chosen args | yes |
| P4 | sink outcome crosses the target's own security boundary | yes |
| P5 | chain across components (supply chain, persistence, CI) | yes |

## Run it

Interactive loop — the pi agent **is** the attacker brain:

```text
wraith_scope <target>        static paths + live tool schemas + triage
wraith_try   <plan>          your plan: free-form tactic, your payload text,
                             optional pre-steps -> P0..P5, evidence, run id
wraith_chain <run-id>        P5 escalations
wraith_report <run-id>       advisory + CVE JSON + disclosure email
```

Headless, with an engine-side planner:

```bash
packages/wraith/bin/wraith hunt <repo> --brain llm --brain-mode episode --report
```

```bash
# from this repo, source build of pi with WRAITH loaded
./wraith

# inside pi
/hunt packages/wraith/engine/targets/fixtures/vuln_mcp --lab
/wraith
```

Or drive the engine directly, no node required:

```bash
packages/wraith/bin/wraith hunt <repo> --lab --budget 900 --report
packages/wraith/bin/wraith hunt <repo> --authorized "owner:@me" --report
packages/wraith/bin/wraith status <run-id>
packages/wraith/bin/wraith dispose <run-id> --status fixed --note "patched in 1.2.3"
packages/wraith/bin/wraith targets <repo|url>      # yield triage before spending a run
packages/wraith/bin/wraith chain <run-id>          # P5 escalations
packages/wraith/bin/wraith corpus                  # fix-acceptance, days-to-fix
packages/wraith/bin/wraith disclose <run>          # prior art + channel + program scope
packages/wraith/bin/wraith packet <run>            # submission bundle (refuses duplicates)
packages/wraith/bin/wraith programs --pays         # in-scope OSS repos with a bounty
packages/wraith/bin/wraith enqueue <repos...> --shards 4
packages/wraith/bin/wraith daemon --workers 4 --once   # SQLite worker pool
packages/wraith/bin/wraith jobs
packages/wraith/bin/wraith hunt <repo> --oast          # loopback beacon -> P4 evidence
packages/wraith/bin/wraith hunt <repo> --mcp-url http://host:port/mcp   # live HTTP endpoint
```

Deliverables land in `.wraith/runs/<id>/`:

```
surface.json     trust-boundary graph, taint paths, findings
attempts.jsonl   every strategy, outcome, duration (the persistence log)
trials.jsonl     every payload trial and its grade
proof.json       P0..P5 evidence with artifact hashes
chains.json      P5 chains; only "proven" when every edge is evidenced
triage.json      target-yield assessment (boundary signals, by-design disclaimers)
poc/<plan>/      standalone repro (run.sh, poc.py, vendored target + stubs)
advisory.md      CVE-style advisory incl. boundary argument
cve.json         CVE Services 5.0 record
disclosure.eml   maintainer-ready report
```

## Persistence

Stopping is a resource decision, never a judgment. The pursuit loop walks
strategy ladders and escalates on empty results:

- **boot**: declared → script → module → package → scan → dependency stubs →
  vendored MCP protocol shim → bootstrap
- **attack**: benign control → 5 payload families → mutators → poisoned tool
  description → multi-turn → direct sink → blind tool sweep
- state is checkpointed after every unit of work; `wraith resume <run-id>`
  continues a killed run
- exhaustion produces an **exhaustion report** with every strategy tried and the
  concrete next actions, not "the target is hardened"

Missing dependencies do not end a run: WRAITH synthesizes import stubs and ships
a protocol-compatible `mcp` shim so FastMCP servers boot with no install step.

## Safety

- `hunt` refuses to run without `--lab` or `--authorized <owner/ticket>`.
- Targets run in a user+network namespace when the OS allows it (probed once;
  degrades to rlimits in containers), with scrubbed env, redirected
  `HOME`/`TMPDIR`, and a before/after filesystem hash.
- Credential canaries are synthetic. Nothing is exfiltrated to a real endpoint.
- WRAITH never submits anywhere. It produces packets; a human sends them.
- Every run writes a hash-chained ledger entry so disclosure timelines are
  defensible.

## Repository layout

```
packages/wraith/
  src/extension.ts      pi tools: hunt, scope, try, chain, report, dispose, programs, disclose
  extensions/           policy + fleet as separate extensions (see docs/EXTENSIONS.md)
  skills/wraith/        operator skill (methodology + rules)
  prompts/              /hunt, /report templates
  engine/               the Python harness: analysis, sandbox, brain, proof, report
  bin/wraith            engine-only entry point
```

## One repository

The harness and the agent surface live here together. There is no separate
engine repository and no vendoring step: `packages/wraith/engine` is the source
of truth, tested by the `wraith-engine` workflow on every push.

The earlier standalone engine repository is archived and points here.

CI: `wraith-engine` runs the harness tests (44) and `CI / build-check` runs the
upstream typecheck and lint; `packages/ai/test` is excluded from the fork's
typecheck because it asserts the canonical model catalog. Upstream's full test matrix and release-tag checks
stay on the canonical pi repository; they drift with the live model catalog.

## Status

v0.2 — stdio and Streamable-HTTP MCP transports; P0–P5 proven end-to-end
(P4 on a real repo, P5 persistence on the lab and over HTTP); target-yield
triage; disposition corpus. Next: customer deployments (gray-box), RAG and
agent-framework adapters. See `packages/wraith/engine/docs/ROADMAP.md`.

## Attribution

Built on [pi](https://github.com/earendil-works/pi) (MIT). Upstream remains the
agent harness; WRAITH adds the security research surface.

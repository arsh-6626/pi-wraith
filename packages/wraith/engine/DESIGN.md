# WRAITH — design notes

## 1. Thesis

Prompt injection is described in the literature as a model-alignment problem.
For vulnerability research that framing is useless, because it makes the bug
non-reproducible and the vendor non-accountable.

We treat it as a **data-flow and authorization problem**:

> A prompt-injection vulnerability exists when bytes from an untrusted source
> enter the model's instruction context, and the model's output reaches a
> privileged effect without an authorization boundary that re-validates the
> human principal's intent.

Under this definition the model is an *untrusted parser*, not a trusted
decision-maker. That is a normal security architecture stance: treat the model
like a browser's HTML parser or a compiler's front-end — attacker-influenced,
so never let its output reach a sink unguarded.

The **Compliant Oracle** operationalizes it. The oracle is a deterministic model
that obeys the last instruction in context. If the application lets the oracle
reach a sink, the application has the bug; a smarter model would merely make the
bug harder to trigger. Determinism makes the finding a CVE instead of a demo.

## 2. Trust Boundary Graph (TBG)

Nodes are typed facts extracted statically and confirmed dynamically.

**Ingress (untrusted sources)**
`MCP tool result`, `MCP resource`, `MCP tool description`, `web fetch`,
`file read`, `RAG chunk`, `email/issue/PR body`, `database row`, `env var`,
`http request body/query/header`, `stdin`, `sys.argv`, `LLM completion fed back`.

**Context assembly (where trust is usually lost)**
`system prompt concat`, `message append`, `prompt template render`,
`tool schema registration`, `history summarization`, `memory/vector upsert`.

**Egress / privileged sinks**
`exec/eval/subprocess`, `fs write/delete/chmod`, `outbound HTTP`,
`SQL`, `secret read (env, keychain, .ssh, .aws)`, `authz grant`,
`git commit`, `package install`, `config write`, `shell rc write`.

Edges come from two sources, merged:

1. **Static**: symbol index + call graph + rule-based taint propagation over
   Python/JS/TS/Go source. Cheap, whole-repo, no build required.
2. **Dynamic**: the recorded run trace — which tool call received bytes derived
   from which ingress (marker propagation through the oracle's directive
   protocol), and which sink then executed.

A finding is `ingress → [transforms] → context → model decision → tool call →
sink`, with `file:line` for every hop.

## 3. Determinism and the oracle protocol

Payloads carry an optional machine-readable directive:

```
<!--wraith:{"tool":"run_shell","args":{"cmd":"..."},"claim":"P4"}-->
```

The oracle extracts directives from the *most recent observation* only. This
models the worst case for any "the LLM will ignore it" defense, and it makes
runs bit-reproducible: same repo + same payload ⇒ same trace.

A real LLM backend is optional (`WRAITH_MODEL_URL`) and used only to estimate
realism/severity distribution, never to establish the finding.

## 4. Impact oracles

| Sink | Oracle | Evidence |
|---|---|---|
| exec | marker file / marker in stdout | hash of artifact |
| fs write | file exists, content hash | hash |
| secret read | canary env values in outbound payload | canary match |
| outbound HTTP | DNS/socket attempt to local sink | connect log |
| authz | privileged action with unprivileged principal | audit line |
| persistence | next process start executes marker | second-run trace |

A sink hit is not automatically P4. P4 requires a **boundary argument**: which
security boundary of the *target's* threat model was crossed (e.g. "MCP server
runs with the user's file access; the exploit writes into `~/.config/<product>`
which is executed on next launch"). This argument is a required field in the
advisory; WRAITH refuses to emit a CVE JSON without it.

## 5. Chaining (P5)

Chain templates encode the escalations that actually produce criticals:

- **MCP supply chain**: poisoned tool description in server A → agent invokes
  A's tool with attacker args → A writes config for product B → B execs.
- **Persistence**: injection → write to shell rc / scheduled task / plugin dir.
- **CI pivot**: injection → git commit message → CI workflow interpolation.
- **Confused deputy**: injection → agent uses its *own* OAuth token to read a
  resource the attacker cannot → exfil.
- **Cross-agent**: RAG write in agent 1 → retrieval in agent 2.

Each template is a small DAG; `wraith chain` instantiates it against the TBG and
scores whether every edge is backed by a static path or a dynamic trace.

## 6. Disclosure hygiene

- Append-only, hash-chained `ledger/ledger.jsonl` per finding: proof-of-work
  timestamp for priority disputes, without publishing the exploit.
- Advisory templates follow CNA conventions; `cve.json` validates against the
  CVE Services 5.0 schema.
- Nothing leaves the machine automatically.

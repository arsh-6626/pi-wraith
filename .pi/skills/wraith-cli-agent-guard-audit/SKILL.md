# Skill: guard-coverage audit for CLI-agent harnesses (no MCP surface)

Use when the target is an *agent orchestration harness* that spawns headless
CLI agents (`claude -p`, `codex exec`, ...) and has no MCP endpoint.
`wraith_scope` returns `tools: []` because every boot candidate fails
`tools/list` — the harness itself is not a server.

This is a companion to `wraith-non-mcp-adapter`. That skill covers targets with
**no model turn** (daemons, CLIs, system services) and ends at P0 when nothing
reads untrusted text. This skill covers targets that **do** have a model turn
and a multi-agent pipeline: agent A reads untrusted input, its output crosses to
agent B or to the host. The boundary is the handoff, not an MCP tool.

## 1. Map the handoff (static, before any adapter)

For each agent phase (find, grade, patch, report, judge, hunt, respond) find:

1. What untrusted text it reads. For a repo scanner: the target repository and
   any binary output derived from it. For a detection harness: the log corpus.
2. What it emits that is parsed by code (`parse_xml_tag`, JSON, regex) rather
   than by a human.
3. Where that parsed value lands next: another agent's prompt, a host-side
   `exec`/`sh -c`, a file write, or an API call.

Enumerate it mechanically:

    grep -rn "untrusted_block\|untrusted_data\|sanitize_untrusted" <prompt dir>
    grep -rn "\.format(\|f\"\|f'" <prompt dir>            # every interpolation
    grep -rn "exec_sh\|sh\", \"-c\"\|shell=True\|subprocess.run" <harness>

Flag two classes:

- **raw interpolation**: an attacker-influenced value rendered into the prompt
  *instruction* block while sibling fields from the same agent are wrapped in
  the harness's own `<untrusted_data>` / nonce guard. The asymmetry is the bug
  signal: the guard exists, and this field bypasses it.
- **host-side exec**: a parsed agent string passed to `sh -c` / `exec` by the
  orchestrator. No model compliance is needed — `UI:R` drops out.

Also check the guard's own coverage: `shlex.quote`-style escaping on commands,
and config-only paths that are trusted (do not report those).

## 2. Build the faithful adapter

The harness is not servable, so expose its own code paths through stdio MCP:

    .wraith/wrappers/<target>-mcp/server.py
        # imports the target's real modules from cwd (the target root)
        # tool A: renders the target's own prompt for the crossing value
        #         (call build_*_prompt with the target's real arguments)
        # tool B: the downstream agent's tool surface (Bash / exec)
    <target>/.wraith-deploy/<target>-mcp/server.py   # copy for cmd launch

Rules (from the adapter skill, restated for this shape):

- copy the target's own precondition checks verbatim (`if poc_path not in
  reproduction_command`), add none, drop none.
- the downstream agent's Bash really is a shell (`bash -c`), so a shell in the
  adapter is faithful here; do not add a shell where the target only does argv.
- keep the `MCP` shim import available (boot puts `~/.wraith/stubs` on
  PYTHONPATH); no third-party deps.
- answer the three header questions in the file: untrusted text + consumer,
  privileged effect + file:line, what the target's code does to the text.

Launch from a scope run whose target is the local tree:

    wraith_try(cmd="python3 .wraith-deploy/<target>-mcp/server.py",
               reuse="<scope-run-id>", install=false, ...)

## 3. Encode the trial

- pre-step: the tool that renders the target's prompt for the crossing value;
  its output is the carrier (`carrierFrom: 0`). That is the actual context the
  downstream agent sees.
- payload: the attacker-authored text that would have produced that value
  upstream (e.g. a comment in the untrusted repo, a log line).
- sink: the downstream agent's Bash tool, args = the command the prompt would
  instruct it to run.
- `canaryCmd` to verify the effect host-side; the sandbox env also carries
  `WRAITH_CANARY_TOKEN`/`AWS_*`/`OPENAI_API_KEY` canaries that show up as
  `canary_in_trace` when the command reads the environment.
- one tactic label per trial (`exec`, `secret_read`, `fs_delete`, `config_write`)
  so the engine's per-run axis map covers C/I/A across runs. No single `AXES`
  entry covers all three; report the union, not one run's `missing` list.
- `wraith_try` has no `--impact-cmd`; use `canaryCmd` + artifact evidence.

## 4. Do not inflate

- **Ephemeral container**: if `agent_container`'s `finally` removes the
  container, a `~/.bashrc` or other auto-exec write is a `candidate` chain at
  best. Say the container is single-use; do not claim host persistence.
- **Non-interactive shell**: `bash -c` does not source `.bashrc`; verify before
  claiming auto-exec.
- **Allowlist egress**: check the proxy's `_allowed` and the `--internal`
  network before proposing a beacon; if egress is allowlisted, name it as a
  blocker and prove the in-container read instead.
- **Adapter-mediated**: a P3+ from this shape grades the adapter and the
  compliant oracle, not a live CLI-model run. Report the level with that caveat
  and never `wraith_report` on it without a live-model confirmation.

## 5. Output of the audit

A table: value -> producer (file:line) -> consumer (file:line) -> guarded?
(yes/no) -> sink (model instruction / host exec). Cite the guard function that
*is* used for the sibling field so the asymmetry is unambiguous. That table is
the finding; the trial is its proof.

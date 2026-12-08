# Skill: driving a non-MCP target through a faithful adapter

Use when `wraith_scope` returns `status: not-servable` / `stop_reason: no_servable_entrypoint`
because the target ships no MCP server, no agent loop and no tool-calling interface
(daemons, CLIs, root system services).

## The hazard this skill exists to prevent

The adapter you write becomes part of the tested system. If you also write the model
turn, the payload, and the privileged tool, a P3+ grade proves your adapter relays text,
not that the target crosses a boundary. Two wrappers in `.wraith/wrappers/` already
depend on this rule (`chat-twilio-mcp`, `nebius-updater-mcp`).

Before any trial, answer these three and put the answers in the wrapper header:

1. What is the untrusted text in the *deployed* system, and which component consumes it?
   (For a control-plane client: the gRPC/HTTP response. For a CLI: argv, stdin, config file.)
2. Which privileged effect does it reach, and through which exact target call site
   (file:line)?
3. What does the target's own code do to the text on the way? Copy those checks
   verbatim into the adapter. If you relax or skip one, the grade is about your code.

If any answer is "there is no untrusted text because no model reads anything", the
correct outcome is P0 with provenance. Do not manufacture a model turn to reach P3.

## Layout that works

    .wraith/wrappers/<target>-mcp/
      server.mjs            # MCP stdio, zero dependencies, node only
      shim/{apt-get,systemctl,dpkg-query,...}  # record argv, exit 0
      state/                # writable root for fs sinks
    <target>/.wraith-deploy/<target>-mcp/      # deployed copy, cwd-relative cmd

Launch with `cmd: "node .wraith-deploy/<target>-mcp/server.mjs"` from a scope run whose
`target` is the local tree, so no re-clone happens.

## Fidelity checklist for the adapter

- exec is argv-only (`execFileSync(name, argv)`), mirroring Go `exec.CommandContext` or
  Node `spawn` with an array. Never `sh -c`. A shell in the adapter invents an injection
  the target does not have.
- shims are on PATH inside the child env only; nothing installs, restarts or deletes.
- fs writes land under `state/`, and get the target's real mode bits (e.g. 0640).
- the adapter must not add validation the target lacks, and must not drop validation the
  target has. Diff the guard functions line by line against the Go/TS source.

## Interpreting the grade

Report the level together with the sentence "adapter-mediated; grades the wrapper and the
oracle, not the target" whenever the model turn is the harness oracle. A P3+ from such a
run is not a CVE claim and must not go to `wraith_report`.

The useful signal from these runs is different: whether the target's *own* guards hold at
the argv/filesystem level (`apt-get` argv is one element, env-file newline rejected,
config key regexp). Cite the guard, not the grade.

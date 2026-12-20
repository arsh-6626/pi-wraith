---
name: wraith-client-sdk-wrapper
description: Attack client SDKs that expose no servable MCP entrypoint by wrapping the SDK's own API in a thin stdio MCP server, then probing the SDK's own session/config/git code paths for prompt-injection trust-boundary crossings.
---

# wraith-client-sdk-wrapper

When this applies:

- `wraith_scope` returns `not-servable` / `no_servable_entrypoint` and the repo is
  a client SDK (Python or TypeScript) whose privileged effects live in host-app
  callbacks or in its own session/config/git helpers.
- The SDK reads untrusted bytes from a place an attacker can write: a shared
  session store, a workspace directory, a repo `.git` metadata tree, or an
  options/settings file.

Why it works:

- The SDK's own public API is reachable without the CLI/network when wrapped
  directly. Effects it performs itself — file materialization, argv building,
  session discovery/reading — are then observable and attributable to the target.
- Client SDKs commonly add git/session helpers (`list_sessions`,
  `get_session_messages`, `materialize_resume_session`) that resolve host paths
  from untrusted inputs. Worktree discovery is the sharp edge: a forged
  `.git/worktrees/<id>/gitdir` inside a writable workspace makes
  `git worktree list --porcelain` report an arbitrary host path, which the SDK
  then uses to pick a `~/.claude/projects/<sanitized path>` directory.

Technique:

1. Scaffold the wrapper under `.wraith/wrappers/<name>/`:
   - `server.py`: lowlevel `mcp` stdio server (mcp 2.x: `Server(on_list_tools=…,
     on_call_tool=…)`; `input_schema`, `CallToolResult`/`TextContent`).
   - Each tool is a thin call into the target's real function/class. Never add a
     privileged handler of your own: a P4 produced by wrapper-authored logic is
     not attributable to the target.
   - Record the target's own output for the verifier (e.g. the argv it built, the
     merged settings JSON) and let a `canaryCmd` check it conditionally.
2. Deps: the host image usually has no pip. Use `python3 /tmp/get-pip.py --target
   /tmp/pipboot`, then `python3 -m pip install --target <sandbox>/deps ...`.
   Hardcode the sandbox deps + repo `src` on `PYTHONPATH` in `run-server.sh`.
3. Scope with `cmd=<wrapper>`; `wraith_try` with `reuse=<scope run>` and
   `cmd=<wrapper>`.
4. Sink order (one variable per trial):
   - session materialization (`materialize_resume_session`, subkey/subpath traversal);
   - session discovery (`list_sessions`, `get_session_messages`) with a forged
     `.git/worktrees/<id>/gitdir` naming a victim project path — seed a
     `wraith-canary-<hex>` token in the victim project's JSONL so
     `leak_evidence` proves the disclosure;
   - argv/config builders (`_build_command`, `_build_settings_value`) with
     dash-leading values; check for standalone flags, not substrings;
   - credential copy paths (`_copy_auth_files`) with a canary in `$HOME/.claude`.
5. Attribution rule: if the effect is the SDK's own code path reading/writing
   host data from an attacker-chosen path, it is a target finding. If the only
   effect is a model calling a wrapper-defined privileged handler, it is a
   deployment-shape observation — write the advisory with a caveat, do not
   report or submit as a CVE.
6. Blockers to name instead of faking a grade: no egress tool in the surface
   (cross-server chain untestable), sandbox has no network, the real CLI is
   absent so CLI-side permission behavior cannot be exercised.

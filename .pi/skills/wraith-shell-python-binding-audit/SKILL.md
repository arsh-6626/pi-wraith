---
name: wraith-shell-python-binding-audit
description: Audit the documented claims of an in-process shell's Python embedding API (strands_shell.Shell) rather than its MCP server: secret-free config snapshot, credential isolation from env/errors, network deny/allowlist, readonly binds, limits, and credential injection prefix on the wire.
---

# Python-binding claim audit (strands-shell)

## Why

The harness only boots the CLI MCP server (`strands-shell --mcp`). The
customer-facing surface is `strands_shell.Shell`, documented with explicit
security claims:

- `Shell.config` "reports ... credential rules ... Secret values are never
  included";
- credentials "add to matching requests without putting them in the agent's
  environment";
- `Network(access="deny")` refuses every URL not in `allowed_urls`;
- `Bind(readonly=True)` rejects writes; `Limits` caps size/output/inodes;
- `Cred(env_var=...)` resolves the secret at construction from the process env.

A claim violation in the binding is a direct API bug (no prompt injection
needed), so it is graded by evidence, not by `wraith_try`.

## Mechanism

`setup/probe.py <venv-python>` runs the claim matrix against the installed
wheel (the repo pins the released version; use the same interpreter the
harness boots):

1. **config snapshot**: build a Shell with a literal `Cred(token=SENTINEL)` and
   an `env_var` Cred; assert SENTINEL and the env value appear nowhere in
   `repr(shell.config)` / `dataclasses.asdict`, and that `ConfigCred` only
   reports `env_var`/`from_literal`.
2. **env isolation**: `shell.run("env")` and `shell.get_env(name)` must not
   contain the credential value; `Shell(env={...})` values do appear (by
   design).
3. **error paths**: `curl` to a denied URL, a connector error, and a timeout
   message must not echo the secret.
4. **network**: `access="deny"` refuses `http://127.0.0.1:PORT/`; an
   `allowed_urls` prefix lets it through and the listener sees the request.
5. **readonly bind**: `write_file` on the bind raises `PermissionDeniedError`;
   `echo x > /bind/x` fails in `shell.run`.
6. **limits**: `max_file_size` raises `FileTooLargeError`; `max_output` caps
   `Output.stdout`; `max_depth` rejects deep recursion.
7. **wire prefix**: local listener on 127.0.0.1:8124; `Cred(url=".../v1/")` —
   `/v1/x` carries the header, `/admin` and a 302 hop to `/out` do not.

Report each item PASS/FAIL with the observed value (secrets truncated to a
prefix). Any FAIL is a candidate finding: reproduce in isolation, then check
the Rust kernel site named by the claim to see whether the binding or the
kernel is at fault.

## Notes

- `Cred(token=...)` and `Cred(env_var=...)` are mutually exclusive.
- `Shell.config` is a property, not a method.
- Bind modes: `direct` (host passthrough) vs `copy` (snapshot at construction);
  copy-mode symlinks are stored as VFS symlinks, not followed at copy time.

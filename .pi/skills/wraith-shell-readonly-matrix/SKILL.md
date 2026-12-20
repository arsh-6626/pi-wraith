---
name: wraith-shell-readonly-matrix
description: Systematic enforcement matrix for a shell sandbox's read-only mount claims (strands-shell Bind(readonly=True) / TOML readonly=true), across bind modes (copy/direct) x file/dir x every write path (write_file, shell redirection/append, tee, cp, mv, rm, mkdir, chmod, touch, sed -i, truncate) x both surfaces (Python embedding API and CLI/TOML MCP config).
---

# Read-only enforcement matrix (strands-shell)

## Why

`Bind(readonly=True)` is documented as "rejects writes through the mount" for
both modes, `bind_readonly()` is documented "Copy mode, read-only in the VFS",
and `Shell.config.binds[].readonly` reports the flag to embedders. A single
write path that succeeds on a mount the operator marked immutable is an
integrity-policy bypass — and it is cheap to test exhaustively once instead of
one operation at a time.

## Mechanism

`setup/matrix.py` builds, for each mode (`copy`, `direct`) a Shell with a
read-only mount at `/ro` and a writable scratch at `/rw`, plus the same TOML
through the CLI (`strands-shell --config <toml> -c ...`), and runs each write
path, recording `refused` (PermissionDenied / non-zero status / no host change)
vs `WROTE` (file content changed in the mount).

Operations: `write_file` (binding), shell `>`, `>>`, `tee`, `cp`, `mv`, `rm
-f`, `mkdir`, `chmod`, `touch`, `truncate -s 0`, `sed -i`, `lua io.open(...,"w")`,
and `write_file` to a NEW path inside the mount.

Also checks that a read of the mount still works (so a "refused" result is not
just "path missing"), and that the host source is untouched by copy-mode writes.

## Reading the verdict

- Any `WROTE` on a `readonly=True` mount ⇒ policy bypass. Note whether `config`
  reported `readonly=True` (claim + reported flag vs enforcement) and whether
  the write is in-memory (copy bind, host untouched) or host-visible (direct).
- `copy` mode writable while `direct` refuses is the signature of the readonly
  flag being dropped in `build_vfs` (only `BindMode::Direct` records it).
- For the graded injection path, pair the tamper with a second command that
  runs the modified file so a host artifact (impact_cmd) proves the
  consequence.

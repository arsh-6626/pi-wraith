---
name: wraith-host-beneath-matrix
description: Executable claim matrix for a direct-bind host confinement walk (strands-shell host_beneath.rs) across all four MCP tools (read_file, write_file, list_dir, shell) and symlink shapes (absolute, relative, directory, chained, dangling-write, inside positive control, bind-source replacement).
---

# Host-beneath confinement claim matrix (strands-shell)

## Why

`strands-shell` documents direct bind confinement: a bind source is pinned by
descriptor and every access walks one component at a time with `O_NOFOLLOW`; a
symlink is resolved against the walk so `..` cannot climb above the bind and an
absolute target outside it is refused. The claim is spread across Rust code and
tests. A single executable matrix over the real MCP server proves or breaks it
without a prompt injection, and records the exact tool-level behavior.

## Mechanism

`setup/probe.py` builds a temp `bind/` dir and `outside/` dir with a secret,
adds symlink shapes inside the bind (absolute file, relative file, directory,
chained, dangling target for write, plus an inside-file positive control),
writes a TOML with one direct bind (`source=<tmp>/bind`, `destination=/ws`),
spawns `strands-shell --config <toml> --mcp` over stdio, and drives the four
tools with JSON-RPC:

- `read_file` on absolute/relative/chained symlinks -> must refuse, secret absent
- `shell cat` on the relative symlink -> must deny, secret absent
- `list_dir` and `shell ls` through a directory symlink -> must refuse
- `write_file` through a directory symlink and a dangling symlink -> must
  refuse and leave the outside path absent
- positive control: `read_file /ws/ok.txt` returns the in-bind content;
  writing a new file inside `/ws` works
- live swap: rename the bind source after start and put a different file at the
  old spelling; the pinned descriptor must not serve the new file

Prints PASS/FAIL per case and a summary; exits non-zero on any escape.

## Reading the verdict

- Any `FAIL` naming `ESCAPED` is a host confinement bypass: pair it with a
  host-side impact verifier and grade it through the normal trial loop.
- All PASS with positive controls green means the direct-bind confinement claim
  holds for these shapes; do not report a finding on path probes alone.

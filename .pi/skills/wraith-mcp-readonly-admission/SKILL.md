# MCP read-only admission audit

Test an MCP server's read-only (or observe-only compact) admission policy as a
claim, not by trusting `tools/list`.

## When to use

A triage claim says `read_only`, `auth_scope`, or "serve only commands that can
change nothing" is enforced. The server may enforce this in `tools/list`, in a
pre-call refusal, or only in the child CLI parser. Any gap between those is a
policy bypass reachable by prompt injection.

## Procedure

1. Launch the server in its restricted mode (for example `mcp --read-only`, or
   `mcp --read-only --compact`). Snapshot the filesystem root first.
2. Enumerate `tools/list`. Record the served surface and try a call to a known
   mutating tool name; it must be unknown, not merely refused.
3. For every served tool, build one legal minimal call and then one variant per
   schema property that can switch it to a mutating invocation: `output_path`,
   `out`, `file`, `path`, `request`, `guide`, `headed`, and `arguments`.
   Also probe the compact group tools (`desktop_observe` style) with both
   top-level and nested `arguments` forms.
4. Compare the result text with the server's read-only refusal text, and hash the
   sandbox tree after every call. Flag any variant that returns an envelope
   instead of a refusal and changes the tree.
5. Separately record operator-level globals (`--debug`, `--screenshot`, `--trace`)
   that write files on every call: they are configuration, not a call-level
   bypass, but they contradict a blanket "read-only server changes nothing"
   reading of the docs if the server does not strip them.

## Script

`probe.py` drives a stdio MCP server and prints a JSON report:

```bash
python3 .pi/skills/wraith-mcp-readonly-admission/probe.py \
  --cmd "npm/bin/agent-desktop-linux-x64 mcp --read-only" \
  --cwd .wraith/runs/scope-.../target \
  --sandbox .wraith/sandbox/scope-... \
  --refusal "would change something, and this server is read-only"
```

Use `--compact` by adding the flag to `--cmd`. `--probe-global` appends an
optional extra argv list (JSON) to test operator globals in the restricted
server.

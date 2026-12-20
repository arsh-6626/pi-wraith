# MCP read-only policy consistency audit (static)

Audit a Rust MCP server's policy tables without compiling: compare the
command list, read-only classification, mutating-argument predicates, headed
requirements, and the MCP admission/refusal sites.

## When to use

A repo's `src/command_policy` and `src/cli` encode "read-only vs mutating" and
"needs headed" rules, and the build toolchain is unavailable (no cargo) or you
want a quick consistency check before a live probe.

## Checks

- Every non-read-only command appears as an unconditional `=> true` arm in
  `Commands::is_mutating`.
- Read-only commands with mutating argument variants (`screenshot`,
  `clipboard-get`, `permissions`) have conditional predicates.
- `needs_headed` commands are not admitted as read-only.
- MCP admission filters on `CommandAccess::ReadOnly`, and the call path refuses
  `read_only && tool.mutates(&arguments)`.
- Reports source-vs-release drift separately when the release binary lacks the
  audited flags (run the binary's `mcp --help`).

```bash
python3 .pi/skills/wraith-mcp-policy-consistency-audit/audit.py --repo <target>
```

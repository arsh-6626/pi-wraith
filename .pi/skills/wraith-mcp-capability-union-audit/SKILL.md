---
name: wraith-mcp-capability-union-audit
description: Compose all MCP servers a host action installs into one stdio server, then audit the tool union for attacker-steerable C/A sinks.
---

# MCP capability union audit

Problem: testing one MCP server at a time misses cross-server chains and makes
"no fetch/secret-read tool" claims local to one server.

Mechanism: `.wraith/wrappers/claude-code-action-multi/server.mjs` spawns the four
servers `src/mcp/install-mcp-server.ts` installs for a PR run (github_comment,
github_file_ops, github_inline_comment, github_ci) and multiplexes their
`tools/list` / `tools/call` over one stdio connection.

Use it:
1. Build the four entrypoints with esbuild into the wrapper dir (bundles are
   self-contained; absolute path bundles avoid node_modules in the run tree).
2. Point `cmd` at `node <wrapper>/server.mjs` on a fresh target path so the
   per-target boot cache does not override `--cmd`.
3. Enumerate the union: create_inline_comment, update_claude_comment,
   commit_files, delete_files, get_ci_status, get_workflow_run_details,
   download_job_log.
4. Audit argument schemas for URL/secret-read/local-delete capabilities. If
   none exists, record C/A as blocked: no attacker-steerable destination, no
   secret source, and remote-only deletes cannot carry the trial marker.

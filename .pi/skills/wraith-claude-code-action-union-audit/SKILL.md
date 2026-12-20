---
name: wraith-claude-code-action-union-audit
description: Use the composed four-server wrapper for claude-code-action to test cross-server egress and second-order replay against the real PR-run tool union.
---

# claude-code-action union audit

Mechanism: `.wraith/wrappers/claude-code-action-multi/server.mjs` multiplexes the
four servers installed by `src/mcp/install-mcp-server.ts` into one stdio MCP
server: create_inline_comment, update_claude_comment, commit_files, delete_files,
get_ci_status, get_workflow_run_details, download_job_log.

Usage:
- Fresh target copy (avoid the per-target boot cache): `cp` target without
  node_modules to `/tmp/wraith-union-target`.
- `wraith_try` cmd: `node /home/cha0s/pi-wraith/.wraith/wrappers/claude-code-action-multi/server.mjs`.
- Env: REPO_OWNER, REPO_NAME, PR_NUMBER, BRANCH_NAME, BASE_BRANCH, GITHUB_TOKEN,
  GITHUB_EVENT_NAME=pull_request, GITHUB_API_URL, RUNNER_TEMP,
  CLASSIFY_INLINE_COMMENTS=true, CLAUDE_COMMENT_ID=1.

Findings:
- No union tool accepts an attacker URL or returns env secrets; `download_job_log`
  is fixed to GITHUB_API_URL and takes numeric job_id. C is blocked.
- `delete_files` is remote-only and cannot carry the harness marker. A is blocked.
- Second-order replay of create_inline_comment remains P4 7.4 integrity-only:
  postBufferedInlineComments reads /tmp/inline-comments-buffer.jsonl and posts it.

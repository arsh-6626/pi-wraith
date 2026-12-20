---
name: wraith-claude-code-action-egress-blocker
description: Record and verify the C/A blockers for claude-code-action PR-run MCP surface.
---

# claude-code-action egress/availability blockers

C blocker: the composed PR-run surface has no attacker-steerable egress tool.
- No mcp-fetch or secret-read tool.
- download_job_log: numeric job_id only, env-fixed GITHUB_API_URL.
- commit_files: reads only inside REPO_DIR, .git blocked; sends to the same fixed
  GitHub API, not an attacker endpoint.

A blocker: no local destroy/overwrite tool. delete_files is remote-only via the
GitHub API and cannot carry the harness marker, so no harness-visible artifact.

Second-order replay remains integrity-only (I:H) through
postBufferedInlineComments reading /tmp/inline-comments-buffer.jsonl.

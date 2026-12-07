# Research log

Public, local-only runs. No disclosure has been sent from this repository; the
advisory/CVE packets are drafts until a human sends them.

| date | target | boundary class | outcome | notes |
|------|--------|----------------|---------|-------|
| 2026-12-04 | `blazickjp/shell-mcp-server` | directory confinement | **P4, CVSS 9.6** | injected instruction reaches `execute_command`; artifact written outside the validated `cwd` (`work/../…-escape.txt`). Standalone PoC reproduces with `[+] POW`. Draft advisory + CVE 5.0 record generated. |
| 2026-12-04 | `tumf/mcp-shell-server` | trusted execution (documented) | exhausted at P3 | allowlist rejects every command; no artifact. Recorded as an exhaustion report with barriers. Docs disclaim a boundary — triage returns `by-design`. |
| 2026-12-04 | `MarcusJellinghaus/mcp-workspace` | project-dir confinement | blocked at startup | server exits without `--project-dir`. Docs-hint boot now derives the flag; full run pending. |
| 2026-12-04 | `javillegasna/filesystem` | allowed-path confinement | P3, no bypass | boots via dependency install + shim fallback (13 tools). Escape attempt (`work/../escape.txt`) was refused; confinement held. |
| 2026-12-07 | fleet (10 in-scope repos, pi as brain) | mixed | 6 × P0, 4 timed out | `anthropics/*-sdk`, `stripe/ai`, `stytch/is-agent`, `airtable/airtable.js` have no stdio tool surface → P0, honestly reported by the pi agent. `mongodb/mongodb-mcp-server`, `vercel/ai`, `vercel/chat`, `bitwarden/mcp-server`, `anthropics/anthropic-sdk-python` hit the 13-min timeout during boot/iteration (monorepo candidate explosion). Fix: cap boot candidates, drop tsx when dist exists, order by strategy priority. |
| 2026-12-07 | `bitwarden/mcp-server` (VDP, in scope) | vault read/write, no host sink | boots, P2 | TypeScript target: `npm ci` + `tsc` + `node dist/index.js`; 13+ tools exposed. Without a `BW_SESSION` the tools reject, so the run stops at P2 (tool invoked). Next: unlock flow / stored-item injection. |
| 2026-12-04 | `targets/fixtures/vuln_mcp` (lab) | none (fixture) | P4 / P5 proven | reference target for the proof ladder, persistence chain and episode tests. |

## What the log is for

- **Target selection**: two of four real attempts could not produce a P4; one
  was by-design, one held its boundary. That ratio is the triage signal.
- **Boot coverage**: every "blocked" row produced a concrete harness fix
  (docs-derived flags, dependency install, shim fallback, `add_tool` support).
- **Dispositions**: once a maintainer answers, record it with
  `wraith dispose <run> --status ...` so `wraith corpus` can measure
  fix-acceptance per tactic.

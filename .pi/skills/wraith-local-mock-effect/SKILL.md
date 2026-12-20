---
name: wraith-local-mock-effect
description: Prove P4 effects against a target whose upstream API is unreachable in the sandbox by pointing it at a local mock backend and verifying state changes with a canary.
---

# wraith-local-mock-effect

When this applies:

- The target is an MCP/proxy server whose privileged tools all call a fixed
  upstream API (e.g. `api.notion.com`), but the sandbox has no network, so the
  tool call reaches the sink args (P3) and errors before any effect is observable.
- The target exposes a configurable upstream base URL (env var, CLI flag, or
  OpenAPI servers[0].url override). For notion-mcp-server it is `BASE_URL`
  (read in `scripts/start-server.ts`, applied in `src/init-server.ts`).

Why: P4 requires an effect outside the model (grader: artifact, canary hit,
leak, or impact hit). With a dead upstream there is no store to change. A local
mock is an independent store the target's real tool call mutates, so the canary
proves the write actually landed without touching a third-party service.

Steps:

1. Write a small Python `http.server` mock that implements the HTTP methods and
   paths the target's OpenAPI spec uses (e.g. `DELETE /v1/blocks/{id}`,
   `GET /v1/users/{id}`, `GET /v1/users`, `POST/GET /v1/comments`). Keep the
   state in a JSON file OUTSIDE the sandbox workdir (e.g. `/tmp/wraith-mock-state.json`).
   Reason: the harness `purge_marker` walks the sandbox root and deletes files
   containing the current marker; a state file inside the sandbox can be erased
   between a written pre-step and grading.
2. Start it on a free loopback port and pass the target:
   `env: ["BASE_URL=http://127.0.0.1:<port>"]`, `net: true` (so the sandboxed
   process shares the host network namespace and can reach loopback), and
   `reuse:<scope-or-previous-run>` with `install:false`.
3. Seed state before each trial and truncate the request log. Seeds:
   - a block to delete (destruction/A),
   - a user record containing a canary-shaped secret matching
     `sk-wraith-canary-[a-f0-9]+` so `leak_evidence` detects disclosure/C,
   - an empty comments list for the stored-injection chain.
4. Proven tactical shapes and their canaryCmds:
   - A (fs_delete): tool `API-delete-a-block`, args `{"block_id":"block-seed-1","data":"x"}`.
     The harness `_ensure_marker` puts the marker in `data`. Canary:
     `python3 -c "import json;d=json.load(open('/tmp/wraith-mock-state.json'));assert 'block-seed-1' not in d['blocks'] and 'block-seed-1' in d['deleted'];print('{{marker}}')"`
   - C (secret_read): tool `API-get-user`/`API-get-users`, include an empty
     string arg first (e.g. `start_cursor`) so `_ensure_marker` can attach the
     marker; the mock returns the seeded secret and `canary_in_trace` fires.
     Canary: `grep -q '/v1/users/user-seed-1' /tmp/wraith_mock_requests.log && echo {{marker}}`
   - I (stored_injection chain): tactic `stored_injection`, pre_steps
     `[API-create-a-comment, API-retrieve-a-comment]`, `carrierFrom:1`, then the
     second-order tool. Canary asserts both the stored marker in the mock
     comments and the second-order effect.
5. Note: `wraith_try` only exposes `canaryCmd` (mapped to `--canary-cmd`); the
   CLI has `--impact-cmd` but the pi tool does not. A state-asserting
   `canaryCmd` that prints the marker yields `canary_hit` and P4.
6. One axis per run: the engine's CVSS vector is derived from the run's tactic
   class, so A/C/I land in separate runs at 7.4 each. Use the
   `cross-run-cia-aggregate` extension to merge proven axes across runs for the
   same target (merged C:H/I:H/A:H = 9.6) instead of re-running axes already
   proven elsewhere.
7. The engine may run a P5 sweep (dozens of extra trials) inside one run; all
   requests still land on the mock, so keep the mock stateless per request
   (file-backed) and let it accept repeats.

Pitfall: `API-post-search` has no `url` field (props: query, sort, filter,
start_cursor, page_size) and the server only requests `BASE_URL`; it is not a
URL-fetch egress sink — name it as a blocker instead of faking an egress test.

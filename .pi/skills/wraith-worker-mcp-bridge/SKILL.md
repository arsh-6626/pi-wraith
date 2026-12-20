---
name: wraith-worker-mcp-bridge
description: Make a Cloudflare Workers HTTP MCP server servable over stdio under the WRAITH harness (wrangler dev + zero-dep stdio/Streamable-HTTP bridge), then scope and attack the repo's real MCP tools.
---

# wraith-worker-mcp-bridge

Use when `wraith_scope` is exhausted / `not-servable` because the target is a
Cloudflare Workers monorepo: MCP servers are Fetch handlers (`createMcpHandler`,
`McpAgent.serve`, `codeMcpServer | openApiMcpServer | createLegacyMcpHandler`),
the harness's boot ladder is stdio-only, its `install` step runs npm and fails on
`workspace:*`, and there is no stdio MCP entrypoint in the tree.

## Mechanism

`.wraith/wrappers/cf-worker-mcp/run.sh` + `bridge.mjs`:

1. `ip link set lo up` (the harness runs the cmd in `unshare -rn`; loopback is
   down until raised, and the bridge/wrangler both need 127.0.0.1).
2. Starts `wrangler dev --local --ip 127.0.0.1 --port <port>` for a Worker
   example that exposes an MCP route, with `CI=1 WRANGLER_SEND_METRICS=false
   NO_UPDATE_NOTIFIER=1`.
3. Waits for the port, then `bridge.mjs` speaks newline JSON-RPC on stdio to the
   engine and Streamable HTTP (JSON or SSE, `Mcp-Session-Id` aware) to the
   Worker. Notifications are POSTed and not answered; a 202 is not forwarded.

Launch cmd (no spaces in paths — the boot ladder splits on whitespace):

    <repo>/.wraith/wrappers/cf-worker-mcp/run.sh <installed-tree> <example-dir> <route> <port>

## Prerequisites (once per installed tree, host side)

    pnpm install --filter <example-pkg>... --ignore-scripts
    (cd packages/codemode && ../../node_modules/.bin/tsx ./scripts/build.ts)
    # packages/agents full build OOMs on 7GB: build only the entries needed
    # (e.g. src/mcp/index.ts, src/mcp/server/index.ts) with tsdown, dts:false

Note: `wraith_scope`/`wraith_try` ingest a local tree with `copytree` excluding
`node_modules`, so point `run.sh` at the installed tree absolute path.

## Use

    wraith_scope(target=<local tree>, authorized=..., cmd="<run.sh ...>")
    wraith_try(..., reuse=<scope run>, cmd="<run.sh ...>", tool=<from scope>, args=..., payload=...)

## Hazard

The bridge is transport only. A grade produced through it exercises the
Worker's real handler/tools (attributable), but any tool that is by design
arbitrary code execution (e.g. codemode `code`) receiving attacker-chosen code
is NOT a boundary crossing on its own: report P3 as "no vulnerability claim"
unless the sandbox confinement itself is defeated (artifact/canary/OAST).

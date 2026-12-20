---
name: wraith-cf-worker-auth-harness
description: Boot a Cloudflare Workers MCP server that requires OAuth by serving the app's own mcpHandler with fixed authenticated props in a local wrangler harness.
---

# wraith-cf-worker-auth-harness

When this applies:
- Target is a Cloudflare Workers MCP monorepo (pnpm workspace, wrangler dev, /mcp over Streamable HTTP).
- Tool surface is behind createAuthenticatedMcpApp and remote OAuth blocks tools/list.
- npm install fails on workspace:*; run pnpm install --ignore-scripts --frozen-lockfile first.

Technique:
1. Add `harness.app.ts` next to the app entry: import `mcpHandler` from the app, re-export Durable Object classes, and set `ctx.props` to a valid AuthProps object before calling `mcpHandler.fetch`.
2. Create `wrangler.harness.jsonc` with main pointing at the harness and the app's DO/KV bindings.
3. Start `wrangler dev --config wrangler.harness.jsonc --local --ip 127.0.0.1 --port <unique> --inspector-port <unique+1>` and bridge stdio JSON-RPC to `http://127.0.0.1:<port>/mcp`.
4. Reuse the scope run id and pass the wrapper as `cmd`; use net:true so the sandbox can reach the warm loopback Worker.

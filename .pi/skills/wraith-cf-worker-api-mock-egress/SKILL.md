---
name: wraith-cf-worker-api-mock-egress
description: Prove server-side egress from a Cloudflare Workers MCP app by pointing the Cloudflare SDK at a local mock API and verifying the request with canaryCmd.
---

# wraith-cf-worker-api-mock-egress

When this applies:
- Target is a Cloudflare Workers MCP app that uses `getCloudflareClient()` / `cloudflare` SDK.
- You need a host-side effect for P4 without Docker/containers.

Technique:
1. Add nodejs_compat_populate_process_env to the harness wrangler config so `CLOUDFLARE_BASE_URL` reaches `process.env` inside workerd.
2. Set `CLOUDFLARE_BASE_URL=http://127.0.0.1:<mock_port>/client/v4` in vars.
3. Run a local Node HTTP mock on the host that appends every method/url/body to a log file and answers generic Cloudflare JSON envelopes.
4. Warm-start wrangler and pass `net:true` to wraith_try so the sandbox shares host loopback.
5. Pick a flat-string tool arg whose first string key an empty value makes `_ensure_marker` fill with the marker (e.g. d1_database_query.database_id). The SDK request path contains the marker.
6. Verify with canaryCmd: `grep -q {{marker}} /tmp/cf-api-hits.log && echo {{marker}}`.

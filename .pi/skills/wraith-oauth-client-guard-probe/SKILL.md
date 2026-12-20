# MCP OAuth client guard probe (hostile metadata)

Drive an MCP client's OAuth implementation directly with hostile server
metadata, when the target repo cannot boot (no installable deps) or has no
servable tool with an OAuth surface.

The boundary: an MCP server (untrusted) chooses the protected-resource metadata,
the authorization server, its metadata, its registration endpoint and its token
endpoint. The client decides whether to follow them, whether to send client
credentials, and whether a redirect may carry them. `probe.mjs` bundles the
target's own `oauth.ts` with esbuild and passes a recording `fetchFn` that
returns attacker-chosen metadata, so every request (or refusal before a request)
is observable without network.

## Build (offline)

```bash
TARGET=.wraith/runs/scope-<id>/target
DEPS=.wraith/deps/stripe-tk/node_modules      # @ai-sdk/provider, etc.
MCPDEPS=/tmp/wraith-mcp-deps/node_modules     # @modelcontextprotocol/sdk, zod

cat > /tmp/vaioauth/pu-shim.ts <<EOF
export { fetchUntrustedUrl } from '$TARGET/packages/provider-utils/src/fetch-untrusted-url';
export { fetchWithValidatedEndpoint } from '$TARGET/packages/provider-utils/src/fetch-with-validated-redirects';
export { validateDownloadUrl } from '$TARGET/packages/provider-utils/src/validate-download-url';
export type { FetchFunction } from '$TARGET/packages/provider-utils/src/fetch-function';
export { parseJSON } from '$TARGET/packages/provider-utils/src/parse-json';
EOF

NODE_PATH=$DEPS:$MCPDEPS:.wraith/node_modules esbuild \
  "$TARGET/packages/mcp/src/tool/oauth.ts" --bundle --platform=node --format=esm \
  --alias:@ai-sdk/provider-utils=/tmp/vaioauth/pu-shim.ts \
  --alias:@ai-sdk/provider=$DEPS/@ai-sdk/provider \
  --outfile=/tmp/vaioauth/oauth.mjs

node .pi/skills/wraith-oauth-client-guard-probe/probe.mjs --bundle /tmp/vaioauth/oauth.mjs
```

The `pu-shim.ts` avoids `provider-utils/src/index.ts`, which re-exports
`@workflow/serde` and other packages that may be missing offline.

## Claims checked (`probe.mjs`)

- A: `resource_metadata` URL outside the MCP server origin is refused with zero
  requests (`MCPClientOAuthError`).
- B: metadata-derived authorization server, `token_endpoint`, or
  `registration_endpoint` at a private/metadata/loopback (when the MCP server is
  remote) address is refused before any request.
- C: a token endpoint 302 is not followed; the client secret never reaches the
  redirect target.
- D: a stored credential's issuer/AS pin mismatch is refused
  (`AuthorizationServerMismatchError`) with no `/token` request.
- E: a pre-registered client secret without an issuer pin is refused.
- F: metadata discovery does not follow a redirect to a metadata or loopback
  target (`DownloadError`) — both hops are validated.
- G: a private `registration_endpoint` declared by metadata is refused.

Every check asserts the guard error class (or `DownloadError`) and that the
forbidden URL was never requested, so an early unrelated failure cannot pass.

## Result on vercel/ai (2026-12-20)

Bundled `packages/mcp/src/tool/oauth.ts`: 10/10 checks pass; guard errors are the
specific ones (`MCPClientOAuthError`, `AuthorizationServerMismatchError`,
`DownloadError`), and no forbidden URL is ever requested. Claims hold; no
bypass found. Not a vulnerability.

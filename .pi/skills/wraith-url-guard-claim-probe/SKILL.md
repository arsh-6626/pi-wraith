# SDK URL-guard claim probe

Test an AI SDK's own URL/credential guarding code directly, without installing
the whole workspace, when the target repo has no bootable server or cannot
install its pnpm `workspace:*` dependencies.

Mechanism: bundle the target's guard modules from source with esbuild using
whatever dependency versions exist offline, then drive the exported guard
functions with a recording `fetch` (no network) over an adversarial URL corpus.
This grades the target's claim, not a wrapper: nothing is added between the
input and the target's own decision function.

## When to use

- The repo documents an enforced URL/sandbox/credential boundary (for example
  `contributing/secure-url-handling.md` in vercel/ai) but cannot boot as MCP.
- You want a claim-boundary result rather than a deployment-shape P4.

## Build (offline)

```bash
TARGET=.wraith/runs/scope-<id>/target
DEPS=.wraith/deps/stripe-tk/node_modules   # any node_modules with @ai-sdk/provider, zod
esbuild "$TARGET/packages/provider-utils/src/fetch-untrusted-url.ts" \
  --bundle --platform=node --format=esm --outfile=/tmp/vaiguard/guard_all.mjs
# optional second guard:
esbuild "$TARGET/packages/tool-web-fetch/src/is-url-in-user-messages.ts" \
  --bundle --platform=node --format=esm --outfile=/tmp/vaiguard/urlprov.mjs
node .pi/skills/wraith-url-guard-claim-probe/probe.mjs --bundle /tmp/vaiguard/guard_all.mjs
```

## Corpus (`probe.mjs`)

Claims checked against `fetchUntrustedUrl` with an injected recording fetch:

- C1: private/loopback/link-local/metadata targets rejected before fetch
  (IPv4 decimal/octal/hex forms, `127.1`, IPv6 `::1`/`::ffff:`/NAT64/ULA/link-local,
  `localhost.`, `.internal`, `.local`, `0.0.0.0`, non-http schemes).
- C2: credentials ride the first hop only when the URL is same-origin with
  `credentialedOrigin` (origin-confusion corpus: suffix host, userinfo, other
  port, scheme downgrade, trailing dot); positive control included.
- C3: cross-origin redirect drops all caller headers except `user-agent`.
- C4: HTTPS -> HTTP redirect refused.
- C5: redirect to a metadata target refused before the hop is requested.
- C6: sanitization strips host/proxy forced/metadata/cookie/hop-by-hop headers.
- NOTE: literal-only validation accepts a public hostname; DNS-layer blocking
  is the injected transport's job (documented limitation).

Also probe `isUrlInUserMessages` (tool-web-fetch URL provenance): user message
only, URL parsed whole (no suffix/prefix substring match), query changes denied,
fragment and default port normalized, trailing-dot host denied.

## Result on vercel/ai (2026-12-20)

- `fetchUntrustedUrl` bundle from packages/provider-utils: 37/37 checks pass.
- `isUrlInUserMessages`: 14/14 cases match the documented contract.
- Claims hold; no bypass found. Not a vulnerability.

# SDK guard-propagation audit

Audit whether an SDK's own call sites honor the security-helper contract the
repo documents (for example: "Always propagate `this.config.fetch` into download
and polling helpers, including `downloadBlob`. Otherwise applications cannot
apply their chosen transport to those requests.").

Use this when a repo cannot be booted or its guards hold under direct probing
but the documented *usage rules* may be violated by individual call sites. It
finds code-level omissions (a provider that forgets the transport, or sends
headers to a response-supplied URL without an origin pin) that a claim probe on
the helper itself cannot see.

## Method

`probe.mjs` parses every non-test `.ts` file under `packages/*/src` with
`@babel/parser` (offline copy at `.wraith/deps/stripe-tk/node_modules/@babel/parser`)
and, for each call to a guarded URL helper, inspects the options object literal:

- `getFromApi`, `downloadBlob`, `createDownload`, `fetchWithValidatedRedirects`,
  `fetchUntrustedUrl`
- flags: missing `fetch` property on untrusted sites, headers without
  `credentialedOrigin`/`trustedOrigin` when `validateUrl: true`, and options
  passed indirectly (member expression / call / identifier) for manual review.

```bash
node .pi/skills/wraith-sdk-fetch-propagation-audit/probe.mjs \
  --target .wraith/runs/scope-<id>/target
```

## Result on vercel/ai (2026-12-20)

- 75 guarded-helper call sites across `packages/*/src`; 40 untrusted sites
  (`validateUrl: true`, `downloadBlob`, `createDownload`, `fetchUntrustedUrl`).
- `missing_fetch`: 0. The 8 indirect sites (azure, deepinfra, google,
  openai x3, openai-compatible, prodia) all pass `fetch` from their enclosing
  parameter/`this.config` on manual review.
- `headers_without_origin_pin`: 0.
- Claim holds; no omission found. Not a vulnerability.

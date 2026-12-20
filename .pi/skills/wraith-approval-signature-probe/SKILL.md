# Tool-approval signature probe

Test an AI SDK's tool-approval signature boundary directly from source. The
model/client supplies the message history that carries approval requests; the
server signs approvals (`experimental_toolApprovalSecret`) so client history
cannot execute an unapproved or altered tool call. Signature bugs here are
directly exploitable (approval forgery / input swap), so they warrant a
dedicated corpus.

## Build (offline, vercel/ai)

```bash
TARGET=.wraith/runs/scope-<id>/target
DEPS=.wraith/deps/stripe-tk/node_modules

cat > /tmp/vaisig/entry.ts <<EOF2
export { signToolApproval, verifyToolApprovalSignature, maybeSignApproval } from '$TARGET/packages/ai/src/generate-text/tool-approval-signature';
export { canonicalJSON, hashCanonical } from '$TARGET/packages/ai/src/util/canonical-hash';
EOF2
cat > /tmp/vaisig/pu-shim.ts <<EOF2
export { convertBase64ToUint8Array, convertUint8ArrayToBase64 } from '$TARGET/packages/provider-utils/src/uint8-utils';
EOF2

NODE_PATH=$DEPS esbuild /tmp/vaisig/entry.ts --bundle --platform=node --format=esm \
  --alias:@ai-sdk/provider-utils=/tmp/vaisig/pu-shim.ts \
  --outfile=/tmp/vaisig/sig.mjs

node .pi/skills/wraith-approval-signature-probe/probe.mjs --bundle /tmp/vaisig/sig.mjs
```

Import only the specific submodules: `provider-utils/src/index.ts` re-exports a
provider API newer than the offline `@ai-sdk/provider`, and bundling fails.

## Corpus (`probe.mjs`)

- S1: round trip verifies; changing approvalId / toolCallId / toolName / input
  fails; object key order is canonical.
- S2: wrong secret and replay onto a different call/input fail.
- S3: the legacy newline payload is accepted only for delimiter-free fields.
- S4: newline retupling collisions (`toolCallId` containing `\n`) are closed.
- S5: malformed signatures never verify.
- S6: canonical digest ignores key order and distinguishes distinct JSON
  structures; records the non-JSON `{a: undefined}` serialization.

## Result on vercel/ai (2026-12-20)

6/6 claims hold. Non-security observation: `verifyToolApprovalSignature` throws
`InvalidCharacterError` for some malformed signatures (e.g. `!!!!`, a truncated
base64url) instead of returning `false`, and `validateApprovedToolApprovals`
awaits it unguarded, so client history with a malformed signature aborts the
call with a raw DOMException instead of `InvalidToolApprovalSignatureError`.
Fail-closed; not a vulnerability.

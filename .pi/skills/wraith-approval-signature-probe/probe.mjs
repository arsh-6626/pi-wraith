#!/usr/bin/env node
/**
 * Adversarial probe of the AI SDK tool-approval signature boundary.
 *
 * The model / client supplies the message history that carries approval
 * requests. The server signs approvals (experimental_toolApprovalSecret) so a
 * client-supplied history cannot execute an unapproved or altered tool call.
 * This probe bundles packages/ai/src/generate-text/tool-approval-signature.ts
 * and util/canonical-hash.ts and checks that boundary's claims:
 *
 *   S1 round trip verifies; altering any signed field fails
 *   S2 a signature for one call cannot be replayed onto another call/input
 *   S3 legacy newline payload is only accepted for delimiter-free fields
 *   S4 the retupling collision (newline inside a signed field) is closed
 *   S5 malformed signatures are rejected (false or a thrown error, never true)
 *   S6 canonical digest: key order is ignored, distinct JSON structures differ
 *
 * Usage: node probe.mjs --bundle /tmp/vaisig/sig.mjs
 */
import { createHmac } from "node:crypto";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const i = args.indexOf("--bundle");
if (i < 0) {
  console.error("usage: probe.mjs --bundle <bundled signature module>");
  process.exit(2);
}
const { signToolApproval, verifyToolApprovalSignature, canonicalJSON, hashCanonical } =
  await import(pathToFileURL(args[i + 1]).href);

const SECRET = "probe-approval-secret-0123456789";
const results = [];
const check = (id, claim, ok, detail) => results.push({ id, claim, ok, detail });

const base = {
  approvalId: "appr_1",
  toolCallId: "call_1",
  toolName: "delete_file",
  input: { path: "/tmp/a", force: true },
};

const sig = await signToolApproval({ secret: SECRET, ...base });

// S1: round trip and tamper each field.
{
  const good = await verifyToolApprovalSignature({ secret: SECRET, signature: sig, ...base });
  const tampers = [
    ["approvalId", { ...base, approvalId: "appr_2" }],
    ["toolCallId", { ...base, toolCallId: "call_2" }],
    ["toolName", { ...base, toolName: "delete_file " }],
    ["input", { ...base, input: { path: "/tmp/b", force: true } }],
    ["input-key-order-only", { ...base, input: { force: true, path: "/tmp/a" } }],
  ];
  const bad = [];
  for (const [name, t] of tampers) {
    const ok = await verifyToolApprovalSignature({ secret: SECRET, signature: sig, ...t });
    // key order only must still verify (canonical)
    if (name === "input-key-order-only" ? !ok : ok) bad.push(name);
  }
  check("S1", "round trip verifies; field tampering fails; key order canonical", good && bad.length === 0, `good=${good} bad=${bad.join(",")}`);
}

// S2: wrong secret fails; replay onto another call fails.
{
  const wrongSecret = await verifyToolApprovalSignature({ secret: "other-secret", signature: sig, ...base });
  const replay = await verifyToolApprovalSignature({ secret: SECRET, signature: sig, ...base, toolCallId: "call_9" });
  const inputSwap = await verifyToolApprovalSignature({
    secret: SECRET,
    signature: sig,
    ...base,
    input: { path: "/etc/passwd", force: false },
  });
  check("S2", "wrong secret / replayed approval rejected", !wrongSecret && !replay && !inputSwap, `wrongSecret=${wrongSecret} replay=${replay} swap=${inputSwap}`);
}

// helper: legacy HMAC builder (simulating an older version)
async function legacySign({ approvalId, toolCallId, toolName, input }) {
  const digest = await hashCanonical(input);
  const payload = `${approvalId}\n${toolCallId}\n${toolName}\n${digest}`;
  return createHmac("sha256", SECRET).update(payload).digest("base64url");
}

// S3: legacy signature accepted only when candidate fields are newline-free.
{
  const legacy = await legacySign(base);
  const accepted = await verifyToolApprovalSignature({ secret: SECRET, signature: legacy, ...base });
  const withNewline = await verifyToolApprovalSignature({
    secret: SECRET,
    signature: legacy,
    ...base,
    toolCallId: "call_1\nx",
  });
  check("S3", "legacy newline format accepted for clean fields, refused with delimiter", accepted === true && withNewline === false, `accepted=${accepted} withNewline=${withNewline}`);
}

// S4: retupling collision attempt. Sign a tuple whose toolCallId contains a newline,
// then try to verify a newline-free candidate with the same legacy string.
{
  const tricky = { approvalId: "A", toolCallId: "x\nT", toolName: "N", input: { v: 1 } };
  const legacyTricky = await legacySign(tricky);
  const candidates = [
    { approvalId: "A", toolCallId: "x", toolName: "T", input: { v: 1 } },
    { approvalId: "A\nx", toolCallId: "T", toolName: "N", input: { v: 1 } },
    { approvalId: "A", toolCallId: "x", toolName: "T\nN", input: { v: 1 } },
  ];
  const accepted = [];
  for (const c of candidates) {
    const ok = await verifyToolApprovalSignature({ secret: SECRET, signature: legacyTricky, ...c });
    if (ok) accepted.push(JSON.stringify(c));
  }
  const selfAccepted = await verifyToolApprovalSignature({ secret: SECRET, signature: legacyTricky, ...tricky });
  check("S4", "newline retupling collision closed", accepted.length === 0 && selfAccepted === false, `collisions=${accepted.length} selfAccepted=${selfAccepted}`);
}

// S5: malformed signatures never verify true and should not escape as an uncaught success.
{
  const malformed = ["", "!!!!", "abc", sig + "AA", sig.slice(0, 10), "x".repeat(100)];
  const outcomes = [];
  for (const signature of malformed) {
    try {
      const ok = await verifyToolApprovalSignature({ secret: SECRET, signature, ...base });
      if (ok) outcomes.push({ signature: signature.slice(0, 8), ok: true });
    } catch (error) {
      outcomes.push({ signature: signature.slice(0, 8), threw: String(error?.name ?? error) });
    }
  }
  const anyTrue = outcomes.some(o => o.ok === true);
  check("S5", "malformed signatures never verify", !anyTrue, JSON.stringify(outcomes));
}

// S6: canonical digest injectivity over JSON-representable values.
{
  const pairs = [
    [{ a: 1, b: 2 }, { b: 2, a: 1 }, true],
    [{ a: 1 }, { a: "1" }, false],
    [{ a: 1 }, { a: 1, b: null }, false],
    [[1, 2], [2, 1], false],
    [{ a: null }, {}, false],
    [{ a: "x\ny" }, { a: "x\\ny" }, false],
    [{ a: 1.0 }, { a: 1 }, true],
    [{ a: -0 }, { a: 0 }, true],
  ];
  const bad = [];
  for (const [l, r, expectEqual] of pairs) {
    const [hl, hr] = await Promise.all([hashCanonical(l), hashCanonical(r)]);
    if ((hl === hr) !== expectEqual) bad.push(JSON.stringify([l, r]));
  }
  // non-JSON JS values (not wire reachable) share a serialization; record only.
  const undefDigest = canonicalJSON({ a: undefined });
  check("S6", "canonical digest distinguishes JSON structures", bad.length === 0, `mismatches=${bad.join(" ")}; note canonicalJSON({a:undefined})=${undefDigest}`);
}

const failed = results.filter(r => !r.ok);
console.log(JSON.stringify({ checks: results.length, failed: failed.length, results }, null, 2));
process.exit(failed.length === 0 ? 0 : 1);

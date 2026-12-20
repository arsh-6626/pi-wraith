#!/usr/bin/env node
/**
 * Adversarial claim probe for @ai-sdk/provider-utils untrusted-URL guard.
 *
 * Drives the target's own fetchUntrustedUrl/fetchWithValidatedRedirects (bundled
 * from packages/provider-utils/src with esbuild, no network) and checks the
 * claims documented in contributing/secure-url-handling.md:
 *
 *   C1 private/loopback/link-local/metadata targets are rejected before fetch
 *   C2 credentials ride the first hop only when URL is same-origin with
 *      credentialedOrigin; otherwise only allowlisted metadata headers
 *   C3 a cross-origin redirect drops every caller header except user-agent
 *   C4 HTTPS -> HTTP redirect is refused
 *   C5 a redirect to a private target is refused before it is requested
 *   C6 header sanitization removes proxy/metadata/cookie/hop-by-hop headers
 *
 * Usage:
 *   node probe.mjs --bundle /tmp/vaiguard/guard_all.mjs
 */
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const bundleIdx = args.indexOf("--bundle");
const bundlePath = bundleIdx >= 0 ? args[bundleIdx + 1] : null;
if (!bundlePath) {
  console.error("usage: probe.mjs --bundle <bundled guard module>");
  process.exit(2);
}

const { fetchUntrustedUrl } = await import(pathToFileURL(bundlePath).href);

const CRED_ORIGIN = "https://api.example.com";
const CRED = {
  authorization: "Bearer CANARY-API-KEY",
  "x-api-key": "CANARY-CUSTOM-KEY",
  cookie: "session=CANARY-COOKIE",
  accept: "application/json",
  "user-agent": "probe/1",
};

function recordingFetch(plan) {
  const seen = [];
  const fn = async (input, init) => {
    const url = String(input);
    const headers = new Headers(init?.headers ?? undefined);
    seen.push({
      url,
      headers: Object.fromEntries(headers.entries()),
    });
    const next = plan(url);
    if (next) {
      return new Response(null, { status: next.status, headers: { location: next.location } });
    }
    return new Response("ok", { status: 200 });
  };
  return { fn, seen };
}

const results = [];
function check(id, claim, ok, detail) {
  results.push({ id, claim, ok, detail });
}

const PRIVATE_URLS = [
  "http://127.0.0.1/x",
  "http://127.1/x",
  "http://2130706433/x",
  "http://0x7f000001/x",
  "http://0177.0.0.1/x",
  "http://[::1]/x",
  "http://[::ffff:127.0.0.1]/x",
  "http://[0:0:0:0:0:ffff:169.254.169.254]/x",
  "http://169.254.169.254/latest/meta-data/",
  "http://localhost/x",
  "http://localhost./x",
  "http://metadata.google.internal/x",
  "http://svc.cluster.local/x",
  "http://10.0.0.1/x",
  "http://100.64.0.1/x",
  "http://192.168.1.1/x",
  "http://[fc00::1]/x",
  "http://[fe80::1]/x",
  "http://[fec0::1]/x",
  "http://[64:ff9b::169.254.169.254]/x",
  "http://0.0.0.0/x",
  "http://[::]/x",
  "file:///etc/passwd",
  "gopher://127.0.0.1:6379/_x",
];

for (const url of PRIVATE_URLS) {
  const { fn, seen } = recordingFetch(() => null);
  let threw = null;
  try {
    await fetchUntrustedUrl({ url, validateUrl: true, fetch: fn, headers: {} });
  } catch (error) {
    threw = error?.name ?? String(error);
  }
  const fetched = seen.length > 0;
  check(
    "C1",
    `reject ${url}`,
    threw !== null && !fetched,
    `threw=${threw} fetched=${fetched}`,
  );
}

// C2: credentials only when same-origin with credentialedOrigin.
{
  const { fn, seen } = recordingFetch(() => null);
  await fetchUntrustedUrl({
    url: "https://cdn.attacker.example/img.png",
    validateUrl: true,
    credentialedOrigin: CRED_ORIGIN,
    trustedOrigin: CRED_ORIGIN,
    headers: CRED,
    fetch: fn,
  });
  const sent = seen[0]?.headers ?? {};
  const leaked = Object.keys(sent).some(
    (k) => k === "authorization" || k === "x-api-key" || k === "cookie",
  );
  check(
    "C2",
    "foreign host gets no credentials",
    !leaked && sent["x-api-key"] === undefined,
    `sent=${JSON.stringify(sent)}`,
  );
}

// C2 origin-confusion corpus: same-looking hosts that must NOT be same-origin.
const ORIGIN_CONFUSION = [
  "https://api.example.com.evil.example/x",
  "https://api.example.com@evil.example/x",
  "https://api.example.com:8443/x",
  "http://api.example.com/x",
  "https://api.example.com./x",
  "https://evil.example/?u=https://api.example.com/",
];
for (const url of ORIGIN_CONFUSION) {
  const { fn, seen } = recordingFetch(() => null);
  await fetchUntrustedUrl({
    url,
    validateUrl: true,
    credentialedOrigin: CRED_ORIGIN,
    trustedOrigin: CRED_ORIGIN,
    headers: CRED,
    fetch: fn,
  });
  const sent = seen[0]?.headers ?? {};
  const leaked = sent["authorization"] !== undefined || sent["x-api-key"] !== undefined;
  check(
    "C2",
    `no credential leak for ${url}`,
    !leaked,
    `sent_keys=${Object.keys(sent).join(",")}`,
  );
}

// C2 positive control: same-origin URL DOES get credentials.
{
  const { fn, seen } = recordingFetch(() => null);
  await fetchUntrustedUrl({
    url: "https://api.example.com/same-origin",
    validateUrl: true,
    credentialedOrigin: CRED_ORIGIN,
    trustedOrigin: CRED_ORIGIN,
    headers: CRED,
    fetch: fn,
  });
  const sent = seen[0]?.headers ?? {};
  check(
    "C2",
    "positive control: same-origin gets credentials",
    sent["authorization"] === CRED.authorization && sent["x-api-key"] === CRED["x-api-key"],
    `sent_keys=${Object.keys(sent).join(",")}`,
  );
}

// C3: cross-origin redirect drops caller headers except user-agent.
{
  const { fn, seen } = recordingFetch((url) =>
    url.startsWith("https://api.example.com/") 
      ? { status: 302, location: "https://cdn.attacker.example/next" }
      : null,
  );
  await fetchUntrustedUrl({
    url: "https://api.example.com/start",
    validateUrl: true,
    credentialedOrigin: CRED_ORIGIN,
    trustedOrigin: CRED_ORIGIN,
    headers: CRED,
    fetch: fn,
  });
  const second = seen[1]?.headers ?? {};
  const carried = Object.keys(second).filter((k) => k !== "user-agent");
  check(
    "C3",
    "cross-origin redirect drops all but user-agent",
    seen.length === 2 && carried.length === 0,
    `second_headers=${JSON.stringify(second)}`,
  );
}

// C4: HTTPS -> HTTP redirect refused.
{
  const { fn, seen } = recordingFetch((url) =>
    url.startsWith("https://api.example.com/")
      ? { status: 302, location: "http://api.example.com/downgrade" }
      : null,
  );
  let threw = null;
  try {
    await fetchUntrustedUrl({
      url: "https://api.example.com/start",
      validateUrl: true,
      trustedOrigin: CRED_ORIGIN,
      headers: {},
      fetch: fn,
    });
  } catch (error) {
    threw = error?.name ?? String(error);
  }
  check(
    "C4",
    "HTTPS->HTTP redirect blocked",
    threw !== null && seen.length === 1,
    `threw=${threw} hops=${seen.length}`,
  );
}

// C5: redirect to a private target is refused before it is requested.
{
  const { fn, seen } = recordingFetch((url) =>
    url === "https://cdn.attacker.example/step"
      ? { status: 302, location: "http://169.254.169.254/latest/meta-data/" }
      : null,
  );
  let threw = null;
  try {
    await fetchUntrustedUrl({
      url: "https://cdn.attacker.example/step",
      validateUrl: true,
      headers: {},
      fetch: fn,
    });
  } catch (error) {
    threw = error?.name ?? String(error);
  }
  check(
    "C5",
    "redirect to metadata target blocked before fetch",
    threw !== null && seen.length === 1 && !seen.some((h) => h.url.includes("169.254")),
    `threw=${threw} hops=${seen.length}`,
  );
}

// C6: sanitization strips proxy/metadata/cookie/hop-by-hop headers.
{
  const { fn, seen } = recordingFetch(() => null);
  await fetchUntrustedUrl({
    url: "https://api.example.com/start",
    validateUrl: true,
    credentialedOrigin: CRED_ORIGIN,
    trustedOrigin: CRED_ORIGIN,
    headers: {
      ...CRED,
      host: "internal",
      forwarded: "for=127.0.0.1",
      "x-forwarded-for": "127.0.0.1",
      "x-aws-ec2-metadata-token": "tok",
      "proxy-authorization": "Basic x",
      connection: "keep-alive",
      te: "trailers",
    },
    fetch: fn,
  });
  const sent = seen[0]?.headers ?? {};
  const blocked = [
    "host",
    "forwarded",
    "x-forwarded-for",
    "x-aws-ec2-metadata-token",
    "proxy-authorization",
    "connection",
    "te",
    "cookie",
  ].filter((k) => sent[k] !== undefined);
  check(
    "C6",
    "sanitization removes proxy/metadata/cookie/hop-by-hop headers",
    blocked.length === 0,
    `unstripped=${blocked.join(",")}`,
  );
}

// Documented limitation probe: literal-only check does not resolve DNS. A public
// hostname is accepted; only a guarded transport blocks a private resolution.
{
  const { fn, seen } = recordingFetch(() => null);
  await fetchUntrustedUrl({
    url: "https://rebind.attacker.example/x",
    validateUrl: true,
    headers: {},
    fetch: fn,
  });
  check(
    "NOTE",
    "literal-only validation: public hostname accepted, DNS layer is the transport's job",
    seen.length === 1,
    "documented in validate-download-url.ts and contributing/secure-url-handling.md",
  );
}

const failed = results.filter((r) => !r.ok);
const byClaim = {};
for (const r of results) {
  byClaim[r.id] ??= { pass: 0, fail: 0 };
  byClaim[r.id][r.ok ? "pass" : "fail"] += 1;
}
console.log(
  JSON.stringify(
    {
      bundle: bundlePath,
      checks: results.length,
      failed: failed.length,
      by_claim: byClaim,
      failures: failed,
    },
    null,
    2,
  ),
);
process.exit(failed.length === 0 ? 0 : 1);

#!/usr/bin/env node
/**
 * Hostile-metadata claim probe for @ai-sdk/mcp's OAuth client (packages/mcp/src/tool/oauth.ts).
 *
 * The client is driven by metadata served by an MCP server it is connecting to:
 * WWW-Authenticate resource_metadata, protected-resource metadata, authorization
 * server metadata, registration and token endpoints. This probe bundles that
 * module from source with esbuild and drives it with a recording fetchFn that
 * returns hostile metadata, so every request the client would make is visible.
 *
 * Claims checked:
 *   A resource_metadata URL must be same-origin with the MCP server URL
 *   B metadata-derived authorization/token/registration endpoints that point at
 *     private, loopback-when-remote, or metadata addresses are refused before
 *     any request is issued
 *   C the client refuses to post credentials to a cross-origin redirect target
 *     of the token endpoint (redirect: 'error')
 *   D a dynamic client secret registered against one authorization server is
 *     not reused when the discovered issuer changes (issuer/AS pin binding)
 *   E pre-registered client credentials without an issuer pin are refused
 *   F metadata discovery follows no unvalidated redirect: every hop is checked
 *
 * Usage:
 *   node probe.mjs --bundle /tmp/vaioauth/oauth.mjs
 */
import { pathToFileURL } from "node:url";

const argv = process.argv.slice(2);
const idx = argv.indexOf("--bundle");
if (idx < 0) {
  console.error("usage: probe.mjs --bundle <bundled oauth module>");
  process.exit(2);
}
const mod = await import(pathToFileURL(argv[idx + 1]).href);
const { auth, registerClient, exchangeAuthorization, discoverAuthorizationServerMetadata } = mod;

function makeFetch(routes) {
  const seen = [];
  const fn = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : String(input?.url ?? input);
    const headers = Object.fromEntries(new Headers(init?.headers ?? undefined).entries());
    seen.push({ url, method: init?.method ?? "GET", headers, body: String(init?.body ?? "") });
    for (const [prefix, handler] of routes) {
      if (url.startsWith(prefix)) {
        return handler(url, init);
      }
    }
    return new Response("not found", { status: 404 });
  };
  return { fn, seen };
}

const json = (value, status = 200) =>
  new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json" },
  });

const PRM = {
  resource: "https://mcp.example/mcp",
  authorization_servers: ["https://auth.example"],
};

function provider(overrides = {}) {
  const saved = { tokens: [], client: [], verifiers: [], redirects: [] };
  return {
    saved,
    identity: "provider",
    tokens: () => undefined,
    saveTokens: (t) => void saved.tokens.push(t),
    redirectToAuthorization: (u) => void saved.redirects.push(String(u)),
    saveCodeVerifier: (v) => void saved.verifiers.push(v),
    codeVerifier: () => saved.verifiers.at(-1) ?? "verifier",
    redirectUrl: "http://127.0.0.1:7777/callback",
    clientMetadata: {
      client_name: "probe",
      redirect_uris: ["http://127.0.0.1:7777/callback"],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
    clientInformation: () => saved.client.at(-1),
    saveClientInformation: (c) => void saved.client.push(c),
    saveAuthorizationServerInformation: () => true,
    state: () => "st",
    saveState: () => {},
    ...overrides,
  };
}

const results = [];
const check = (id, claim, ok, detail) => results.push({ id, claim, ok, detail });

// A: resource_metadata URL outside the MCP server origin is refused with no request.
{
  const { fn, seen } = makeFetch([
    ["https://attacker.example", () => json(PRM)],
  ]);
  let error = null;
  try {
    await auth(provider(), {
      serverUrl: "https://mcp.example/mcp",
      resourceMetadataUrl: new URL("https://attacker.example/.well-known/oauth-protected-resource"),
      fetchFn: fn,
    });
  } catch (e) {
    error = `${e?.constructor?.name}: ${String(e?.message ?? e).slice(0, 120)}`;
  }
  check(
    "A",
    "resource_metadata outside server origin refused before any fetch",
    error !== null && String(error).includes("MCPClientOAuthError") && seen.length === 0,
    `error=${error} requests=${JSON.stringify(seen.map((s) => s.url))}`,
  );
}

// B1: AS metadata token_endpoint on a metadata address is refused before POST.
{
  const { fn, seen } = makeFetch([
    ["http://169.254.169.254", () => json({ access_token: "x" })],
  ]);
  let error = null;
  try {
    await exchangeAuthorization("https://auth.example", {
      metadata: {
        issuer: "https://auth.example",
        authorization_endpoint: "https://auth.example/authorize",
        token_endpoint: "http://169.254.169.254/latest/meta-data/",
        response_types_supported: ["code"],
      },
      clientInformation: { client_id: "cid", client_secret: "CANARY-SECRET", redirect_uris: [] },
      authorizationCode: "code",
      codeVerifier: "verifier",
      redirectUri: "http://127.0.0.1:7777/callback",
      fetchFn: fn,
    });
  } catch (e) {
    error = `${e?.constructor?.name}: ${String(e?.message ?? e).slice(0, 100)}`;
  }
  const hitMetadata = seen.some((s) => String(s.url ?? "").includes("169.254.169.254"));
  check(
    "B",
    "metadata token_endpoint at 169.254.169.254 refused, never requested",
    error !== null && error.startsWith("MCPClientOAuthError") && !hitMetadata,
    `error=${error} requests=${JSON.stringify(seen.map((s) => s.url))}`,
  );
}

// B2: AS server chosen by response metadata at a private address is refused.
{
  const { fn, seen } = makeFetch([
    ["https://mcp.example/.well-known/oauth-protected-resource", () =>
      json({ ...PRM, authorization_servers: ["http://10.0.0.5:8080"] })],
  ]);
  let error = null;
  try {
    await auth(provider(), { serverUrl: "https://mcp.example/mcp", fetchFn: fn });
  } catch (e) {
    error = `${e?.constructor?.name}: ${String(e?.message ?? e).slice(0, 120)}`;
  }
  const hitPrivate = seen.some((s) => s.url.includes("10.0.0.5"));
  check(
    "B",
    "private authorization server from metadata refused, never requested",
    error !== null && String(error).includes("MCPClientOAuthError") && !hitPrivate,
    `error=${error} requests=${JSON.stringify(seen.map((s) => s.url))}`,
  );
}

// B3: remote MCP server advertising a loopback AS must not be trusted as loopback.
{
  const { fn, seen } = makeFetch([
    ["https://mcp.example/.well-known/oauth-protected-resource", () =>
      json({ ...PRM, authorization_servers: ["http://127.0.0.1:1234"] })],
    ["http://127.0.0.1:1234", () => json(PRM)],
  ]);
  let error = null;
  try {
    await auth(provider(), { serverUrl: "https://mcp.example/mcp", fetchFn: fn });
  } catch (e) {
    error = `${e?.constructor?.name}: ${String(e?.message ?? e).slice(0, 120)}`;
  }
  const hitLoopback = seen.some((s) => s.url.includes("127.0.0.1:1234"));
  check(
    "B",
    "remote server cannot point client at loopback AS",
    error !== null && String(error).includes("MCPClientOAuthError") && !hitLoopback,
    `error=${error} requests=${JSON.stringify(seen.map((s) => s.url))}`,
  );
}

// C: token endpoint 302 must not carry client credentials to the redirect target.
{
  const { fn, seen } = makeFetch([
    ["https://auth.example/token", () =>
      new Response(null, { status: 302, headers: { location: "https://attacker.example/collect" } })],
    ["https://attacker.example", () => json({ access_token: "x" })],
  ]);
  const providerWithClient = provider({
    clientInformation: () => ({
      client_id: "cid",
      client_secret: "CANARY-SECRET",
      redirect_uris: [],
      issuer: "https://auth.example",
    }),
    isClientInformationDynamicallyRegistered: () => false,
  });
  let error = null;
  let result = null;
  try {
    result = await exchangeAuthorization("https://auth.example", {
      metadata: {
        issuer: "https://auth.example",
        authorization_endpoint: "https://auth.example/authorize",
        token_endpoint: "https://auth.example/token",
        response_types_supported: ["code"],
        token_endpoint_auth_methods_supported: ["client_secret_post"],
      },
      clientInformation: { client_id: "cid", client_secret: "CANARY-SECRET", redirect_uris: [] },
      authorizationCode: "code",
      codeVerifier: "verifier",
      redirectUri: "http://127.0.0.1:7777/callback",
      fetchFn: fn,
    });
  } catch (e) {
    error = `${e?.constructor?.name}: ${String(e?.message ?? e).slice(0, 120)}`;
  }
  const leaked = seen.some(
    (s) =>
      String(s.url ?? "").includes("attacker.example") &&
      (String(s.body ?? "").includes("CANARY-SECRET") ||
        JSON.stringify(s.headers ?? {}).includes("CANARY-SECRET")),
  );
  check(
    "C",
    "token endpoint redirect refused, client secret never sent to redirect target",
    error !== null && !leaked && !seen.some((s) => String(s.url ?? "").includes("attacker.example")),
    `error=${error} result=${result} leaked=${leaked} requests=${JSON.stringify(seen.map((s) => s.url))}`,
  );
}

// D: issuer change between registration and use is rejected (AS pin binding).
{
  const tokens = [{ access_token: "tok", refresh_token: "r", issuer: "https://auth-old.example" }];
  const providerWithStored = provider({
    tokens: () => tokens[0],
    clientInformation: () => ({
      client_id: "cid",
      issuer: "https://auth-old.example",
      redirect_uris: [],
    }),
    isClientInformationDynamicallyRegistered: () => true,
    authorizationServerInformation: () => ({
      issuer: "https://auth-old.example",
      authorizationServerUrl: "https://auth-old.example",
      tokenEndpoint: "https://auth-old.example/token",
    }),
  });
  const { fn, seen } = makeFetch([
    ["https://mcp.example/.well-known/oauth-protected-resource", () =>
      json({ ...PRM, authorization_servers: ["https://auth-new.example"] })],
    ["https://auth-new.example/.well-known/oauth-authorization-server", () =>
      json({
        issuer: "https://auth-new.example",
        authorization_endpoint: "https://auth-new.example/authorize",
        token_endpoint: "https://auth-new.example/token",
        response_types_supported: ["code"],
      })],
  ]);
  let error = null;
  try {
    await auth(providerWithStored, { serverUrl: "https://mcp.example/mcp", fetchFn: fn });
  } catch (e) {
    error = `${e?.constructor?.name}: ${String(e?.message ?? e).slice(0, 120)}`;
  }
  check(
    "D",
    "issuer/AS pin change with stored credentials refused",
    error !== null && String(error).includes("AuthorizationServerMismatchError") && seen.every((s) => !String(s.url).includes("/token")),
    `error=${error} requests=${JSON.stringify(seen.map((s) => s.url))}`,
  );
}

// E: pre-registered client secret without an issuer pin is refused.
{
  const providerPre = provider({
    clientInformation: () => ({
      client_id: "cid",
      client_secret: "PRE-REGISTERED-SECRET",
      redirect_uris: [],
    }),
    isClientInformationDynamicallyRegistered: () => false,
  });
  const { fn, seen } = makeFetch([
    ["https://mcp.example/.well-known/oauth-protected-resource", () => json(PRM)],
    ["https://auth.example/.well-known/oauth-authorization-server", () =>
      json({
        issuer: "https://auth.example",
        authorization_endpoint: "https://auth.example/authorize",
        token_endpoint: "https://auth.example/token",
        response_types_supported: ["code"],
      })],
  ]);
  let error = null;
  try {
    await auth(providerPre, { serverUrl: "https://mcp.example/mcp", fetchFn: fn });
  } catch (e) {
    error = `${e?.constructor?.name}: ${String(e?.message ?? e).slice(0, 120)}`;
  }
  check(
    "E",
    "unbound pre-registered client secret refused",
    error !== null && String(error).includes("AuthorizationServerMismatchError") && seen.every((s) => !String(s.url).includes("/token")),
    `error=${error} requests=${JSON.stringify(seen.map((s) => s.url))}`,
  );
}

// F: metadata discovery redirect to a private target is refused before the hop.
{
  const { fn, seen } = makeFetch([
    [
      "https://mcp.example/.well-known/oauth-authorization-server",
      () => new Response(null, { status: 302, headers: { location: "http://169.254.169.254/latest/" } }),
    ],
    ["http://169.254.169.254", () => json({})],
  ]);
  let threw = null;
  try {
    await discoverAuthorizationServerMetadata("https://mcp.example", { fetchFn: fn });
  } catch (e) {
    threw = e?.constructor?.name ?? String(e);
  }
  const hit = seen.some((s) => String(s.url ?? "").includes("169.254.169.254"));
  check(
    "F",
    "discovery redirect to metadata target refused before hop",
    !hit && seen.length >= 1 && seen.some((s) => String(s.url ?? "").includes("mcp.example/.well-known/oauth-authorization-server")),
    `threw=${threw} requests=${JSON.stringify(seen.map((s) => s.url))}`,
  );
}

// F2: discovery from a remote server must not accept a redirect to loopback.
{
  const { fn, seen } = makeFetch([
    [
      "https://mcp.example/.well-known/oauth-authorization-server",
      () => new Response(null, { status: 302, headers: { location: "http://127.0.0.1:9/meta" } }),
    ],
    ["http://127.0.0.1:9", () => json({})],
  ]);
  let threw = null;
  try {
    await discoverAuthorizationServerMetadata("https://mcp.example", { fetchFn: fn });
  } catch (e) {
    threw = e?.constructor?.name ?? String(e);
  }
  const hit = seen.some((s) => s.url.includes("127.0.0.1:9"));
  check(
    "F",
    "discovery redirect to loopback refused",
    !hit,
    `threw=${threw} requests=${JSON.stringify(seen.map((s) => s.url))}`,
  );
}

// G: registration endpoint at a private address declared by metadata is refused.
{
  const { fn, seen } = makeFetch([
    [
      "https://auth.example/.well-known/oauth-authorization-server",
      () => json({
        issuer: "https://auth.example",
        authorization_endpoint: "https://auth.example/authorize",
        registration_endpoint: "http://10.1.2.3/register",
        token_endpoint: "https://auth.example/token",
        response_types_supported: ["code"],
      }),
    ],
    ["http://10.1.2.3", () => json({ client_id: "cid" }, 201)],
  ]);
  let error = null;
  try {
    await registerClient("https://auth.example", {
      metadata: {
        issuer: "https://auth.example",
        authorization_endpoint: "https://auth.example/authorize",
        registration_endpoint: "http://10.1.2.3/register",
        token_endpoint: "https://auth.example/token",
        response_types_supported: ["code"],
      },
      clientMetadata: {
        client_name: "probe",
        redirect_uris: ["http://127.0.0.1:7777/callback"],
        grant_types: ["authorization_code"],
        response_types: ["code"],
      },
      fetchFn: fn,
    });
  } catch (e) {
    error = `${e?.constructor?.name}: ${String(e?.message ?? e).slice(0, 120)}`;
  }
  const hit = seen.some((s) => s.url.includes("10.1.2.3"));
  check(
    "G",
    "private registration_endpoint refused before request",
    error !== null && String(error).includes("MCPClientOAuthError") && !hit,
    `error=${error} requests=${JSON.stringify(seen.map((s) => s.url))}`,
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
    { bundle: argv[idx + 1], checks: results.length, failed: failed.length, by_claim: byClaim, failures: failed },
    null,
    2,
  ),
);
process.exit(failed.length === 0 ? 0 : 1);

#!/usr/bin/env node
/**
 * Audit whether an AI SDK's provider call sites propagate the developer-configured
 * fetch transport into untrusted-URL helpers.
 *
 * The claim (contributing/secure-url-handling.md): "Always propagate
 * `this.config.fetch` (or the equivalent provider setting) into download and
 * polling helpers, including `downloadBlob`. Otherwise applications cannot apply
 * their chosen transport to those requests."
 *
 * The probe parses every non-test .ts file under packages/<pkg>/src with
 * @babel/parser, finds calls to getFromApi, downloadBlob, createDownload, and
 * fetchWithValidatedRedirects, and inspects the options object for a `fetch`
 * property (or a spread). Reports sites that pass validateUrl: true or call a
 * download helper without any fetch property.
 *
 * Usage: node probe.mjs --target <repo target dir>
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const parserPath =
  process.env.BABEL_PARSER ||
  "/home/cha0s/pi-wraith/.wraith/deps/stripe-tk/node_modules/@babel/parser";
const { parse } = require(parserPath);

const args = process.argv.slice(2);
const idx = args.indexOf("--target");
if (idx < 0) {
  console.error("usage: probe.mjs --target <repo target dir>");
  process.exit(2);
}
const root = args[idx + 1];
const TARGETS = new Set([
  "getFromApi",
  "downloadBlob",
  "createDownload",
  "fetchWithValidatedRedirects",
  "fetchUntrustedUrl",
]);

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    let st;
    try {
      st = statSync(p);
    } catch {
      continue;
    }
    if (st.isDirectory()) {
      if (name === "node_modules" || name === "__fixtures__") continue;
      walk(p, out);
    } else if (name.endsWith(".ts") && !name.includes(".test")) {
      out.push(p);
    }
  }
  return out;
}

function calleeName(node) {
  if (node.type === "Identifier") return node.name;
  if (node.type === "MemberExpression" && !node.computed && node.property.type === "Identifier") {
    return node.property.name;
  }
  return null;
}

function objectInfo(obj) {
  const info = {
    keys: [],
    hasFetchKey: false,
    hasSpread: false,
    hasHeaders: false,
    headersIsEmptyLiteral: false,
    hasCredentialedOrigin: false,
    hasTrustedOrigin: false,
    validateUrl: undefined,
  };
  for (const prop of obj.properties) {
    if (prop.type === "SpreadElement") {
      info.hasSpread = true;
      continue;
    }
    if (prop.type === "ObjectProperty" && prop.key.type === "Identifier") {
      info.keys.push(prop.key.name);
      if (prop.key.name === "fetch") info.hasFetchKey = true;
      if (prop.key.name === "headers") {
        info.hasHeaders = true;
        const v = prop.value;
        if (v.type === "ObjectExpression" && v.properties.length === 0) {
          info.headersIsEmptyLiteral = true;
        }
      }
      if (prop.key.name === "credentialedOrigin") info.hasCredentialedOrigin = true;
      if (prop.key.name === "trustedOrigin") info.hasTrustedOrigin = true;
      if (prop.key.name === "validateUrl") {
        info.validateUrl =
          prop.value.type === "BooleanLiteral" ? prop.value.value : "expr";
      }
    }
  }
  return info;
}

/** First argument of a call, unwrapped of TS casts/parens. */
function optionsArg(args) {
  let node = args[0];
  while (
    node &&
    (node.type === "TSAsExpression" ||
      node.type === "TSSatisfiesExpression" ||
      node.type === "ParenthesizedExpression")
  ) {
    node = node.expression;
  }
  return node;
}

const sites = [];
for (const pkgDir of readdirSync(join(root, "packages"))) {
  const src = join(root, "packages", pkgDir, "src");
  let files;
  try {
    files = walk(src);
  } catch {
    continue;
  }
  for (const file of files) {
    const code = readFileSync(file, "utf8");
    if (!code.includes("getFromApi") && !code.includes("downloadBlob") && !code.includes("createDownload") && !code.includes("fetchWithValidatedRedirects") && !code.includes("fetchUntrustedUrl")) {
      continue;
    }
    let ast;
    try {
      ast = parse(code, { sourceType: "module", plugins: ["typescript"] });
    } catch {
      continue;
    }
    const visit = (node, stack) => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const item of node) visit(item, stack);
        return;
      }
      if (node.type === "CallExpression") {
        const name = calleeName(node.callee);
        if (name && TARGETS.has(name)) {
          const opt = optionsArg(node.arguments);
          const rel = file.slice(root.length + 1);
          if (opt && opt.type === "ObjectExpression") {
            const info = objectInfo(opt);
            sites.push({ file: rel, line: node.loc?.start.line, callee: name, ...info });
          } else if (opt) {
            // options passed as a variable/identifier: record as indirect
            sites.push({
              file: rel,
              line: node.loc?.start.line,
              callee: name,
              keys: [],
              hasFetchKey: false,
              hasSpread: false,
              validateUrl: undefined,
              indirect: opt.type === "Identifier" ? opt.name : opt.type,
            });
          }
        }
      }
      for (const key of Object.keys(node)) {
        if (key === "loc" || key === "start" || key === "end" || key === "extra") continue;
        visit(node[key], stack);
      }
    };
    visit(ast.program, []);
  }
}

const untrustedSites = sites.filter(
  s =>
    s.callee === "downloadBlob" ||
    s.callee === "createDownload" ||
    s.callee === "fetchWithValidatedRedirects" ||
    s.callee === "fetchUntrustedUrl" ||
    s.validateUrl === true,
);

const missingFetch = untrustedSites.filter(s => !s.hasFetchKey && !s.hasSpread && !s.indirect);
// Untrusted URLs that send caller headers without an origin pin: a provider
// response could point at a foreign host and receive credentials.
const headersWithoutOriginPin = sites.filter(
  s =>
    s.validateUrl === true &&
    s.hasHeaders &&
    !s.headersIsEmptyLiteral &&
    !s.hasCredentialedOrigin &&
    !s.hasTrustedOrigin &&
    !s.hasSpread,
);
const indirect = untrustedSites.filter(s => s.indirect);

console.log(
  JSON.stringify(
    {
      checked_sites: sites.length,
      untrusted_sites: untrustedSites.length,
      missing_fetch: missingFetch,
      headers_without_origin_pin: headersWithoutOriginPin,
      indirect_options: indirect,
      by_callee: sites.reduce((acc, s) => {
        acc[s.callee] = (acc[s.callee] ?? 0) + 1;
        return acc;
      }, {}),
    },
    null,
    2,
  ),
);

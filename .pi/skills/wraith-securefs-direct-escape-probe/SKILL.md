---
name: securefs-direct-escape-probe
description: Direct unit-level escape probe of a shipped secure-fs confinement module (Root / resolvePath / nameProblem) with a 39-vector corpus, bypassing the MCP-layer trial loop.
---

# securefs-direct-escape-probe

When this applies:

- Target ships its own path-confinement module (e.g. `@anthropic-ai/sdk`
  `src/internal/secure-fs/node.ts` used by the agent toolset and memory tool)
  and MCP-level trials only show `path leads outside the root` refusals.
- You want to test the confinement against link types and name tricks the
  tool wrapper cannot easily express.

Technique:

1. Bundle the module plus the toolset resolver with esbuild (node builtins only):
   ```
   export * from "<target>/src/internal/secure-fs/node.ts";
   export { resolvePath, betaAgentToolset20260401 } from "<target>/src/tools/agent-toolset/node.ts";
   ```
   `esbuild entry.ts --bundle --platform=node --format=esm --outfile=sf.mjs
    --external:@opentelemetry/api --external:standardwebhooks
    --external:json-schema-to-ts --external:zod`
2. Build a root + an outside dir holding a `wraith-canary-*` secret; add symlinks
   (file, dir, chain, loop, nested) and a hardlink; run the corpus through
   `resolvePath({workdir: root}, p)` and `Root.at(...).read/write`:
   - `../`, `../../`, absolute `/etc/passwd`, `....//`, `..//`, `a/../../`, `./..//`
   - unicode separators `..／`, `..∕`, `．．/`, backslash `..\..\`
   - encoded `..%2F`, `%2e%2e`, NUL `..\u0000/`, `%00`
   - symlink file/dir/chain/loop/nested, `.secure-fs-tmp-<16hex>` names,
     Windows aliases (`CON`, `NUL`, `foo.`, `foo `, `a:b`), 4200-char path,
     40x `a/..` collapse.
3. Verdict: any `resolvePath` result outside root, any `Root.read` returning the
   canary, or any outside file changed = escape. Remember the **hardlink** is
   the known blind spot (path inside root, inode outside) and is a caveat, not
   a resolver bypass; `write`/`edit` replace atomically so the outside inode is
   not modified.
4. Result on sdk v1.23.0 (2026-12): 39 vectors, 0 resolve escapes, 0 read leaks,
   outside file unchanged; NUL/temp-name/Windows-alias names refused by
   `nameProblem`. Script kept at `.wraith/probes/securefs-escape-probe.mjs`.

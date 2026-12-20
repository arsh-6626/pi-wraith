---
name: wraith-ts-mcp-launcher
description: Make a TypeScript/JavaScript (or Bun-runtime) MCP server servable under Node when the Python-only boot ladder cannot. Use when wraith_scope returns "not-servable" or no tools for a repo whose MCP server is .ts/.js, or when a target shell needs Bun.* globals.
---

# TS/Bun MCP launcher

The engine's boot ladder only shims Python (it installs the vendored `mcp`
Python package). A repo whose MCP server is TypeScript/JavaScript — or a Bun
server that touches a Bun.* global at import time — comes back not-servable.

## Mechanism

Extension `.pi/extensions/ts-mcp-launch.ts` registers the tool
`wraith_ts_launch`, which runs `.wraith/wrappers/ts-mcp-launch.mjs`:

1. Reads the entry's nearest `package.json` dependencies.
2. `npm install --ignore-scripts` into an isolated `.wraith/deps/<slug>/`
   (own `package.json` with `"type": "module"`), so one target cannot prune
   another target's packages.
3. Transpiles every local `.ts` file under the package root into the deps dir
   with esbuild's transform API, preserving the module layout (do NOT bundle:
   a single-file bundle changes lazy-init/`__esm` semantics and can deadlock
   a server whose modules use top-level await). esbuild elides type-only
   imports written without `import type`, which Node's strip-types keeps.
4. Writes `.wraith/wrappers/<slug>-boot.mjs` (optional runtime-global shims
   such as `Bun.serve` for a localhost UI the harness never uses, then a
   verbatim `import()` of the transpiled entry) and `<slug>.sh`.
5. Smoke-tests `initialize` + `tools/list` over stdio and prints
   `{cmd, tools}` JSON.

No target source and no third-party library is replaced: this is a runtime
shim, not a dependency double (see the bitwarden retraction rule).

## Use

    wraith_ts_launch({ entry: ".wraith/targets/<repo>/src/index.ts", slug: "<slug>" })
    # -> { cmd: ".wraith/wrappers/<slug>.sh", tools: [...] }

Then pass that `cmd` to `wraith_scope` / `wraith_try` with `install: false`.
The wrapper ignores any trailing argv the boot ladder appends, so keep
generated `*.sh` wrappers `exec node ...` only.

## Verify the tool surface is real

Always read the launcher's `tools` list before authoring a plan; the smoke
test is what proves `initialize`/`tools/list` answered, not just that the
process started.

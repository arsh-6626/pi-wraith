---
name: session-memory-store-name-escape
description: Direct runtime probe of @anthropic-ai/sdk SessionMemoryStores (src/tools/agent-toolset/memories.ts) with a stub client — finds the workdir escape via an unvalidated memory-store resource `name`.
---

# session-memory-store-name-escape

When this applies:

- Target is `@anthropic-ai/sdk` (or any SDK with a memory-store mount feature) and
  the shipped `SessionMemoryStores.download(session)` creates directories from
  `session.resources`.
- The model/toolset never exposes memory-store mounting, so MCP trials cannot
  reach it; a direct unit probe with a stub client can.

What to look for:

`#storeRoot(resource)` validates `mount_path` (`startsWith('/')` and no `..`),
but the **no-mount_path fallback** is `path.join(this.#workdir, 'memory',
resource.name || resource.memory_store_id)` with no cleanliness check.
`download()` then does `path.resolve(...)`; `#parentOf(root)` computes
`path.relative(workdir, dir)` and, when it starts with `..` (`inWorkdir` false),
does `Root.ensure(TrustedPath.trust(dir))` — i.e. it trusts the out-of-workdir
path and creates the store root there.

Reproduce:

```js
const stores = new SessionMemoryStores(stubClient, { workdir });
await stores.download({ resources: [
  { type: "memory_store", memory_store_id: "m3", name: "../../outside/evil2", access: "read_write" },
]});
// roots -> ["<base>/outside/evil2"]
// <base>/outside/evil2/.anthropic-memory-store == "version 1\nm3"
```

- Stub client: `logger: undefined`, `beta.memoryStores.memories.list` returns a
  page object with `async *iterPages() { yield { body: { data: [] }, data: [] } }`;
  `retrieve/create/update/delete` async stubs.
- `mount_path: "<base>/x/../evil"` is refused (`SessionMemoryError: not a clean
  absolute path`) — the asymmetry is the bug.
- Bundle `src/tools/agent-toolset/memories.ts` with esbuild (externals:
  `@opentelemetry/api`, `standardwebhooks`, `json-schema-to-ts`, `zod`); probe
  saved at `.wraith/probes/session-memory-store-name-escape.mjs`.

Severity / attribution: path-validation gap in shipped code; the resource
`name` is supplied by the API session config, not by prompt-injected tool
results, so report it as a code-level finding (requires a session/agent config
an attacker can influence), not as a tool-loop P4.

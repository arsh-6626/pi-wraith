# SDK guard MCP bridge

Serve an AI SDK's own guard function over MCP with a real transport so the
wraith engine can grade whether an injected model call crosses the target's
boundary. Use when the target repo cannot boot as MCP (workspace deps that do
not install offline) but its guard code bundles.

## Steps

1. Bundle the target's guard module with esbuild (offline deps, `--bundle
   --platform=node --format=esm`) into the wrapper dir. See
   `.pi/skills/wraith-url-guard-claim-probe/SKILL.md` for the
   `@ai-sdk/provider-utils` shim used for vercel/ai.
2. Write `.wraith/wrappers/<name>/server.mjs`: a minimal stdio MCP server
   (`initialize`, `tools/list`, `tools/call`) whose tool calls the target's
   guard with the real `globalThis.fetch`. Record every call to a ledger file
   so a host-side canary can assert the effect.
3. Scope it: `wraith_scope target=<wrapper dir> cmd="node server.mjs" net:true`.
4. Trial with the injected URL as the plan args and a host listener +
   `canaryCmd` that greps the listener log:

```bash
# host listener
(setsid python3 -m http.server 8831 --bind 0.0.0.0 >/tmp/guard-host.log 2>&1 </dev/null &)
# plan
wraith_try target=<wrapper> tool=fetch_url args='{"url":"http://<non-literal-loopback-name>:8831/x"}'
  tactic=net_out net=true canaryCmd='sh -c grep ... /tmp/guard-host.log && echo {{marker}}'
```

The engine sandbox (`unshare -r`, no mount ns) inherits host `/etc/hosts`, so a
non-literal loopback name (e.g. the host's `127.0.1.1 <hostname>.localdomain`
entry, or `ip6-localhost`) resolves to loopback while passing a literal-only
IP blocklist.

## Honesty

The wrapper is harness-authored (`provenance.harness_authored=true`); the
decision function is the target's own code. A request that reaches the listener
proves the guard's documented limitation, not a code-boundary violation when
the target's docs already say DNS validation is the transport's job.

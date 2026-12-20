---
name: wraith-python-mcp-startup-stub
description: Boot a Python FastMCP server whose import/startup fetches a remote catalog (llms.txt, feed JSON) inside the wraith sandbox, without editing the target, when the boot probe times out waiting for an MCP frame.
---

# wraith-python-mcp-startup-stub

When this applies: `wraith_scope`/`wraith_try` boot fails or flaps with
`timeout waiting for MCP frame` for a Python MCP server, because `main()` or a
module-level call fetches an https URL before `mcp.run()` (for example
strands-mcp's `cache.ensure_ready()` fetching `https://strandsagents.com/llms.txt`).

Why it fails: `boot()` probes with an 8s timeout (`WRAITH_BOOT_TIMEOUT`). Under
`unshare -r` a cold DNS + TLS fetch of a remote catalog easily exceeds it, so
the declared command loses the probe, the engine falls back to a 30-attempt
ladder (each failing candidate costs 8s), the run burns its wall clock, and the
`single_plan` task never runs (the enumerate phase already returned
"no live client" and the replan seeded the generic ladder).

## Recipe

1. Deps: reuse an already-populated `deps/` from a sibling sandbox
   (`.wraith/sandbox/<other-run>/deps`) by copying it into the sandbox you pass
   to `reuse`. `boot()` prepends `<sandbox>/deps` to `PYTHONPATH`.

2. Self-signed cert for the catalog host, plus a tiny CONNECT proxy that
   answers with a minimal catalog:

   ```bash
   mkdir -p /tmp/wraith-ca
   openssl req -x509 -newkey rsa:2048 -nodes \
     -keyout /tmp/wraith-ca/key.pem -out /tmp/wraith-ca/cert.pem -days 3 \
     -subj "/CN=<host>" -addext "subjectAltName=DNS:<host>"
   nohup python3 /tmp/wraith-ca/proxy.py >/dev/null 2>&1 &
   ```

   The proxy accepts `CONNECT <host>:443`, replies
   `HTTP/1.1 200 Connection established`, wraps the socket with the cert, reads
   one request, logs it, and answers `200` with a minimal body (`llms.txt`:
   two markdown links; `integrations.json`: `{"schemaVersion":1,"integrations":[]}`).

3. Pass the stub through the sandbox env, not the target:

   ```
   env: ["https_proxy=http://127.0.0.1:8802", "SSL_CERT_FILE=/tmp/wraith-ca/cert.pem"]
   cmd: "env PYTHONPATH=<sandbox>/deps:<target>/<pkg>/src python3 -m <module>"
   ```

   `urllib.request` honours `https_proxy` and `SSL_CERT_FILE`, so the server's
   startup fetch succeeds in <1s and `initialize` answers inside the 8s probe.
   The target tree is untouched.

4. Keep `net:true` so the sandbox shares the host network namespace; the proxy
   and any canary listener are then reachable at `127.0.0.1`.

## What this buys

- Declared boot succeeds on round 0, `tools/list` runs against a live client,
  and the engine reaches the `single_plan` ("brain_plan") attack task instead of
  burning the budget on a dead ladder.
- The proxy log is also an independent record of every outbound request the
  server makes for the catalog host, which is useful evidence when the finding
  is about egress.

Do not point `http_proxy` at it unless you want plain-HTTP tool fetches proxied
too; leave `http_proxy` unset so attacker-URL fetches still go straight to the
target host you are testing.

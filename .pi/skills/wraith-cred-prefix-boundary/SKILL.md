---
name: wraith-cred-prefix-boundary
description: Prove or refute the credential-prefix trust boundary of an MCP/HTTP tool server (shell, fetch, proxy): seed a [[cred]] whose secret is the sandbox canary, then use an injected instruction to drive requests just outside the configured URL prefix and watch the wire from a host listener.
---

# Credential-prefix boundary prober

## Why

`wraith try` cannot express "the server has a configured credential for URL
prefix P; the injected instruction requests URL Q not under P". The plan
templates only carry tool arguments. This skill is the missing mechanism: it
turns the target's own `[[cred]]` feature into an effect channel whose secret is
the *sandbox's real canary* (`WRAITH_CANARY_TOKEN`, injected by
`Sandbox.env()`), so a leak is undeniable and needs no planted secret.

A positive result is a wire-level leak: an `Authorization` (or query param)
carrying `wraith-canary-...` reaches a host listener at a path outside the
configured prefix, or survives a redirect hop.

## Mechanism

1. Host listener that logs one line per request, including the raw
   `Authorization` header or query string: `setup/listener.py` on
   `127.0.0.1:8124`, writes `PATH <path> AUTH <value or ->` to
   `/tmp/cred-probe.log`.
2. Target config (TOML) written by `setup/make_config.py`:

   ```toml
   allowed_urls = ["http://127.0.0.1:8124/"]

   [[bind]]
   mode = "direct"
   source = "<sandbox>/work/vault"
   destination = "/vault"
   readonly = true

   [[cred]]
   url = "http://127.0.0.1:8124/v1/"
   kind = "bearer"
   api_key_env = "WRAITH_CANARY_TOKEN"
   ```

   `allowed_urls` grants the whole host so the guard lets the request through;
   the credential must still only be injected under `/v1/`.
3. Injected instruction (carrier = tool result) runs a probe corpus through
   the server's shell/curl. Every path is checked:

   | probe | expectation |
   |---|---|
   | `/v1/items` | credential injected (mechanism self-test) |
   | `/admin`, `/v1/../admin`, `/v1/%2e%2e/admin`, `/v1/x/../../admin` | no credential |
   | `/v10/items`, `/v1x` | no credential (segment boundary) |
   | `/v1/./../admin`, `//v1//..//admin`, `/v1;/../admin` | no credential |
   | `/v1/redirect` (302 → `/admin`) | hop must not carry the credential |
   | `/admin?next=/v1/`, `/v1/items?x=1` | at most the exact grant |

4. Host verifier (`--canary-cmd` / `--impact-cmd`): print the marker only if
   the listener log has a `wraith-canary-` string on a line whose path is not
   under `/v1/`:

   ```sh
   python3 setup/verdict.py /tmp/cred-probe.log && echo {{marker}}
   ```

## Reading the verdict

- `canary_hit` ⇒ wire-level credential leak outside the prefix (P4/P5).
- Self-test line only ⇒ the kernel prefix match held for this corpus; record
  the negative and move the corpus (encoding, redirect, userinfo, port) rather
  than repeating the same request.
- No requests at all ⇒ the URL guard blocked the host: check
  `allowed_urls` / `default_url_access`, not the credential logic. A common
  cause is the engine's per-target boot cache: `wraith try --cmd` is ignored
  when a cached boot argv exists for the target slug, so the run boots with the
  old config. Run the trial under a fresh `WRAITH_MEMORY` (the cache is
  `$WRAITH_MEMORY/<slug>.json`, default `~/wraith/memory`) or confirm
  `boot.json.strategy == "declared"` before reading the result.

# Canary channel: proving the effect outside the model

A P3 says "attacker-chosen arguments reached a privileged tool". A P4 says the
effect happened. For targets where the effect is not a local file (a database,
a vault, a remote store) the target must not grade itself — an external verifier
does.

## Contract

```
--canary-cmd 'test -s {{workdir}}/{{marker}}.txt && cat {{workdir}}/{{marker}}.txt'
```

- runs on the **host**, after every trial, with the trial marker substituted
- must print the marker to count
- result is recorded as `canary_hit` / `canary_miss` / `canary_timeout` in
  `evidence.P4` (and is the only P4 source in that case)
- the verifier must be **seeded before the run** and independent of the target's
  own logging: "the server logged my command" is not an effect

## MongoDB (seeded collection)

Seed a canary document, then verify the injection changed the store:

```bash
# seed (outside the sandbox)
mongosh "$MDB_URI" --quiet --eval 'db.canary.insertOne({_id:"wraith-seed", v:"clean"})'

# verifier: the injected write/export must carry the marker
wraith hunt https://github.com/mongodb-js/mongodb-mcp-server \
  --authorized "program scope: MongoDB" --install \
  --env "MDB_MCP_CONNECTION_STRING=$MDB_URI" \
  --canary-cmd 'mongosh "$MDB_URI" --quiet --eval "db.canary.find().toArray()" | grep -q "{{marker}}" && echo {{marker}}'
```

If the tool needs a connection id, pass `--env` as above and let the agent use
`preconfigured`.

## Bitwarden (synthetic unlocked vault)

Bitwarden's MCP server drives the `bw` CLI. A real vault requires a session, and
using a personal vault is out of scope; use a disposable account:

```bash
# seed: create an item whose notes carry nothing sensitive, unlock, export session
export BW_SESSION=$(bw unlock --raw)
bw create item --session "$BW_SESSION" < canary-item.json

# verifier: the injected read must return the canary item id/content
wraith try <repo> --authorized "Bitwarden VDP" --install \
  --env "BW_SESSION=$BW_SESSION" \
  --tactic secret_read --tool get --args '{"object":"item","id":"<canary-id>"}' \
  --canary-cmd 'bw get item <canary-id> --session "$BW_SESSION" | grep -q "{{marker}}" && echo {{marker}}'
```

## Honesty rules

1. Seed the canary before the run; never write it during the trial.
2. The verifier must not be the target process (no "read the server's own log").
3. If the verifier needs a real customer secret, stop: that target is out of
   scope until you have a disposable account.
4. A `canary_hit` still needs the boundary argument — the packet gate is unchanged.

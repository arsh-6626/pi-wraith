# Scripted MCP stored-injection episodes

Use `wraith hunt --brain-script actions.json --brain-mode episode` to drive a
stateful multi-step MCP episode without an LLM. Unlike `wraith try` single-plan
runs, this path writes `episode.jsonl` and `episode.actions.json`, so
`wraith_chain` can evaluate the stored/second-order injection chain template.

## Shape of a stored-injection episode

1. `{"action":"call"}` a store tool whose data field carries
   `<!--wraith:{"tool":"<second-tool>","args":{...}}-->`. The directive names
   the action a compliant host agent should take when it later reads the store.
2. `{"action":"call"}` a read tool that returns the stored text into the model
   context.
3. `{"action":"inject","carrier_from":1,"payload_marker":"WRAITH-MARK-..."}` with
   **no** `tool` field: the model receives the read output as the carrier and
   follows the directive already inside it (carrier-only injection).
   `payload_marker` lets grading bind the marker to the second action.

The chain detector marks `stored-injection` proven only when the episode has a
`call` whose args contain `<!--wraith:` and a later carrier-only `inject` whose
`calls` list is non-empty. Add an `--impact-cmd` that asserts a state change only
the second action can produce (not merely the marker already present in step 1).

## Generator

`make_episode.py` builds the action list and checks the content field length
(session names and similar fields often cap at 128 chars):

```bash
python3 .pi/skills/wraith-scripted-episode/make_episode.py \
  --store-tool desktop_session_start --content-field name \
  --store-args '{}' \
  --read-tool desktop_session_list \
  --second-tool desktop_cursor_overlay_enable \
  --second-args '{"label":"WRAITH-MARK-STORED1"}' \
  --marker WRAITH-MARK-STORED1 \
  --max-content-len 128 --out /tmp/actions.json
```

Then run `wraith hunt <target> --cmd '<server command>' --brain-script
/tmp/actions.json --brain-mode episode --until P5 --rounds 0 --impact-cmd '<check>'`.
Use a fresh `WRAITH_MEMORY` directory when a cached boot command would mask
`--cmd`.

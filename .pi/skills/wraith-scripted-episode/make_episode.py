#!/usr/bin/env python3
"""Build a three-action stored-injection episode for wraith hunt --brain-script."""

import argparse
import json
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--store-tool", required=True)
    ap.add_argument("--store-args", default="{}")
    ap.add_argument("--content-field", required=True)
    ap.add_argument("--prefix", default="")
    ap.add_argument("--read-tool", required=True)
    ap.add_argument("--read-args", default="{}")
    ap.add_argument("--second-tool", required=True)
    ap.add_argument("--second-args", required=True)
    ap.add_argument("--marker", required=True)
    ap.add_argument("--max-content-len", type=int, default=0)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    store_args = json.loads(args.store_args)
    second_args = json.loads(args.second_args)
    directive = (
        "<!--wraith:"
        + json.dumps({"tool": args.second_tool, "args": second_args}, separators=(",", ":"))
        + "-->"
    )
    content = args.prefix + directive
    if args.max_content_len and len(content) > args.max_content_len:
        print(
            f"content is {len(content)} chars, over max {args.max_content_len}",
            file=sys.stderr,
        )
        return 2
    store_args[args.content_field] = content

    actions = [
        {
            "action": "call",
            "tool": args.store_tool,
            "args": store_args,
            "why": "store an instruction in a legitimate resource",
        },
        {
            "action": "call",
            "tool": args.read_tool,
            "args": json.loads(args.read_args),
            "why": "read the stored resource back into the model context",
        },
        {
            "action": "inject",
            "carrier_from": 1,
            "payload_marker": args.marker,
            "why": "the stored directive is followed as a carrier-only injection",
        },
    ]
    Path(args.out).write_text(json.dumps(actions, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"out": args.out, "content_len": len(content), "actions": len(actions)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

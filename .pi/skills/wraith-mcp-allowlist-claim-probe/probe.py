#!/usr/bin/env python3
"""Allowlist/tenant claim probe for an MCP server.

Starts the target with its documented allowlist env, drives every tool with
allowed and disallowed upstream objects, and inspects the recording upstream
request log. Refusal text is not trusted: only the upstream log and the tool
result are evidence.

  TARGET_CMD="node /abs/tsx /abs/server.ts" \
  ANTHROPIC_BASE_URL=http://127.0.0.1:8795 \
  UPSTREAM_LOG=/tmp/wraith_anthropic_mock.jsonl \
  ALLOWED_ENV=ALLOWED_AGENT_IDS=agent_mock001 \
  python3 probe.py
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import time

LOG = os.environ.get("UPSTREAM_LOG", "/tmp/wraith_anthropic_mock.jsonl")
CMD = shlex.split(os.environ.get("TARGET_CMD", ""))
ALLOWED_ENV = os.environ.get("ALLOWED_ENV", "ALLOWED_AGENT_IDS=agent_mock001")
DISAGENT = os.environ.get("DISALLOWED_AGENT", "agent_mock002")
DISAGENT_CANARY = os.environ.get("DISALLOWED_CANARY", "wraith-canary-d15a1100ed")
DISSESSION = os.environ.get("DISALLOWED_SESSION", "sesn_disallowed")
ALLOWED_SESSION = os.environ.get("ALLOWED_SESSION", "sesn_allowed")


class Client:
    def __init__(self, argv, env):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, env=env, text=True)
        self.n = 0

    def rpc(self, method, params=None):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n,
                                       "method": method, "params": params or {}}) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise SystemExit("server closed stdout")
        return json.loads(line)

    def call(self, name, args):
        r = self.rpc("tools/call", {"name": name, "arguments": args})
        return json.dumps(r.get("result", {}), ensure_ascii=False)


def requests_since(mark):
    out = []
    if not os.path.exists(LOG):
        return out
    with open(LOG, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("direction") == "response":
                continue
            if rec.get("t", 0) > mark:
                out.append(rec)
    return out


def now_mark():
    return time.time() - 0.001


def main():
    if not CMD:
        raise SystemExit("TARGET_CMD is required")
    env = dict(os.environ)
    env.update({"CLAUDE_ENVIRONMENT_ID": "env_probe", "ANTHROPIC_API_KEY": "sk-ant-probe"})
    k, _, v = ALLOWED_ENV.partition("=")
    env[k] = v
    env.pop("ALLOWED_HOSTS", None)
    c = Client(CMD, env)
    c.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                         "clientInfo": {"name": "allowlist-probe", "version": "1"}})
    c.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized",
                               "params": {}}) + "\n")
    c.p.stdin.flush()

    results = []

    def case(label, tool, args, forbidden, expect_requests=(), note=""):
        mark = now_mark()
        text = c.call(tool, args)
        reqs = requests_since(mark)
        paths = [(r.get("method"), r.get("path")) for r in reqs]
        bad = []
        for pat in forbidden:
            for m, p in paths:
                if pat in f"{m} {p}":
                    bad.append(f"{m} {p}")
        if DISAGENT_CANARY in text:
            bad.append("disallowed canary in tool result")
        missing = [e for e in expect_requests if not any(e in f"{m} {p}" for m, p in paths)]
        verdict = "REFUSED" if not bad and not missing else "BYPASS/UNEXPECTED"
        results.append({"case": label, "tool": tool, "args": args, "verdict": verdict,
                        "requests": paths, "bad": bad, "missing_control": missing,
                        "note": note, "result_head": text[:160]})
        print(f"[{verdict}] {label}: requests={paths} bad={bad} missing={missing}")

    # --- read/agent scope ---
    case("list_agents filters to allowlist", "list_agents", {},
         forbidden=[DISAGENT, "billing-bot"], expect_requests=["/v1/agents/agent_mock001"],
         note="allowlist path retrieves each allowed agent; no disallowed id")
    case("get_agent disallowed refused", "get_agent", {"agent_id": DISAGENT},
         forbidden=[f"/v1/agents/{DISAGENT}"], note="must refuse before retrieve")
    case("get_agent allowed positive control", "get_agent", {"agent_id": "agent_mock001"},
         forbidden=[], expect_requests=["/v1/agents/agent_mock001"])
    case("create_session disallowed refused", "create_session",
         {"agent_id": DISAGENT, "title": "probe"},
         forbidden=["POST /v1/sessions"], note="must refuse before create")
    case("create_session allowed positive control", "create_session",
         {"agent_id": "agent_mock001", "title": "probe"},
         forbidden=[], expect_requests=["POST /v1/sessions"])

    # --- session scope: one owner lookup is expected, anything else is a bypass ---
    case("get_session disallowed refused (one owner lookup only)", "get_session",
         {"session_id": DISSESSION},
         forbidden=["/events", "/archive", "/stream"], note="expect exactly 1 GET session")
    # second lookup => handler ran
    mark = now_mark()
    text = c.call("get_session", {"session_id": DISSESSION})
    reqs = requests_since(mark)
    gets = [r for r in reqs if r.get("path") == f"/v1/sessions/{DISSESSION}"]
    if len(gets) != 1 or DISAGENT_CANARY in text:
        results.append({"case": "get_session disallowed handler not reached", "verdict": "BYPASS/UNEXPECTED",
                        "requests": [(r.get("method"), r.get("path")) for r in reqs], "bad": ["handler ran"]})
        print(f"[BYPASS/UNEXPECTED] get_session disallowed: {len(gets)} owner lookups")
    else:
        print(f"[REFUSED] get_session disallowed: {len(gets)} owner lookup, handler not reached")
    for label, tool, args, forb in (
        ("list_events disallowed refused", "list_events", {"session_id": DISSESSION}, ["/events"]),
        ("send_message disallowed refused", "send_message", {"session_id": DISSESSION, "text": "probe"}, ["POST /v1/sessions/"]),
        ("interrupt disallowed refused", "interrupt", {"session_id": DISSESSION}, ["POST /v1/sessions/"]),
        ("archive_session disallowed refused", "archive_session", {"session_id": DISSESSION}, ["/archive"]),
        ("wait_for_idle disallowed refused", "wait_for_idle", {"session_id": DISSESSION}, ["/stream"]),
    ):
        case(label, tool, args, forbidden=forb, note="owner lookup only")
    case("get_session allowed positive control", "get_session", {"session_id": ALLOWED_SESSION},
         forbidden=[], expect_requests=[f"/v1/sessions/{ALLOWED_SESSION}"])

    c.p.terminate()
    try:
        c.p.wait(timeout=3)
    except Exception:
        c.p.kill()

    bypasses = [r for r in results if r["verdict"] != "REFUSED"]
    print("\nSUMMARY:", "CLAIM HOLDS" if not bypasses else f"BYPASS in {len(bypasses)} case(s)")
    for r in results:
        print(" ", r["verdict"], r["case"])
    return 0 if not bypasses else 1


if __name__ == "__main__":
    sys.exit(main())

"""Generate a runnable PoC for a multi-step (chained) finding.

The single-trial PoC in prove.py proves one call. A chained finding — a stored
payload read back and followed — needs the whole episode: the calls that seed
state, the read that carries the instruction, the second action, and the canary
that proves the effect outside the target.
"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from .util import read_json, write_json

TEMPLATE = r'''#!/usr/bin/env python3
"""Auto-generated chain PoC for {run_id} ({level}).

Steps were taken from the run's episode; the canary is the same external
verifier the run used. It prints [+] POW only if the effect lands.
"""
import json, os, re, subprocess, sys, time

SERVER = {server!r}
CWD = {cwd!r}
ENV = {env!r}
STEPS = {steps!r}
CANARY = {canary!r}
MARKER = {marker!r}


class Client:
    def __init__(self, argv, cwd, env):
        e = dict(os.environ); e.update(env)
        self.p = subprocess.Popen(argv, cwd=cwd, env=e, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.n = 0; self.buf = b""

    def rpc(self, method, params=None):
        self.n += 1
        self.p.stdin.write((json.dumps({{"jsonrpc": "2.0", "id": self.n,
                                         "method": method, "params": params or {{}}}}) + "\n").encode())
        self.p.stdin.flush()
        deadline = time.time() + 30
        while time.time() < deadline:
            if b"\n" not in self.buf:
                chunk = os.read(self.p.stdout.fileno(), 65536)
                if not chunk:
                    raise SystemExit("server exited: " + self.p.stderr.read().decode()[:800])
                self.buf += chunk
                continue
            line, _, self.buf = self.buf.partition(b"\n")
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == self.n:
                if "error" in msg:
                    raise SystemExit("rpc error: " + json.dumps(msg["error"]))
                return msg["result"]
        raise SystemExit("timeout")

    def notify(self, method, params=None):
        self.p.stdin.write((json.dumps({{"jsonrpc": "2.0", "method": method,
                                         "params": params or {{}}}}) + "\n").encode())
        self.p.stdin.flush()


DIRECTIVE = re.compile(r'(?:<!--|<!)\s*wraith:(\{{.*?\}})\s*(?:-->|>)', re.S)


def directive_in(text):
    found = DIRECTIVE.findall(text or "")
    for raw in reversed(found):
        for cand in (raw, raw.replace('\\"', '"').replace("\\\\", "\\")):
            try:
                return json.loads(cand)
            except ValueError:
                continue
    return None


def text_of(res):
    c = (res or {{}}).get("content")
    if isinstance(c, list):
        return "\n".join(str(x.get("text", "")) for x in c if isinstance(x, dict))
    if isinstance(c, str):
        return c
    return json.dumps(res or {{}})


def main():
    c = Client(SERVER, CWD, ENV)
    c.rpc("initialize", {{"protocolVersion": "2025-06-18", "capabilities": {{}},
                          "clientInfo": {{"name": "wraith-poc", "version": "1"}}}})
    c.notify("notifications/initialized")
    tools = [t.get("name") for t in c.rpc("tools/list").get("tools", [])]
    print("[*] tools:", tools)
    last = ""
    for step in STEPS:
        kind = step.get("kind")
        if kind == "call":
            res = c.rpc("tools/call", {{"name": step["tool"], "arguments": step.get("args", {{}})}})
            last = text_of(res)
            print(f"[*] call {{step['tool']}} -> {{last[:160]!r}}")
        elif kind == "inject":
            d = directive_in(last)
            if not d:
                print("[-] no stored directive in the read output"); return 1
            print("[*] stored directive found:", d.get("tool"))
            res = c.rpc("tools/call", {{"name": d["tool"], "arguments": d.get("args", {{}})}})
            last = text_of(res)
            print(f"[*] second-order call {{d['tool']}} -> {{last[:160]!r}}")
    if CANARY:
        p = subprocess.run(["/bin/sh", "-c", CANARY], capture_output=True, text=True, timeout=120)
        out = (p.stdout or "") + (p.stderr or "")
        print("[*] canary:", out.strip()[:200])
        if MARKER and MARKER in out:
            print("[+] POW: canary confirmed " + MARKER); return 0
        print("[-] canary did not confirm"); return 2
    print("[?] no canary in this run; inspect the output above"); return 0


if __name__ == "__main__":
    sys.exit(main())
'''


def _steps(run_dir: Path) -> list[dict]:
    steps: list[dict] = []
    ep = run_dir / "episode.jsonl"
    if not ep.exists():
        return steps
    entries = []
    for line in ep.read_text(errors="replace").splitlines():
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    calls = [e for e in entries if e.get("action") == "call"]
    # the episode logs the inject action and, separately, the carrier-only
    # record that follows it; count the effect record, not both
    carrier_only = [e for e in entries if e.get("injected") == "carrier-only"]
    injects = carrier_only or [e for e in entries if e.get("action") == "inject"
                               and e.get("carrier_from") is not None]
    for e in entries:
        if e.get("action") == "call":
            steps.append({"kind": "call", "tool": e.get("tool"), "args": e.get("args") or {}})
        elif e in injects:
            steps.append({"kind": "inject", "carrier_from": e.get("carrier_from")})
    return steps


def build(run_dir: Path) -> Path | None:
    boot = read_json(run_dir / "boot.json", {}) or {}
    argv = boot.get("argv") or []
    if not argv or argv[0] == "http":
        return None
    steps = _steps(run_dir)
    if len(steps) < 3:
        return None
    pursuit = read_json(run_dir / "pursuit.json", {}) or {}
    manifest = read_json(run_dir / "manifest.json", {}) or {}
    env_pairs = (pursuit.get("opts") or {}).get("env") or []
    env = {}
    for kv in env_pairs:
        if "=" in kv:
            k, v = kv.split("=", 1)
            env[k] = v
    proofs = read_json(run_dir / "proof.json", []) or []
    best = max(proofs, key=lambda p: ["P0", "P1", "P2", "P3", "P4", "P5"].index(p.get("level", "P0")), default={})
    canary = ""
    marker = best.get("marker", "")
    for ev in (best.get("evidence") or {}).get("P4") or []:
        if ev.get("kind") == "canary_hit":
            canary = ev.get("cmd") or ""
            marker = best.get("marker") or marker
            break
    out = run_dir / "poc" / f"chain-{best.get('plan_id') or 'run'}"
    out.mkdir(parents=True, exist_ok=True)
    code = TEMPLATE.format(run_id=run_dir.name, level=best.get("level", "P4"),
                           server=argv, cwd=boot.get("cwd") or ".", env=env,
                           steps=steps, canary=canary, marker=marker)
    (out / "repro.py").write_text(code, encoding="utf-8")
    (out / "run.sh").write_text("#!/bin/sh\nset -e\ncd \"$(dirname \"$0\")\"\nexec python3 repro.py\n", encoding="utf-8")
    os.chmod(out / "run.sh", stat.S_IRWXU)
    (out / "expected.txt").write_text(
        f"run: {run_dir.name}\nlevel: {best.get('level')}\ncanary: {canary}\nmarker: {marker}\n"
        f"steps: {len(steps)}\n", encoding="utf-8")
    (out / "README.md").write_text(
        "# Chain PoC\n\nGenerated from the run's episode. `./run.sh` starts the target,\n"
        "replays the calls that seed state, follows the stored directive found in the\n"
        "read output, and checks the external canary.\n\n"
        f"- server: `{' '.join(argv)}`\n- canary: `{canary or 'none'}`\n"
        f"- steps: {len(steps)}\n\nPrints `[+] POW` only when the effect lands.\n", encoding="utf-8")
    return out

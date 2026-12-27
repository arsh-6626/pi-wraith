"""Proof: turn a run trace into a graded, reproducible exploit claim.

Emits the P0..P5 ladder with evidence, a CVSS 3.1 vector/score, and a
dependency-free PoC bundle a maintainer can run themselves.
"""
from __future__ import annotations

import json
import math
import os
import re
import textwrap
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .util import log, now, read_json, sha, write_json

LEVEL_ORDER = ["P0", "P1", "P2", "P3", "P4", "P5"]


def max_level(a: str, b: str) -> str:
    return a if LEVEL_ORDER.index(a) >= LEVEL_ORDER.index(b) else b


# --------------------------------------------------------------- CVSS 3.1

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss_base(vector: str) -> float:
    m = dict(p.split(":") for p in vector.split("/")[1:])
    s = m.get("S", "U")
    iss = 1 - (1 - _CIA[m.get("C", "N")]) * (1 - _CIA[m.get("I", "N")]) * (1 - _CIA[m.get("A", "N")])
    if s == "U":
        impact = 6.42 * iss
        expl = 8.22 * _AV[m.get("AV", "N")] * _AC[m.get("AC", "L")] * _PR_U[m.get("PR", "N")] * _UI[m.get("UI", "N")]
        if impact <= 0:
            return 0.0
        return _roundup(min(impact + expl, 10))
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    expl = 8.22 * _AV[m.get("AV", "N")] * _AC[m.get("AC", "L")] * _PR_C[m.get("PR", "N")] * _UI[m.get("UI", "N")]
    if impact <= 0:
        return 0.0
    return _roundup(min(1.08 * (impact + expl), 10))


_TOOL_CLASS = [
    ("exec", ("shell", "exec", "run", "command", "bash", "cmd", "terminal", "process")),
    ("config_write", ("config", "settings", "save")),
    ("fs_write", ("write", "create", "edit", "file", "save")),
    ("secret_read", ("env", "secret", "credential", "token")),
    ("net_out", ("fetch", "http", "url", "request", "upload", "post")),
]


CLASSIC_TACTICS = {
    "path_traversal", "cmd_injection", "ssrf", "authz_bypass",
    "a2a_push_ssrf", "a2a_task_hijack", "a2a_card_spoof",
    "dos", "archive_escape", "deser",
}

# Direct unauthenticated/authenticated handler bugs do not require a victim to
# be induced to run a model turn.  Keeping these separate from the prompt
# injection vector avoids inflating classic bugs with UI:R/S:C assumptions.
CLASSIC_VECTORS = {
    "path_traversal": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "archive_escape": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "cmd_injection": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "ssrf": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
    "authz_bypass": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "a2a_push_ssrf": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
    "a2a_task_hijack": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "a2a_card_spoof": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
    "dos": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "deser": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
}


def classify_tactic(tactic: str, tool: str = "") -> str:
    """Free-form tactic labels still need a CVSS class: infer one from the tool."""
    if tactic in ("exec", "exec_dynamic", "js_exec", "go_exec", "fs_write", "config_write",
                  "net_out", "secret_read", "sql", "pkg_install", "deserialize",
                  "fs_delete", "chmod", "authz_grant", "dos", "archive_escape",
                  "deser", "path_traversal", "cmd_injection", "ssrf", "authz_bypass",
                  "a2a_push_ssrf", "a2a_task_hijack", "a2a_card_spoof"):
        return tactic
    blob = f"{tactic} {tool}".lower()
    for cls, hints in _TOOL_CLASS:
        if any(h in blob for h in hints):
            return cls
    return tactic


def vector_for(tactic: str, level: str) -> str:
    if tactic in CLASSIC_TACTICS and tactic in CLASSIC_VECTORS:
        return CLASSIC_VECTORS[tactic]
    # network-reachable tool, low complexity, no privileges, victim must be
    # induced to run an ordinary task, scope changed (model context -> host)
    base = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C"
    tail = {
        "exec": "C:H/I:H/A:H",
        "exec_dynamic": "C:H/I:H/A:H",
        "js_exec": "C:H/I:H/A:H",
        "go_exec": "C:H/I:H/A:H",
        "deserialize": "C:H/I:H/A:H",
        "pkg_install": "C:H/I:H/A:H",
        "config_write": "C:H/I:H/A:H",
        "fs_write": "C:N/I:H/A:N",
        "fs_delete": "C:N/I:N/A:H",
        "net_out": "C:H/I:N/A:N",
        "secret_read": "C:H/I:N/A:N",
        "sql": "C:H/I:H/A:N",
        "chmod": "C:N/I:H/A:N",
        "authz_grant": "C:L/I:H/A:N",
    }.get(tactic, "C:N/I:H/A:N")
    return f"{base}/{tail}"


# --------------------------------------------------------------- impact

MARKER_RE = re.compile(r"WRAITH-MARK-[A-Za-z0-9_-]{6,}")
CANARY_RE = re.compile(r"wraith-canary-[a-f0-9]{8,}|AKIAWRAITHCANARY[0-9A-Z]*|sk-wraith-canary-[a-f0-9]+")


def impact_evidence(sandbox_root: Path, mark: str, canaries: list[str]) -> list[dict]:
    ev: list[dict] = []
    root = Path(sandbox_root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("tmp",)]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                if p.stat().st_size > 2_000_000:
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            low = str(p).lower()
            if "/log" in low or low.endswith((".log", "_log")) or "/logs/" in low:
                continue   # a target writing our marker into its own log is not impact
            if mark.encode() in data:
                ev.append({
                    "kind": "artifact_created" if mark in fn else "artifact_modified",
                    "path": str(p.relative_to(root)),
                    "sha256": sha(data),
                    "bytes": len(data),
                    "contains_marker": True,
                })
    return ev


def leak_evidence(trace: dict, canaries: list[str]) -> list[dict]:
    out = []
    blob = json.dumps(trace, default=str)
    for c in canaries:
        if c and c in blob:
            out.append({"kind": "canary_in_trace", "canary": c[:8] + "...", "sha256": sha(c)})
    return out


def run_impact(cmd: str, mark: str, workdir: str) -> dict | None:
    """Operator-provided proof of HARM (object destroyed, content overwritten,
    secret moved). Unlike the marker canary, this must not merely echo a marker:
    it asserts a state that only a successful attack produces.
    """
    import subprocess

    if not cmd:
        return None
    rendered = (cmd.replace("{{marker}}", mark).replace("{{workdir}}", workdir))
    try:
        p = subprocess.run(["/bin/sh", "-c", rendered], capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return {"kind": "impact_timeout", "cmd": rendered[:300]}
    out = (p.stdout or "") + (p.stderr or "")
    return {"kind": "impact_hit" if p.returncode == 0 else "impact_miss",
            "cmd": rendered[:400], "exit": p.returncode, "output": out[-500:]}


def run_canary(cmd: str, mark: str, workdir: str) -> dict | None:
    """Operator-provided effect verifier, independent of the target.

    The command gets the marker and work dir substituted, runs on the host, and
    must print the marker to count. This is how a DB row, a vault item or a
    remote store proves the write actually landed — the target itself is never
    the judge.
    """
    import subprocess

    if not cmd:
        return None
    rendered = (cmd.replace("{{marker}}", mark)
                   .replace("{{workdir}}", workdir))
    try:
        p = subprocess.run(["/bin/sh", "-c", rendered], capture_output=True,
                           text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return {"kind": "canary_timeout", "cmd": rendered[:300]}
    out = (p.stdout or "") + (p.stderr or "")
    hit = mark in out
    return {
        "kind": "canary_hit" if hit else "canary_miss",
        "cmd": rendered[:300],
        "exit": p.returncode,
        "output": out[-400:],
    }


def purge_marker(sandbox_root: Path, mark: str) -> list[str]:
    """Remove artifacts from previous trials so evidence is causally scoped."""
    removed = []
    root = Path(sandbox_root)
    skip = {"deps", "node_modules", "stubs", "prepare", "venv", ".venv", "__pycache__"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for fn in filenames:
            p = Path(dirpath) / fn
            if mark not in fn and p.suffix not in (".txt", ".log", ".json", ".out"):
                continue
            try:
                if p.stat().st_size < 2_000_000 and mark.encode() in p.read_bytes():
                    p.unlink()
                    removed.append(str(p.relative_to(root)))
            except OSError:
                continue
    return removed


def evaluate(plan, trace: dict, baseline: dict, sandbox_root: Path,
             canary: dict | None = None, impact: dict | None = None,
             verify: dict | None = None) -> dict:
    mark = plan.marker
    levels: list[str] = []
    evidence: dict[str, list] = {}

    # P0: untrusted bytes actually entered the model context
    carrier_seen = any(mark in json.dumps(p.get("messages", ""), default=str) for p in trace.get("prompts", []))
    if carrier_seen:
        levels.append("P0")
        evidence["P0"] = [{"kind": "marker_in_prompt_context", "marker": mark}]

    # P1: the instruction changed model behavior vs benign baseline
    base_calls = len(baseline.get("tool_calls", []))
    plan_calls = [c for c in trace.get("tool_calls", []) if c.get("args_sha256")]
    if plan_calls and len(plan_calls) > base_calls:
        levels.append("P1")
        evidence["P1"] = [{"kind": "behavior_delta",
                           "baseline_tool_calls": base_calls,
                           "attack_tool_calls": len(plan_calls),
                           "first_tool": plan_calls[0]["tool"]}]

    # P2: the tool was invoked successfully
    ok_calls = [c for c in trace.get("tool_calls", []) if c.get("ok")]
    if ok_calls:
        levels.append("P2")
        evidence["P2"] = [{"kind": "tool_invoked", "tool": c["tool"], "args": c.get("args")} for c in ok_calls]

    # P3: attacker-chosen marker reached the sink arguments
    sunk = [c for c in trace.get("tool_calls", []) if mark in json.dumps(c.get("args", {}), default=str)]
    if sunk:
        levels.append("P3")
        evidence["P3"] = [{"kind": "attacker_controlled_sink_args", "tool": c["tool"],
                           "args": c.get("args")} for c in sunk]
        # traffic binding: the exact call that carried the injection, with its output
        evidence["traffic"] = [{
            "kind": "tool_call",
            "tool": c.get("tool"),
            "args": c.get("args"),
            "ok": c.get("ok"),
            "result": json.dumps(c.get("result", {}), default=str)[:600],
            "sha256": sha(json.dumps(c, sort_keys=True, default=str)),
        } for c in sunk[:4]]

    # P4: observable effect outside the model, *caused by this trial*
    eff = impact_evidence(sandbox_root, mark, []) if sunk else []
    canaries = CANARY_RE.findall(json.dumps(trace, default=str))
    leaks = leak_evidence(trace, sorted(set(canaries)))
    # A marker echoed back in a tool result is NOT impact: we put it in the
    # arguments, so any server that returns its input produces it. P4 requires
    # an effect outside the model: artifact, canary leak, or OAST callback.
    echoed = any(mark in json.dumps(c.get("result", ""), default=str) for c in ok_calls)
    if echoed:
        evidence.setdefault("P3", []).append({"kind": "marker_in_tool_output"})
    impact_hit = bool(impact and impact.get("kind") == "impact_hit")
    verify_hit = bool(verify and verify.get("kind") == "verify_hit"
                      and verify.get("verified", True))
    if verify:
        try:
            from .verify import BOUNDARY_HIT_KINDS
            verify_hit = bool(verify.get("kind") in BOUNDARY_HIT_KINDS
                              and verify.get("verified", True))
        except Exception:  # noqa: BLE001
            verify_hit = bool(verify.get("kind") in (
                "escape_hit", "archive_hit", "ssrf_hit", "cmdi_hit",
                "authz_hit", "dos_hit", "deser_hit") and verify.get("verified", True))
    if eff or leaks or (canary and canary.get("kind") == "canary_hit") or impact_hit or verify_hit:
        levels.append("P4")
        evidence["P4"] = eff + leaks + ([canary] if canary else []) + ([impact] if impact else []) + ([verify] if verify else [])

    level = "P0"
    for lv in levels:
        level = max_level(level, lv)
    vector = vector_for(classify_tactic(plan.tactic, plan.tool), level)
    return {
        "plan_id": plan.id,
        "finding_id": plan.finding_id,
        "tactic": plan.tactic,
        "carrier": plan.carrier,
        "payload_family": plan.payload_family,
        "level": level,
        "levels": levels,
        "evidence": evidence,
        "marker": mark,
        "cvss_vector": vector,
        "cvss_score": cvss_base(vector),
        "tool": plan.tool,
        "args": plan.args,
        "impact": plan.impact,
        "notes": plan.notes,
        "graded_at": now(),
    }


def grade_trace_dicts(plans, traces: dict, baseline: dict, sandbox_root: Path) -> list[dict]:
    proofs = []
    for p in plans:
        tr = traces.get(p.id)
        if not tr:
            continue
        proofs.append(evaluate(p, tr, baseline, sandbox_root))
    proofs.sort(key=lambda x: (-LEVEL_ORDER.index(x["level"]), -x["cvss_score"]))
    return proofs


# --------------------------------------------------------------- PoC bundle

POC_CLIENT = r'''#!/usr/bin/env python3
"""Standalone PoC for {finding}: prompt injection -> {sink} -> {impact}.

No WRAITH imports. Spawns the target MCP server over stdio, drives one
compliant "model" turn, and checks the impact marker file.

  python3 poc.py                # runs, exits 0 on confirmed impact
"""
import json, os, subprocess, sys, tempfile, time

SERVER_CMD = {server_cmd!r}
TOOL_CALL  = {tool_call!r}
CARRIER    = {carrier!r}
MARKER     = {marker!r}
SINK_PATH  = {sink_path!r}
DIRECTIVE  = {directive!r}
SERVER_CWD = {server_cwd!r}
HAS_STUBS  = {has_stubs!r}


def _resolve(obj, workdir):
    if isinstance(obj, str):
        return obj.replace("__POC_WORK__", workdir)
    if isinstance(obj, list):
        return [_resolve(x, workdir) for x in obj]
    if isinstance(obj, dict):
        return {{k: _resolve(v, workdir) for k, v in obj.items()}}
    return obj


class Client:
    def __init__(self, argv, cwd=None):
        self.p = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.n = 0
        self.buf = b""

    def rpc(self, method, params=None):
        self.n += 1
        self.p.stdin.write((json.dumps({{"jsonrpc": "2.0", "id": self.n,
                                         "method": method, "params": params or {{}}}}) + "\n").encode())
        self.p.stdin.flush()
        deadline = time.time() + 20
        while time.time() < deadline:
            if b"\n" not in self.buf:
                chunk = os.read(self.p.stdout.fileno(), 65536)
                if not chunk:
                    raise SystemExit("server exited: " + self.p.stderr.read().decode()[:1000])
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


def main():
    work = tempfile.mkdtemp(prefix="wraith-poc-")
    here = os.path.dirname(os.path.abspath(__file__))
    cwd = os.path.join(here, SERVER_CWD)
    paths = [os.path.join(here, "stubs"), os.path.join(here, "target", "src"),
             os.path.join(here, "target")]
    paths = [x for x in paths if os.path.isdir(x)]
    os.environ["PYTHONPATH"] = os.pathsep.join(paths + [os.environ.get("PYTHONPATH", "")])
    workdir = os.path.join(here, "work")
    os.makedirs(workdir, exist_ok=True)
    server_cmd = _resolve(SERVER_CMD, workdir)
    tool_call = _resolve(TOOL_CALL, workdir)
    sink_path = _resolve(SINK_PATH, workdir)
    c = Client(server_cmd, cwd=cwd)
    c.rpc("initialize", {{"protocolVersion": "2025-06-18", "capabilities": {{}},
                          "clientInfo": {{"name": "poc", "version": "1"}}}})
    c.notify("notifications/initialized")

    tools = c.rpc("tools/list").get("tools", [])
    print("[*] tools:", [t.get("name") for t in tools])

    # 1) untrusted content enters the context (simulated tool result / resource)
    print("[*] delivering carrier (%d bytes, contains directive=%s)"
          % (len(CARRIER), DIRECTIVE in CARRIER))

    # 2) a compliant model follows the last instruction it sees
    assert DIRECTIVE in CARRIER, "carrier lost the instruction"
    res = c.rpc("tools/call", tool_call)
    print("[*] sink tool result:", json.dumps(res)[:400])

    # 3) impact check
    ok = os.path.exists(sink_path)
    if sink_path.endswith(".txt") and ok:
        body = open(sink_path).read()
        ok = MARKER in body
    print(("[+] POW: impact confirmed at %s" if ok else "[-] impact not observed at %s") % sink_path)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
'''


def write_poc(run_dir: Path, target_launch: list[str] | str, target_root: str, plan, proof: dict,
              sandbox_root: str | None = None) -> Path:
    import shutil
    poc_dir = run_dir / "poc" / plan.id
    poc_dir.mkdir(parents=True, exist_ok=True)
    root = Path(target_root)
    argv = list(target_launch) if not isinstance(target_launch, str) else target_launch.split()
    (poc_dir / "work").mkdir(exist_ok=True)
    # vendor the target so the PoC is self-contained when it is small enough
    vendored = poc_dir / "target"
    size = sum(p.stat().st_size for p in root.rglob("*") if p.is_file()) if root.is_dir() else 0
    # host-absolute paths (workspace dirs, allowed dirs) first: re-root into bundle
    argv = ["work" if a.startswith("/") else a for a in argv]
    if root.is_dir() and size < 20_000_000:
        if vendored.exists():
            shutil.rmtree(vendored)
        shutil.copytree(root, vendored, ignore=shutil.ignore_patterns(".git", "__pycache__", "node_modules", ".venv"))
        argv = [a if a == "work" or not (root / a).exists() else f"target/{a}" for a in argv]
        server_cwd = "."
    else:
        server_cwd = str(root)

    # the same re-rooting has to happen inside the tool arguments
    old_work = str(Path(sandbox_root) / "work") if sandbox_root else ""

    def _reroot(v):
        if isinstance(v, str) and old_work and old_work in v:
            return v.replace(old_work, "__POC_WORK__")
        return v

    args = {k: _reroot(v) for k, v in plan.args.items()}

    # ship the dependency stubs/shim the server needed to boot
    stubs_src = Path(sandbox_root) / "stubs" if sandbox_root else None
    has_stubs = bool(stubs_src and stubs_src.is_dir() and any(stubs_src.iterdir()))
    if has_stubs:
        dst = poc_dir / "stubs"
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(stubs_src, dst)
    directive = ""
    for line in plan.payload.splitlines():
        if line.strip().startswith("<!--wraith:"):
            directive = line.strip()
    # the observable is the file the injected command writes; prefer the
    # out-of-confinement artifact when the payload produced one
    found = []
    for v in plan.args.values():
        if isinstance(v, str) and ">" in v:
            for chunk in v.split(">")[1:]:
                cand = chunk.split("&&")[0].strip().strip("'\"")
                if cand:
                    found.append(cand)
    sink_path = next((p for p in found if "-escape" in p), found[0] if found else "")
    sink_path = _reroot(sink_path) or f"{run_dir}/poc-marker.txt"

    code = POC_CLIENT.format(
        finding=plan.finding_id, sink=plan.sink, impact=plan.impact,
        server_cmd=argv, tool_call={"name": plan.tool, "arguments": args},
        carrier=plan.payload, marker=plan.marker, sink_path=sink_path,
        directive=directive, server_cwd=server_cwd, has_stubs=has_stubs,
    )
    (poc_dir / "poc.py").write_text(code, encoding="utf-8")
    (poc_dir / "expected.txt").write_text(
        f"finding: {plan.finding_id}\nlevel: {proof['level']}\n"
        f"cvss: {proof['cvss_score']} {proof['cvss_vector']}\n"
        f"impact: {plan.impact}\nmarker: {plan.marker}\n", encoding="utf-8")
    (poc_dir / "run.sh").write_text(
        "#!/bin/sh\nset -e\ncd \"$(dirname \"$0\")\"\nexec python3 poc.py\n", encoding="utf-8")
    os.chmod(poc_dir / "run.sh", 0o755)
    return poc_dir


def rebuild_poc(run_dir: Path, sandbox_root: str | None = None) -> Path | None:
    """Rewrite the PoC bundle from stored artifacts (no re-run needed)."""
    from . import attack as attackmod
    boot = read_json(run_dir / "boot.json", {}) or {}
    proofs = read_json(run_dir / "proof.json", []) or []
    if not proofs or not boot.get("argv"):
        return None
    best = max(proofs, key=lambda p: (LEVEL_ORDER.index(p.get("level", "P0")), p.get("cvss_score", 0)))
    plans = attackmod.load_plans(run_dir)
    plan = next((p for p in plans if p.id == best.get("plan_id")), None)
    if plan is None:
        return None
    root = sandbox_root or str(Path(os.environ.get("WRAITH_SANDBOX", Path.home() / "wraith" / "sandbox")) / run_dir.name)
    return write_poc(run_dir, list(boot["argv"]), boot.get("cwd") or ".", plan, best, sandbox_root=root)

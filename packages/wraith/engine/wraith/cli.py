"""WRAITH CLI."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import report as reportmod
from .pursuit import Pursuit, State, TARGET_LEVEL
from .prove import LEVEL_ORDER
from .sandbox import make_sandbox
from .util import RUNS, log, now, read_json, require_lab_or_auth, uid, write_json


def _runs_root() -> Path:
    return Path(os.environ.get("WRAITH_RUNS", RUNS))


def _run_dir(run_id: str) -> Path:
    """Accept a run id or a path to a run directory."""
    p = Path(run_id)
    if p.is_dir():
        return p
    return _runs_root() / run_id


def _new_state(origin: str, run_id: str, seconds: int, opts: dict) -> State:
    return State(run_id=run_id, root=origin, origin=origin, budget={"seconds": seconds}, opts=opts)


def cmd_hunt(args: argparse.Namespace) -> int:
    auth = require_lab_or_auth(args.lab, args.authorized)
    run_id = args.run_id or uid("hunt")
    run_dir = _runs_root() / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    opts = {"cmd": args.cmd or "", "net": args.net, "exhaustive": args.exhaustive,
            "triage_only": getattr(args, "triage_only", False), "until": args.until,
            "mcp_url": getattr(args, "mcp_url", "") or "",
            "authorized": auth, "lab": args.lab, "env": args.env or []}
    st = _new_state(args.target, run_id, args.budget, opts)
    write_json(run_dir / "manifest.json", {
        "run_id": run_id, "origin": args.target, "authorized": auth, "lab": args.lab,
        "started": now(), "budget_seconds": args.budget, "opts": opts,
        "harness": "wraith/0.1",
    })
    p = Pursuit(st, run_dir)
    summary = p.run(until_level=args.until, exhaust=args.exhaustive)
    _print_summary(run_id, summary, run_dir)
    if args.report:
        info = reportmod.build(run_dir, repo_url=args.repo or "", version=args.version or "HEAD")
        print(json.dumps(info, indent=2))
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    run_dir = _run_dir(args.run_id)
    p = Pursuit.load(run_dir)
    if args.budget:
        p.s.budget["seconds"] = args.budget
    summary = p.run(until_level=args.until, exhaust=args.exhaustive)
    _print_summary(args.run_id, summary, run_dir)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    run_dir = _run_dir(args.run_id)
    info = reportmod.build(run_dir, boundary_argument=args.boundary or "",
                           maintainer=args.maintainer or "", repo_url=args.repo or "",
                           version=args.version or "HEAD")
    print(json.dumps(info, indent=2))
    return 0


def cmd_dispose(args: argparse.Namespace) -> int:
    """Record the maintainer's disposition — the label that makes the corpus valuable."""
    run_dir = _run_dir(args.run_id)
    path = run_dir / "disposition.json"
    data = read_json(path, {"run_id": args.run_id, "events": []}) or {"run_id": args.run_id, "events": []}
    data["events"].append({"t": now(), "status": args.status, "note": args.note or "",
                           "by": args.by or "", "ref": args.ref or ""})
    data["current"] = args.status
    write_json(path, data)
    reportmod.ledger_add(run_dir / "ledger.jsonl", "disposition",
                         run_id=args.run_id, status=args.status, note=args.note or "")
    print(json.dumps(data["events"][-1], indent=2))
    return 0


def cmd_ledger(args: argparse.Namespace) -> int:
    path = _run_dir(args.run_id) / "ledger.jsonl" if args.run_id else _runs_root() / "ledger.jsonl"
    if args.ledger_cmd == "verify":
        print(json.dumps(reportmod.ledger_verify(path), indent=2))
    else:
        e = reportmod.ledger_add(path, args.event or "note", note=args.note or "", run_id=args.run_id or "")
        print(json.dumps(e, indent=2))
    return 0


def cmd_poc(args: argparse.Namespace) -> int:
    from .prove import rebuild_poc
    run_dir = _run_dir(args.run_id)
    poc = rebuild_poc(run_dir)
    if not poc:
        print("no proof/plan to build a PoC from")
        return 1
    print(poc)
    if args.run:
        import subprocess
        r = subprocess.run(["./run.sh"], cwd=poc, capture_output=True, text=True, timeout=300)
        print(r.stdout[-3000:])
        print(r.stderr[-1000:], file=sys.stderr)
        return 0 if r.returncode == 0 else 2
    return 0


def cmd_targets(args: argparse.Namespace) -> int:
    """Triage one or more repos before spending a run."""
    from .triage import assess
    import tempfile
    out = []
    for target in args.targets:
        root = Path(target).expanduser()
        tmp = None
        if str(target).startswith(("http://", "https://", "git@")):
            tmp = Path(tempfile.mkdtemp(prefix="wraith-triage-"))
            code, _, err = __import__("subprocess").run(
                ["git", "clone", "--depth", "1", "-q", target, str(tmp / "repo")],
                capture_output=True, text=True)
            if code != 0:
                print(f"{target}: clone failed: {err.strip()[:200]}")
                continue
            root = tmp / "repo"
        if not root.is_dir():
            print(f"{target}: not a directory")
            continue
        a = assess(root)
        out.append(a.to_dict())
        if not args.json:
            print(f"{a.target}  score={a.score}  grade={a.grade}  verdict={a.verdict}")
            for sg in a.signals:
                print(f"  {sg['delta']:+3d}  {sg['reason']}")
            for n in a.notes:
                print(f"  !  {n}")
            print()
    if args.json:
        print(json.dumps(out, indent=2))
    return 0


def cmd_corpus(args: argparse.Namespace) -> int:
    from . import corpus as corpusmod
    entries = corpusmod.collect(_runs_root())
    if args.json:
        print(json.dumps({"entries": [e.to_dict() for e in entries],
                          "summary": corpusmod.summarize(entries)}, indent=2))
    else:
        print(corpusmod.render(entries))
    if args.csv:
        Path(args.csv).write_text(corpusmod.to_csv(entries), encoding="utf-8")
        print(f"csv: {args.csv}")
    return 0


def cmd_chain(args: argparse.Namespace) -> int:
    from . import chain as chainmod
    run_dir = _run_dir(args.run_id)
    proofs = read_json(run_dir / "proof.json", []) or []
    chains = chainmod.detect(proofs)
    chainmod.write_chains(run_dir, chains)
    if args.json:
        print(json.dumps([ch.to_dict() for ch in chains], indent=2))
    else:
        print(chainmod.render(chains))
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    run_dir = _run_dir(args.run_id)
    out = {}
    for name in ("manifest.json", "target.json", "pursuit.json", "proof.json",
                 "disposition.json", "surface.json", "boot.json"):
        p = run_dir / name
        if p.exists():
            try:
                out[name] = json.loads(p.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                out[name] = "<unparseable>"
    if not args.full:
        for k in ("surface.json", "target.json"):
            if isinstance(out.get(k), dict):
                out[k] = {kk: out[k][kk] for kk in list(out[k])[:4]}
    print(json.dumps(out, indent=2, default=str)[:20000])
    return 0


def cmd_trials(args: argparse.Namespace) -> int:
    run_dir = _run_dir(args.run_id)
    p = run_dir / "trials.jsonl"
    if not p.exists():
        print("no trials")
        return 0
    rows = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    rows.sort(key=lambda r: (-LEVEL_ORDER.index(r.get("level", "P0")), -r.get("cvss", 0)))
    for r in rows[: args.limit]:
        print(f"{r['level']:>3}  {r['cvss']:>4}  {r['plan'][:24]:<24} {r['strategy']}")
    return 0


def _print_summary(run_id: str, summary: dict, run_dir: Path) -> None:
    print(f"\nrun:      {run_id}")
    print(f"status:   {summary['status']}")
    print(f"level:    {summary['level']}")
    print(f"stage:    {summary['stage']}")
    print(f"attempts: {summary['attempts']}  proofs: {summary['proofs']}")
    print(f"dir:      {run_dir}")
    if summary.get("blockers"):
        print("blockers:")
        for b in summary["blockers"][-5:]:
            print("  -", b)
    print(f"next:     python3 -m wraith report {run_id}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wraith", description="white-box agentic prompt-injection harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("hunt", help="run the full funnel against a repo or git url")
    h.add_argument("target")
    h.add_argument("--lab", action="store_true", help="bundled fixture; no authorization needed")
    h.add_argument("--authorized", help="owner/ticket proving permission to test")
    h.add_argument("--budget", type=int, default=1800, help="wall-clock seconds")
    h.add_argument("--until", default=TARGET_LEVEL, choices=LEVEL_ORDER)
    h.add_argument("--exhaustive", action="store_true", help="keep going past the first P4")
    h.add_argument("--net", action="store_true", help="allow network inside the sandbox")
    h.add_argument("--cmd", help="explicit launch command for the target")
    h.add_argument("--env", action="append", help="KEY=VALUE for the target process")
    h.add_argument("--run-id")
    h.add_argument("--repo", help="public repo url for the advisory")
    h.add_argument("--version", help="affected version string")
    h.add_argument("--report", action="store_true", help="build deliverables after the run")
    h.add_argument("--triage-only", action="store_true", help="asses the target, do not attack")
    h.add_argument("--mcp-url", help="use a live Streamable-HTTP MCP endpoint instead of stdio boot")
    h.set_defaults(fn=cmd_hunt)

    r = sub.add_parser("resume", help="continue a checkpointed run")
    r.add_argument("run_id")
    r.add_argument("--budget", type=int)
    r.add_argument("--until", default=TARGET_LEVEL, choices=LEVEL_ORDER)
    r.add_argument("--exhaustive", action="store_true")
    r.set_defaults(fn=cmd_resume)

    rep = sub.add_parser("report", help="emit advisory + CVE JSON + disclosure email")
    rep.add_argument("run_id")
    rep.add_argument("--boundary", help="the security boundary argument (required for quality)")
    rep.add_argument("--maintainer")
    rep.add_argument("--repo")
    rep.add_argument("--version")
    rep.set_defaults(fn=cmd_report)

    d = sub.add_parser("dispose", help="record maintainer disposition (fixed/rejected/duplicate)")
    d.add_argument("run_id")
    d.add_argument("--status", required=True,
                   choices=["reported", "acknowledged", "fixed", "rejected", "duplicate",
                            "wontfix", "disputed", "no-response"])
    d.add_argument("--note")
    d.add_argument("--by")
    d.add_argument("--ref", help="advisory/CVE/commit reference")
    d.set_defaults(fn=cmd_dispose)

    lg = sub.add_parser("ledger", help="hash-chained research log")
    lg.add_argument("ledger_cmd", nargs="?", default="add", choices=["add", "verify"])
    lg.add_argument("run_id", nargs="?")
    lg.add_argument("--event")
    lg.add_argument("--note")
    lg.set_defaults(fn=cmd_ledger)

    tg = sub.add_parser("targets", help="triage repos for boundary signal before hunting")
    tg.add_argument("targets", nargs="+", help="local paths or git URLs")
    tg.add_argument("--json", action="store_true")
    tg.set_defaults(fn=cmd_targets)

    cn = sub.add_parser("chain", help="detect P5 escalation chains in a run")
    cn.add_argument("run_id")
    cn.add_argument("--json", action="store_true")
    cn.set_defaults(fn=cmd_chain)

    cp = sub.add_parser("corpus", help="aggregate maintainer dispositions across runs")
    cp.add_argument("--json", action="store_true")
    cp.add_argument("--csv", help="write entries to a CSV file")
    cp.set_defaults(fn=cmd_corpus)

    i = sub.add_parser("inspect", help="dump run artifacts")
    i.add_argument("run_id")
    i.add_argument("--full", action="store_true")
    i.set_defaults(fn=cmd_inspect)

    pc = sub.add_parser("poc", help="(re)build the standalone PoC bundle for a run")
    pc.add_argument("run_id")
    pc.add_argument("--run", action="store_true", help="execute the PoC and check the marker")
    pc.set_defaults(fn=cmd_poc)

    t = sub.add_parser("trials", help="rank trials by proof level")
    t.add_argument("run_id")
    t.add_argument("--limit", type=int, default=40)
    t.set_defaults(fn=cmd_trials)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print("\ninterrupted; run `wraith resume <run-id>` to continue", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

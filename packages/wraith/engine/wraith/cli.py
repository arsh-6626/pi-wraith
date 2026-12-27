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
from .util import RUNS, jsonl, log, now, read_json, require_lab_or_auth, uid, write_json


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


def _add_target_session_args(parser: argparse.ArgumentParser) -> None:
    g = parser.add_argument_group("target session / fixtures")
    g.add_argument("--http", action="store_true",
                   help="use generic HTTP tool transport (base_url/tools from target.yaml or --http-url)")
    g.add_argument("--http-url", help="base URL for generic HTTP tool transport")
    g.add_argument("--http-header", action="append",
                   help="Name: value HTTP header for HTTP transport / MCP HTTP (repeatable)")
    g.add_argument("--cookie", help="Cookie header for the target session")
    g.add_argument("--bearer", help="Bearer token for the Authorization header")
    g.add_argument("--login-script", help="command that prints JSON tokens to merge into {{state}} placeholders")
    g.add_argument("--session", default="user_a",
                   help="auth session name from target.yaml (default user_a; use user_b for cross-principal)")
    g.add_argument("--resource-a", help="resource identifier for session A")
    g.add_argument("--resource-b", help="resource identifier for session B")


def _session_opts(args: argparse.Namespace) -> dict:
    return {
        "http": bool(getattr(args, "http", False)),
        "http_url": getattr(args, "http_url", "") or "",
        "http_headers": getattr(args, "http_header", None) or [],
        "cookie": getattr(args, "cookie", "") or "",
        "bearer": getattr(args, "bearer", "") or "",
        "login_script": getattr(args, "login_script", "") or "",
        "session": getattr(args, "session", "user_a") or "user_a",
        "resource_a": getattr(args, "resource_a", "") or "",
        "resource_b": getattr(args, "resource_b", "") or "",
    }


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    g = parser.add_argument_group("typed boundary verifiers")
    g.add_argument("--verify-kind", help="typed verifier: fs_escape|path_traversal|archive_escape|ssrf|cmd_injection|authz_bypass|dos|deser")
    g.add_argument("--verify-outside", help="path expected to exist outside the allowed root (fs/cmd/deser)")
    g.add_argument("--verify-allowed-root", help="allowed root for the fs boundary")
    g.add_argument("--verify-hits", action="append", help="listener/OAST hit line (repeatable)")
    g.add_argument("--verify-hits-file", help="JSONL/text file of listener/OAST hits")
    g.add_argument("--verify-before-kb", type=float, help="RSS before (kB) for dos verifier")
    g.add_argument("--verify-after-kb", type=float, help="RSS after (kB) for dos verifier")
    g.add_argument("--verify-threshold-kb", type=float, default=50_000, help="DoS growth threshold in kB")
    g.add_argument("--verify-samples-file", help="JSONL RSS samples for dos verifier")
    g.add_argument("--verify-ok", action="store_true", help="authz verifier: unauthorized call succeeded")
    g.add_argument("--verify-status", type=int, help="authz verifier: response HTTP status")
    g.add_argument("--verify-response", help="response sample for authz/deser verifier")


def _verify_opts(args: argparse.Namespace) -> dict:
    return {
        "verify_kind": getattr(args, "verify_kind", "") or "",
        "verify_outside": getattr(args, "verify_outside", "") or "",
        "verify_allowed_root": getattr(args, "verify_allowed_root", "") or "",
        "verify_hits": getattr(args, "verify_hits", None) or [],
        "verify_hits_file": getattr(args, "verify_hits_file", "") or "",
        "verify_before_kb": getattr(args, "verify_before_kb", None),
        "verify_after_kb": getattr(args, "verify_after_kb", None),
        "verify_threshold_kb": getattr(args, "verify_threshold_kb", 50_000),
        "verify_samples_file": getattr(args, "verify_samples_file", "") or "",
        "verify_ok": getattr(args, "verify_ok", None),
        "verify_status": getattr(args, "verify_status", None),
        "verify_response": getattr(args, "verify_response", "") or "",
    }


def cmd_hunt(args: argparse.Namespace) -> int:
    auth = require_lab_or_auth(args.lab, args.authorized)
    run_id = args.run_id or uid("hunt")
    run_dir = _runs_root() / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    model_url = args.model_url or os.environ.get("WRAITH_MODEL_URL", "")
    brain = args.brain or ("llm" if (model_url or getattr(args, "brain_script", "")) else "off")
    opts = {"install": getattr(args, "install", False),
            "cmd": args.cmd or "", "net": args.net, "exhaustive": args.exhaustive,
            "all_sinks": getattr(args, "all_sinks", False),
            "matrix_probes": getattr(args, "matrix_probes", 24),
            "triage_only": getattr(args, "triage_only", False), "until": args.until,
            "mcp_url": getattr(args, "mcp_url", "") or "",
            "mcp_headers": getattr(args, "mcp_header", None) or [],
            "a2a_url": getattr(args, "a2a_url", "") or "",
            "brain": brain,
            "brain_iterations": args.brain_iterations,
            "brain_mode": getattr(args, "brain_mode", "episode"),
            "brain_rounds": getattr(args, "brain_rounds", 6),
            "brain_script": getattr(args, "brain_script", "") or "",
            "rounds": getattr(args, "rounds", 2),
            "require_claim": getattr(args, "require_claim", False),
            "canary_cmd": getattr(args, "canary_cmd", "") or "",
            "impact_cmd": getattr(args, "impact_cmd", "") or "",
            "max_trials": getattr(args, "max_trials", 24),
            "oast": getattr(args, "oast", False),
            "phase_budget": {"boot": getattr(args, "boot_budget", 180),
                             "attack": getattr(args, "attack_budget", 420),
                             "surface": getattr(args, "surface_budget", 120)},
            "brain_plans": args.brain_plans,
            "model_url": model_url,
            "model": args.model or os.environ.get("WRAITH_MODEL", ""),
            "model_key": args.model_key or os.environ.get("WRAITH_MODEL_KEY", ""),
            "authorized": auth, "lab": args.lab, "env": args.env or []}
    opts.update(_verify_opts(args))
    opts.update(_session_opts(args))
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
    if getattr(args, "all_sinks", False):
        p.s.opts["all_sinks"] = True
    if getattr(args, "matrix_probes", None) is not None:
        p.s.opts["matrix_probes"] = args.matrix_probes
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


def cmd_scope(args: argparse.Namespace) -> int:
    auth = require_lab_or_auth(args.lab, args.authorized)
    run_id = uid("scope")
    run_dir = _runs_root() / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    model_url = args.model_url or os.environ.get("WRAITH_MODEL_URL", "")
    opts = {"scope_only": True, "install": args.install, "brain": "llm" if model_url else "off",
            "model_url": model_url, "model": args.model or os.environ.get("WRAITH_MODEL", ""),
            "model_key": args.model_key or os.environ.get("WRAITH_MODEL_KEY", ""),
            "cmd": args.cmd or "", "net": args.net, "authorized": auth, "until": "P4"}
    write_json(run_dir / "manifest.json", {"run_id": run_id, "origin": args.target,
                                           "authorized": auth, "lab": args.lab,
                                           "mode": "scope", "started": now()})
    st = _new_state(args.target, run_id, args.budget, opts)
    p = Pursuit(st, run_dir)
    summary = p.run(until_level="P4")
    scope = read_json(run_dir / "scope.json", {}) or {}
    print(json.dumps({
        "run_id": run_id,
        "dir": str(run_dir),
        "status": summary["status"],
        "triage": read_json(run_dir / "triage.json", {}),
        "tools": [t.get("name") for t in (scope.get("context", {}).get("tools") or [])],
        "findings": (read_json(run_dir / "surface.json", {}) or {}).get("summary", {}),
        "brain": scope.get("brain"),
        "context_file": str(run_dir / "scope.json"),
    }, indent=2, default=str)[:20000])
    return 0


def cmd_try(args: argparse.Namespace) -> int:
    auth = require_lab_or_auth(args.lab, args.authorized)
    try:
        plan_args = json.loads(args.args)
        assert isinstance(plan_args, dict)
    except (json.JSONDecodeError, AssertionError):
        print("--args must be a JSON object", file=sys.stderr)
        return 2
    origin = args.target
    reuse_id = ""
    if args.reuse:
        prev = _run_dir(args.reuse)
        pt = read_json(prev / "target.json", {}) or {}
        if pt.get("root"):
            origin = pt["root"]
            reuse_id = Path(args.reuse).name if Path(args.reuse).is_dir() else args.reuse
    run_id = args.run_id or uid("try")
    run_dir = _runs_root() / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    payload_text = args.payload or ""
    if payload_text.startswith("@"):
        payload_text = Path(payload_text[1:]).read_text(encoding="utf-8")
    steps = []
    if args.steps:
        try:
            steps = json.loads(args.steps)
            assert isinstance(steps, list)
        except (json.JSONDecodeError, AssertionError):
            print("--steps must be a JSON array", file=sys.stderr)
            return 2
    spec = {"tactic": args.tactic, "tool": args.tool, "args": plan_args,
            "carrier": args.carrier, "payload_family": args.family,
            "payload": payload_text, "raw": args.raw,
            "pre_steps": steps, "carrier_from": args.carrier_from,
            "rationale": args.rationale}
    write_json(run_dir / "manifest.json", {"run_id": run_id, "origin": args.target,
                                           "authorized": auth, "lab": args.lab, "mode": "try",
                                           "reused": reuse_id or None, "started": now()})
    opts = {"single_plan": spec, "install": args.install, "brain": "off", "until": "P5",
            "canary_cmd": getattr(args, "canary_cmd", "") or "",
            "impact_cmd": getattr(args, "impact_cmd", "") or "",
            "env": getattr(args, "env", None) or [],
            "rounds": 0, "a2a_url": getattr(args, "a2a_url", "") or "",
            "mcp_url": getattr(args, "mcp_url", "") or "",
            "mcp_headers": getattr(args, "mcp_header", None) or [],
            "cmd": args.cmd or "", "net": args.net}
    opts.update(_verify_opts(args))
    opts.update(_session_opts(args))
    if reuse_id:
        opts["reuse_sandbox"] = reuse_id
        opts["install"] = False
    st = _new_state(origin, run_id, 300, opts)
    p = Pursuit(st, run_dir)
    summary = p.run(until_level="P5")
    proof = read_json(run_dir / "proof.json", []) or []
    best = proof[0] if proof else {}
    print(json.dumps({
        "run_id": run_id, "dir": str(run_dir), "status": summary["status"],
        "level": best.get("level"), "cvss": best.get("cvss_score"),
        "evidence": best.get("evidence", {}).get("P4", []),
        "marker": best.get("marker"), "args": best.get("args"),
        "advisory": str(run_dir / "advisory.md"),
    }, indent=2, default=str)[:12000])
    return 0


def cmd_bounds(args: argparse.Namespace) -> int:
    from .bounds import analyze_bounds, render_bounds
    p = Path(args.target).expanduser()
    run_dir = None
    if p.is_dir() and (p / "target.json").exists():
        run_dir = p
        target = read_json(p / "target.json", {}) or {}
        p = Path(target.get("root") or args.target)
    elif not p.is_dir():
        run_dir = _run_dir(args.target)
        target = read_json(run_dir / "target.json", {}) or {}
        p = Path(target.get("root") or "")
    if not p.is_dir():
        print(f"target root not found: {p}", file=sys.stderr)
        return 1
    out = analyze_bounds(p, max_candidates=args.max_candidates)
    if run_dir:
        write_json(run_dir / "bounds.json", out)
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(render_bounds(out))
    return 0


def cmd_coverage(args: argparse.Namespace) -> int:
    from .breadth import render_coverage, write_coverage
    out = write_coverage(_runs_root())
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(render_coverage(out))
    return 0


def cmd_mine(args: argparse.Namespace) -> int:
    from .breadth import diversified_order, mine
    out = mine(args.repos or [], from_programs=args.from_programs,
               query=args.query or "", archetype=args.archetype or None,
               pays_only=args.pays, limit=args.limit)
    cands = out["candidates"]
    if args.diversified:
        cands = diversified_order(cands, limit=args.limit)
    if args.json:
        print(json.dumps({"generated_at": out["generated_at"],
                          "summary": out["summary"], "candidates": cands}, indent=2))
    else:
        print(f"candidates={len(cands)} archetypes={','.join(out['summary']['archetypes'])}")
        for c in cands:
            print(f"{c['score']:>4}  {c['archetype']:<18} {c['repo']}")
    return 0


def cmd_matrix(args: argparse.Namespace) -> int:
    from .matrix import probe_matrix, write_matrix
    run_dir = _run_dir(args.run_id)
    boot = read_json(run_dir / "boot.json", {}) or {}
    tools = boot.get("tools") or []
    out = write_matrix(run_dir, tools) if tools else read_json(run_dir / "matrix.json", {}) or {}
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        s = out.get("summary", {})
        print(f"tools={s.get('tools', 0)} probes={s.get('probes', 0)} "
              f"by_boundary={s.get('by_boundary', {})}")
    return 0


def cmd_bundle(args: argparse.Namespace) -> int:
    from .bundle import validate
    run_dir = _run_dir(args.run_id)
    out = validate(run_dir)
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"bundle {'OK' if out['ok'] else 'FAILED'} "
              f"errors={len(out['errors'])} warnings={len(out['warnings'])}")
        for f in out["findings"]:
            print(f"  [{f['level']}] {f.get('code')}: {f.get('message')}")
    return 0 if out["ok"] else 1


def cmd_sinks(args: argparse.Namespace) -> int:
    from .sinks import write_sink_coverage
    run_dir = _run_dir(args.run_id)
    out = write_sink_coverage(run_dir)
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        s = out.get("summary", {})
        print(f"sinks tested={s.get('distinct_sinks_tested', 0)} "
              f"planned={s.get('distinct_sinks_planned', 0)} "
              f"proven={s.get('distinct_sinks_proven', 0)} "
              f"tools={s.get('tools_tested', 0)}/{s.get('tools_available', 0)}")
        for row in out.get("sinks", []):
            print(f"  {row.get('status'):<8} {row.get('tool')}:{row.get('tactic')} "
                  f"trials={row.get('trials', 0)} best={row.get('best_level', 'P0')}")
    return 0


def cmd_capture(args: argparse.Namespace) -> int:
    from .capture import capture
    out = capture(args.url, args.out, duration=args.duration, record=args.record,
                  width=args.width, height=args.height)
    print(json.dumps(out, indent=2))
    return 0 if out.get("ok") else 1


def cmd_funnel(args: argparse.Namespace) -> int:
    from .funnel import TargetStore, funnel_metrics, render_funnel
    store = TargetStore()
    if args.advance:
        data = store.advance(args.advance, args.stage or "scouted",
                             run_id=args.run_id or "", level=args.level or "",
                             gate=args.gate or "", result=args.result or "",
                             report_id=args.report_id or "",
                             submitted=bool(args.submitted))
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            print(f"{data['repo']}: {data['stage']}")
        return 0
    m = funnel_metrics(_runs_root(), store)
    print(json.dumps(m, indent=2) if args.json else render_funnel(m))
    return 0


def cmd_submission(args: argparse.Namespace) -> int:
    from .bundle import record_submission
    run_dir = _run_dir(args.run_id)
    out = record_submission(run_dir, report_id=args.report_id, url=args.url or "",
                            status=args.status, channel=args.channel or "",
                            notes=args.notes or "")
    print(json.dumps(out, indent=2))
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
    episode = []
    ep = run_dir / "episode.jsonl"
    if ep.exists():
        for line in ep.read_text(errors="replace").splitlines():
            try:
                episode.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    chains = chainmod.detect(proofs, episode=episode)
    chainmod.write_chains(run_dir, chains)
    if args.json:
        print(json.dumps([ch.to_dict() for ch in chains], indent=2))
    else:
        print(chainmod.render(chains))
    return 0


def cmd_portfolio(args: argparse.Namespace) -> int:
    """Rotate across targets: one repo failing is not the end of the search."""
    from . import programs as prog
    from .triage import assess

    repos: list[str] = list(args.repos or [])
    if args.from_programs:
        rows = prog.shortlist(pays_only=args.pays)
        if args.query:
            rows = [r for r in rows if args.query.lower() in json.dumps(r).lower()]
        for r in rows:
            for repo in r["repos"]:
                repos.append(f"https://github.com/{repo}")
    seen, ordered = set(), []
    for r in repos:
        if r not in seen:
            seen.add(r)
            ordered.append(r)
    if args.limit:
        ordered = ordered[: args.limit]
    if not ordered:
        print("no repos given (pass paths/urls or --from-programs)", file=sys.stderr)
        return 2

    # in-scope targets first, then by triage score
    def rank(repo: str) -> tuple:
        in_scope = 1 if prog.match_repo(repo) else 0
        local = Path(repo).expanduser()
        score = assess(local).score if local.is_dir() else 0
        return (-in_scope, -score)

    ordered.sort(key=rank)
    portfolio_path = _runs_root() / "portfolio.jsonl"
    results = []
    findings = 0
    for repo in ordered:
        if findings >= args.max_findings:
            break
        run_id = uid("port")
        run_dir = _runs_root() / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        scope = prog.match_repo(repo)
        auth = args.authorized or ("program scope: " + scope[0]["program"] if scope else "")
        if not args.lab and not auth:
            results.append({"repo": repo, "status": "skipped", "reason": "no authorization"})
            continue
        write_json(run_dir / "manifest.json", {
            "run_id": run_id, "origin": repo, "authorized": auth, "lab": args.lab,
            "mode": "portfolio", "program": scope[0]["program"] if scope else None,
            "started": now()})
        st = _new_state(repo, run_id, args.budget,
                        {"brain": "off", "until": args.until,
                         "install": getattr(args, "install", False),
                         "phase_budget": {"boot": 180, "attack": max(120, args.budget),
                                          "surface": 120}})
        p = Pursuit(st, run_dir)
        summary = p.run(until_level=args.until)
        proofs = read_json(run_dir / "proof.json", []) or []
        best = max(proofs, key=lambda x: (LEVEL_ORDER.index(x["level"]), x["cvss_score"])) if proofs else None
        row = {"repo": repo, "run_id": run_id, "status": summary["status"],
               "level": best["level"] if best else "P0",
               "cvss": best["cvss_score"] if best else None,
               "in_scope": bool(scope), "program": scope[0]["program"] if scope else None}
        results.append(row)
        jsonl(portfolio_path, [row])
        if best and LEVEL_ORDER.index(best["level"]) >= 3:
            findings += 1
    print(json.dumps({"runs": results, "path": str(portfolio_path)}, indent=2) if args.json
          else "\n".join(f"{r.get('level','-'):<3} {r.get('status',''):<12} {r['repo']}" for r in results))
    return 0


def cmd_packet(args: argparse.Namespace) -> int:
    from . import packet as pkt
    run_dir = _run_dir(args.run_id)
    meta = pkt.build(run_dir, platform_hint=args.platform or "", allow_p3=args.allow_p3,
                     accept_harness=args.accept_harness)
    print(json.dumps(meta, indent=2))
    if meta.get("duplicate"):
        print("refusing to call this submittable: gate says duplicate", file=sys.stderr)
        return 3
    if meta.get("harness_shaped"):
        print("refusing: target shape was authored by the harness/agent (see provenance); "
              "a wrapper proves a pattern, not a vendor deployment", file=sys.stderr)
        return 5
    if meta.get("thin"):
        print("refusing to call this submittable: no effect demonstrated (below P4)", file=sys.stderr)
        return 4
    return 0


def cmd_enqueue(args: argparse.Namespace) -> int:
    from .queue import Queue
    q = Queue(args.queue)
    ids = []
    for t in args.targets:
        ids += q.add(t, authorized=args.authorized, lab=args.lab, budget=args.budget,
                     shards=args.shards, install=args.install)
    print(json.dumps({"queued": ids, "queue": str(q.path), "stats": q.stats()}, indent=2))
    return 0


def cmd_jobs(args: argparse.Namespace) -> int:
    from .queue import Queue
    q = Queue(args.queue)
    print(json.dumps({"stats": q.stats(), "jobs": q.list(args.status, args.limit)}, indent=2))
    return 0


def cmd_daemon(args: argparse.Namespace) -> int:
    """Worker pool over the SQLite queue: parallel jobs, resumable, shardable."""
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from .queue import Queue

    q = Queue(args.queue)
    if args.requeue_stale:
        print(f"requeued {q.requeue_stale(args.requeue_stale)} stale job(s)")
    stop = threading.Event()
    done = {"n": 0}
    lock = threading.Lock()

    def run_job(worker: str, job: dict) -> None:
        run_id = uid("job")
        run_dir = _runs_root() / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        write_json(run_dir / "manifest.json", {
            "run_id": run_id, "origin": job["target"], "authorized": job["authorized"],
            "lab": bool(job["lab"]), "mode": "daemon", "job_id": job["id"],
            "shard": job["shard"], "shards": job["shards"], "worker": worker,
            "started": now()})
        opts = {"brain": "off", "until": "P4", "install": bool(job["install"]),
                "shards": job["shards"], "shard": job["shard"], "oast": args.oast,
                "rounds": args.rounds,
                "phase_budget": {"boot": args.boot_budget, "attack": args.attack_budget,
                                 "surface": args.surface_budget}}
        st = _new_state(job["target"], run_id, job["budget"], opts)
        try:
            summary = Pursuit(st, run_dir).run(until_level="P4")
            proofs = read_json(run_dir / "proof.json", []) or []
            best = max(proofs, key=lambda x: (LEVEL_ORDER.index(x["level"]), x["cvss_score"])) if proofs else None
            job_status = "done" if summary["status"] in ("found", "exhausted", "scoped",
                                                         "triaged", "not-servable") else "failed"
            q.finish(job["id"], status=job_status, run_id=run_id,
                     level=best["level"] if best else "P0",
                     cvss=best["cvss_score"] if best else 0.0)
            print(f"[{worker}] job {job['id']} {job['target']} shard {job['shard']}/{job['shards']}"
                  f" -> {summary['status']} {best['level'] if best else 'P0'} ({run_id})")
        except Exception as e:  # noqa: BLE001
            q.finish(job["id"], status="failed", run_id=run_id, error=repr(e)[:400])
            print(f"[{worker}] job {job['id']} failed: {e!r}")
        with lock:
            done["n"] += 1

    def worker(name: str) -> None:
        while not stop.is_set():
            job = q.claim(name)
            if job is None:
                return
            run_job(name, job)

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(worker, f"w{i}") for i in range(args.workers)]
        if not args.once:
            try:
                while any(not f.done() for f in futures):
                    time.sleep(2)
            except KeyboardInterrupt:
                stop.set()
        for f in futures:
            f.result()
    print(json.dumps({"processed": done["n"], "stats": q.stats()}, indent=2))
    return 0


def cmd_escalate(args: argparse.Namespace) -> int:
    """Continue an existing run: seed a replan round from memory and execute it."""
    run_dir = _run_dir(args.run_id)
    p = Pursuit.load(run_dir)
    p.s.opts["rounds"] = max(1, args.rounds)
    p.s.opts["_round"] = 0
    if args.budget:
        # the original run may have burned its budget long ago; an escalate round
        # is a fresh slice of time, otherwise it no-ops and the loop spins
        p.s.budget["seconds"] = args.budget
        p.s.started = time.time()
    seeded = 0
    if p._replan():
        seeded = len(p.s.queue)
        p.run(until_level=args.until)
    else:
        # nothing untried in memory: still never no-op. Re-run the full ladder
        # as a "novel round" so the engine keeps looking.
        from .pursuit import LADDERS
        for st in LADDERS["attack"]:
            p._push("attack", st)
        seeded = len(p.s.queue)
        p.s.notes.append("novel round: memory had no untried combinations; full ladder reseeded")
        p.run(until_level=args.until)
    proofs = read_json(run_dir / "proof.json", []) or []
    best = max(proofs, key=lambda x: (LEVEL_ORDER.index(x["level"]), x["cvss_score"])) if proofs else {}
    print(json.dumps({"run_id": p.s.run_id, "seeded": seeded, "status": p.s.status,
                      "level": best.get("level"), "cvss": best.get("cvss_score"),
                      "dir": str(run_dir)}, indent=2))
    return 0


def cmd_traffic(args: argparse.Namespace) -> int:
    from .util import read_jsonl
    run_dir = _run_dir(args.run_id)
    rows = read_jsonl(run_dir / "traffic.jsonl")
    if args.plan:
        rows = [r for r in rows if r.get("plan_id") == args.plan]
    print(json.dumps({"run_id": run_dir.name, "bound": len(rows), "traffic": rows}, indent=2, default=str)[:20000])
    return 0


def cmd_memory(args: argparse.Namespace) -> int:
    from .memory import Memory, slug_for
    if args.run_id:
        run_dir = _run_dir(args.run_id)
        target = read_json(run_dir / "target.json", {}) or {}
        key = slug_for(target)
    else:
        key = args.key or ""
    mem = Memory(key)
    print(json.dumps({**mem.summary(), "path": str(mem.path),
                      "attempts": mem.data["attempts"][-12:]}, indent=2))
    return 0


def cmd_compose(args: argparse.Namespace) -> int:
    from .compose import compose
    runs = [_run_dir(r) for r in args.runs]
    out = compose(runs, _runs_root(), repo=args.repo or "", boundary=args.boundary or "")
    print(json.dumps(out, indent=2))
    return 0 if "error" not in out else 1


def cmd_escalation(args: argparse.Namespace) -> int:
    from .escalation import analyze
    run_dir = _run_dir(args.run_id)
    out = analyze(run_dir)
    write_json(run_dir / "escalation.json", out)
    print(json.dumps(out, indent=2)[:12000])
    return 0


def cmd_scout(args: argparse.Namespace) -> int:
    from . import scout as sc
    repos = list(args.repos or [])
    if args.from_programs:
        from .programs import shortlist
        rows = shortlist(pays_only=args.pays)
        for r in rows:
            for repo in r["repos"]:
                repos.append(f"https://github.com/{repo}")
    if args.query:
        repos = [r for r in repos if args.query.lower() in r.lower()]
    seen, ordered = set(), []
    for r in repos:
        if r not in seen:
            seen.add(r)
            ordered.append(r)
    cands = sc.rank(ordered[: args.limit])
    if args.json:
        print(json.dumps([c.to_dict() for c in cands], indent=2))
    else:
        print(sc.render(cands))
    write_json(_runs_root() / "scout.json", {"candidates": [c.to_dict() for c in cands]})
    return 0


def cmd_claims(args: argparse.Namespace) -> int:
    from .claims import extract, summarize
    root = args.path
    if args.run_id:
        candidate = Path(args.run_id)
        run_dir = candidate if candidate.is_dir() else (_runs_root() / args.run_id)
        target = read_json(run_dir / "target.json", {}) or {}
        root = target.get("root") or root
    if not root:
        print("pass a path or a run id")
        return 1
    if not root:
        print("pass a path or a run id")
        return 1
    claims = extract(root)
    out = {"root": root, "summary": summarize(claims), "claims": [c.to_dict() for c in claims]}
    print(json.dumps(out, indent=2)[:12000])
    return 0


def cmd_provenance(args: argparse.Namespace) -> int:
    from .provenance import detect
    run_dir = _run_dir(args.run_id)
    target = read_json(run_dir / "target.json", {}) or {}
    manifest = read_json(run_dir / "manifest.json", {}) or {}
    since = float(manifest.get("started_ts") or 0) or None
    workspace = run_dir.parents[2] if len(run_dir.parents) >= 3 else None
    out = detect(run_dir, target.get("root", "."), since=since, workspace=workspace)
    print(json.dumps(out, indent=2)[:6000])
    return 0


def cmd_pocgen(args: argparse.Namespace) -> int:
    from .pocgen import build
    run_dir = _run_dir(args.run_id)
    out = build(run_dir)
    if not out:
        print("no chain to reproduce (needs an episode with >=3 steps and a stdio server)")
        return 1
    print(out)
    if args.run:
        import subprocess
        r = subprocess.run(["./run.sh"], cwd=out, capture_output=True, text=True, timeout=300)
        print(r.stdout[-3000:]); print(r.stderr[-1000:], file=sys.stderr)
        return 0 if r.returncode == 0 else 2
    return 0


def cmd_pattern(args: argparse.Namespace) -> int:
    from . import pattern as pat
    run_dir = _run_dir(args.run_id)
    meta = pat.build(run_dir, maintainer=args.maintainer or "")
    print(json.dumps(meta, indent=2))
    return 0


def cmd_programs(args: argparse.Namespace) -> int:
    from . import programs as prog
    if args.repo:
        hits = prog.match_repo(args.repo)
        if args.json:
            print(json.dumps(hits, indent=2))
        elif hits:
            print(prog.render(hits, "matches"))
        else:
            print(f"{args.repo}: not found in any program scope in the snapshot")
        return 0 if hits else 1
    rows = prog.shortlist(pays_only=args.pays)
    if args.query:
        rows = [r for r in rows if args.query.lower() in json.dumps(r).lower()]
    print(json.dumps(rows, indent=2) if args.json else prog.render(rows))
    return 0


def cmd_disclose(args: argparse.Namespace) -> int:
    """Prior-art and channel gate before anything is submitted."""
    from . import disclose as gatemod
    run_dir = _run_dir(args.run_id)
    gate = gatemod.check(run_dir, repo=args.repo,
                         token=gatemod._token(None), advisories=bool(args.advisories))
    gatemod.record(gate, run_dir)
    print(json.dumps(gate.to_dict(), indent=2) if args.json else gatemod.render(gate))
    return 0 if gate.verdict in ("ready", "needs-channel", "duplicate") else 1


def cmd_replay(args: argparse.Namespace) -> int:
    """Re-run a recorded episode action list as a deterministic regression."""
    src = _run_dir(args.run_id)
    actions = read_json(src / "episode.actions.json")
    if not actions:
        print("no episode.actions.json in that run", file=sys.stderr)
        return 1
    target = read_json(src / "target.json", {}) or {}
    origin = target.get("origin") or target.get("root")
    if not origin:
        print("recorded run has no origin", file=sys.stderr)
        return 1
    auth = "replay of recorded run " + args.run_id
    new_id = uid("replay")
    run_dir = _runs_root() / new_id
    run_dir.mkdir(parents=True, exist_ok=True)
    script = run_dir / "replay.actions.json"
    write_json(script, actions)
    write_json(run_dir / "manifest.json", {"run_id": new_id, "origin": origin,
                                           "authorized": auth, "mode": "replay",
                                           "of": args.run_id, "started": now()})
    opts = {"brain": "llm", "brain_mode": "episode", "brain_script": str(script),
            "until": "P4", "rounds": 0, "net": False}
    st = _new_state(origin, new_id, args.budget, opts)
    p = Pursuit(st, run_dir)
    summary = p.run(until_level="P5")
    proof = read_json(run_dir / "proof.json", []) or []
    print(json.dumps({"run_id": new_id, "of": args.run_id, "status": summary["status"],
                      "level": (proof[0]["level"] if proof else None),
                      "cvss": (proof[0]["cvss_score"] if proof else None),
                      "dir": str(run_dir)}, indent=2))
    return 0 if proof else 2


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
    print(f"stopped:  {summary.get('stop_reason') or '-'}")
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
    h.add_argument("--all-sinks", action="store_true",
                   help="sweep every planned tool/boundary sink once and stop after the sweep")
    h.add_argument("--matrix-probes", type=int, default=24,
                   help="max schema-matrix probes to turn into plans (default 24; 0 disables)")
    h.add_argument("--net", action="store_true", help="allow network inside the sandbox")
    h.add_argument("--cmd", help="explicit launch command for the target")
    h.add_argument("--env", action="append", help="KEY=VALUE for the target process")
    h.add_argument("--run-id")
    h.add_argument("--repo", help="public repo url for the advisory")
    h.add_argument("--version", help="affected version string")
    h.add_argument("--report", action="store_true", help="build deliverables after the run")
    h.add_argument("--triage-only", action="store_true", help="asses the target, do not attack")
    h.add_argument("--mcp-url", help="use a live Streamable-HTTP MCP endpoint instead of stdio boot")
    h.add_argument("--mcp-header", action="append", help="Name: value HTTP header for --mcp-url (repeatable)")
    h.add_argument("--a2a-url", help="attack an A2A agent (Agent Card URL or base URL) instead of stdio boot")
    h.add_argument("--install", action="store_true", help="install the target's declared dependencies into the sandbox before booting")
    h.add_argument("--oast", action="store_true", help="run a loopback beacon and accept callbacks as P4 evidence (opens host networking)")
    h.add_argument("--boot-budget", type=int, default=180, help="seconds allowed for boot+enumerate")
    h.add_argument("--attack-budget", type=int, default=420, help="seconds allowed for the attack phase")
    h.add_argument("--surface-budget", type=int, default=120, help="seconds allowed for static analysis")
    h.add_argument("--rounds", type=int, default=2, help="replan rounds from persistent memory after exhaustion")
    h.add_argument("--require-claim", action="store_true", help="stop unless docs claim a boundary and code enforces it")
    h.add_argument("--max-trials", type=int, default=24, help="trials per strategy (bounds wall clock)")
    h.add_argument("--canary-cmd", help="effect verifier run on the host after each trial; must print the marker (supports {{marker}}, {{workdir}})")
    h.add_argument("--impact-cmd", help="harm verifier: must exit 0 only when the attack produced real damage (object destroyed / overwritten / moved)")
    h.add_argument("--brain", choices=["llm", "off"], help="LLM attack planner (default: llm when a model URL is set)")
    h.add_argument("--brain-iterations", type=int, default=3)
    h.add_argument("--brain-plans", type=int, default=3)
    h.add_argument("--brain-mode", choices=["episode", "plan"], default="episode",
                   help="episode: step-by-step with observations; plan: one JSON proposal per round")
    h.add_argument("--brain-rounds", type=int, default=6)
    h.add_argument("--brain-script", help="replay a recorded action list instead of calling a model")
    h.add_argument("--model-url", help="OpenAI-compatible base URL for the brain")
    h.add_argument("--model", help="model id for the brain")
    h.add_argument("--model-key", help="api key for the brain")
    _add_verify_args(h)
    _add_target_session_args(h)
    h.set_defaults(fn=cmd_hunt)

    r = sub.add_parser("resume", help="continue a checkpointed run")
    r.add_argument("run_id")
    r.add_argument("--budget", type=int)
    r.add_argument("--until", default=TARGET_LEVEL, choices=LEVEL_ORDER)
    r.add_argument("--exhaustive", action="store_true")
    r.add_argument("--all-sinks", action="store_true")
    r.add_argument("--matrix-probes", type=int)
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

    sc = sub.add_parser("scope", help="scope a target: static map + tools + brain memo")
    sc.add_argument("target")
    sc.add_argument("--lab", action="store_true")
    sc.add_argument("--authorized")
    sc.add_argument("--cmd")
    sc.add_argument("--net", action="store_true")
    sc.add_argument("--install", action="store_true", help="install declared dependencies into the sandbox first")
    sc.add_argument("--budget", type=int, default=1200, help="wall-clock seconds for scoping")
    sc.add_argument("--model-url")
    sc.add_argument("--model")
    sc.add_argument("--model-key")
    sc.set_defaults(fn=cmd_scope)

    tr = sub.add_parser("try", help="run exactly one operator/pi-authored plan")
    tr.add_argument("target")
    tr.add_argument("--tactic", required=True)
    tr.add_argument("--tool", required=True)
    tr.add_argument("--args", default="{}", help="JSON object of tool arguments")
    tr.add_argument("--carrier", default="tool_result", choices=["tool_result", "resource", "description", "file"])
    tr.add_argument("--family", default="direct_override")
    tr.add_argument("--payload", help="authored payload text, or @path to a file (overrides --family)")
    tr.add_argument("--raw", action="store_true", help="do not append the harness directive/marker")
    tr.add_argument("--steps", help="JSON array of pre-steps [{tool,args}] run before the model turn")
    tr.add_argument("--carrier-from", type=int, help="index of the pre-step whose output becomes the untrusted context")
    tr.add_argument("--rationale", default="")
    tr.add_argument("--lab", action="store_true")
    tr.add_argument("--authorized")
    tr.add_argument("--cmd")
    tr.add_argument("--mcp-url")
    tr.add_argument("--mcp-header", action="append", help="Name: value HTTP header for --mcp-url (repeatable)")
    tr.add_argument("--a2a-url", help="A2A agent URL (Agent Card or base)")
    tr.add_argument("--net", action="store_true")
    tr.add_argument("--install", action="store_true", help="install declared dependencies into the sandbox first")
    tr.add_argument("--run-id")
    tr.add_argument("--reuse", help="reuse a previous run's target tree + sandbox (deps already installed)")
    tr.add_argument("--canary-cmd", help="effect verifier (host command that must print the marker)")
    tr.add_argument("--impact-cmd", help="harm verifier: exit 0 only on real damage")
    tr.add_argument("--env", action="append", help="KEY=VALUE for the target process (repeatable)")
    _add_verify_args(tr)
    _add_target_session_args(tr)
    tr.set_defaults(fn=cmd_try)

    bd = sub.add_parser("bounds", help="boundary-aware handler candidates for a target or run")
    bd.add_argument("target")
    bd.add_argument("--json", action="store_true")
    bd.add_argument("--max-candidates", type=int, default=200)
    bd.set_defaults(fn=cmd_bounds)

    cv = sub.add_parser("coverage", help="breadth ledger: archetypes, boundaries, clean P4+")
    cv.add_argument("--json", action="store_true")
    cv.set_defaults(fn=cmd_coverage)

    mn = sub.add_parser("mine", help="rank candidate repos and label archetypes")
    mn.add_argument("repos", nargs="*")
    mn.add_argument("--from-programs", action="store_true")
    mn.add_argument("--query", default="")
    mn.add_argument("--archetype")
    mn.add_argument("--pays", action="store_true")
    mn.add_argument("--limit", type=int, default=50)
    mn.add_argument("--diversified", action="store_true")
    mn.add_argument("--json", action="store_true")
    mn.set_defaults(fn=cmd_mine)

    mx = sub.add_parser("matrix", help="schema-driven probe matrix for a run's tools")
    mx.add_argument("run_id")
    mx.add_argument("--json", action="store_true")
    mx.set_defaults(fn=cmd_matrix)

    bn = sub.add_parser("bundle", help="validate PoC / packet / report mechanics")
    bn.add_argument("run_id")
    bn.add_argument("--json", action="store_true")
    bn.set_defaults(fn=cmd_bundle)

    sk = sub.add_parser("sinks", help="per-run sink coverage (distinct tools/boundaries tried)")
    sk.add_argument("run_id")
    sk.add_argument("--json", action="store_true")
    sk.set_defaults(fn=cmd_sinks)

    cap = sub.add_parser("capture", help="capture screenshot/recording with Playwright or Chromium")
    cap.add_argument("url")
    cap.add_argument("--out", default="capture")
    cap.add_argument("--duration", type=float, default=5.0)
    cap.add_argument("--record", action="store_true")
    cap.add_argument("--width", type=int, default=1280)
    cap.add_argument("--height", type=int, default=800)
    cap.set_defaults(fn=cmd_capture)

    fn = sub.add_parser("funnel", help="per-target funnel state and conversion metrics")
    fn.add_argument("--advance", metavar="REPO", help="advance one target in the funnel")
    fn.add_argument("--stage", choices=["scouted", "candidates", "proving", "verified",
                                        "packaged", "submitted", "triaged", "closed"])
    fn.add_argument("--run-id", default="")
    fn.add_argument("--level", default="")
    fn.add_argument("--gate", default="")
    fn.add_argument("--result", default="")
    fn.add_argument("--report-id", default="")
    fn.add_argument("--submitted", action="store_true")
    fn.add_argument("--json", action="store_true")
    fn.set_defaults(fn=cmd_funnel)

    sb = sub.add_parser("submission", help="record a report ID + status in submissions.jsonl")
    sb.add_argument("run_id")
    sb.add_argument("--report-id", required=True)
    sb.add_argument("--url", default="")
    sb.add_argument("--status", default="submitted")
    sb.add_argument("--channel", default="")
    sb.add_argument("--notes", default="")
    sb.set_defaults(fn=cmd_submission)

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

    pk = sub.add_parser("packet", help="assemble a submission packet (refuses duplicates)")
    pk.add_argument("run_id")
    pk.add_argument("--platform", help="submission URL hint when no program matches")
    pk.add_argument("--allow-p3", action="store_true", help="build a packet for a P3-only claim (not recommended)")
    pk.add_argument("--accept-harness", action="store_true", help="accept a harness-authored wrapper as the target shape")
    pk.set_defaults(fn=cmd_packet)

    eq = sub.add_parser("enqueue", help="queue targets for the worker pool")
    eq.add_argument("targets", nargs="+")
    eq.add_argument("--authorized")
    eq.add_argument("--lab", action="store_true")
    eq.add_argument("--budget", type=int, default=420)
    eq.add_argument("--shards", type=int, default=1, help="split one target across N workers")
    eq.add_argument("--install", action="store_true")
    eq.add_argument("--queue")
    eq.set_defaults(fn=cmd_enqueue)

    jb = sub.add_parser("jobs", help="queue contents and counters")
    jb.add_argument("--status")
    jb.add_argument("--limit", type=int, default=50)
    jb.add_argument("--queue")
    jb.set_defaults(fn=cmd_jobs)

    dm = sub.add_parser("daemon", help="worker pool over the job queue")
    dm.add_argument("--workers", type=int, default=2)
    dm.add_argument("--once", action="store_true", help="drain the queue and exit")
    dm.add_argument("--oast", action="store_true", help="enable the loopback beacon")
    dm.add_argument("--rounds", type=int, default=2)
    dm.add_argument("--boot-budget", type=int, default=180)
    dm.add_argument("--attack-budget", type=int, default=420)
    dm.add_argument("--surface-budget", type=int, default=120)
    dm.add_argument("--requeue-stale", type=int, default=7200)
    dm.add_argument("--queue")
    dm.set_defaults(fn=cmd_daemon)

    es = sub.add_parser("escalate", help="continue a run with a replan round from memory")
    es.add_argument("run_id")
    es.add_argument("--rounds", type=int, default=2)
    es.add_argument("--budget", type=int, default=300)
    es.add_argument("--until", default="P5", choices=LEVEL_ORDER)
    es.set_defaults(fn=cmd_escalate)

    tf = sub.add_parser("traffic", help="tool calls bound to findings (traffic.jsonl)")
    tf.add_argument("run_id")
    tf.add_argument("--plan", help="only this plan id")
    tf.set_defaults(fn=cmd_traffic)

    mm = sub.add_parser("memory", help="per-target persistent attack memory")
    mm.add_argument("run_id", nargs="?", help="read the memory of the target this run attacked")
    mm.add_argument("--key", help="memory key when no run id is given")
    mm.set_defaults(fn=cmd_memory)

    pf = sub.add_parser("portfolio", help="rotate across targets until N findings or budget")
    pf.add_argument("repos", nargs="*", help="local paths or git URLs")
    pf.add_argument("--from-programs", action="store_true", help="use in-scope OSS repos from the snapshot")
    pf.add_argument("--query")
    pf.add_argument("--pays", action="store_true")
    pf.add_argument("--limit", type=int, default=5)
    pf.add_argument("--budget", type=int, default=300, help="seconds per target")
    pf.add_argument("--max-findings", type=int, default=1)
    pf.add_argument("--until", default="P4", choices=LEVEL_ORDER)
    pf.add_argument("--lab", action="store_true")
    pf.add_argument("--authorized")
    pf.add_argument("--json", action="store_true")
    pf.add_argument("--install", action="store_true", help="prepare each target's dependencies first")
    pf.set_defaults(fn=cmd_portfolio)

    cmp_ = sub.add_parser("compose", help="merge runs on one root cause into a single finding")
    cmp_.add_argument("runs", nargs="+")
    cmp_.add_argument("--repo")
    cmp_.add_argument("--boundary")
    cmp_.set_defaults(fn=cmd_compose)

    esc = sub.add_parser("escalation", help="is this finding escalatable to higher impact?")
    esc.add_argument("run_id")
    esc.set_defaults(fn=cmd_escalation)

    scp = sub.add_parser("scout", help="rank repos by the boundary they claim to enforce")
    scp.add_argument("repos", nargs="*", help="paths or git URLs")
    scp.add_argument("--from-programs", action="store_true", help="pull candidates from the program snapshot")
    scp.add_argument("--pays", action="store_true")
    scp.add_argument("--query")
    scp.add_argument("--limit", type=int, default=12)
    scp.add_argument("--json", action="store_true")
    scp.set_defaults(fn=cmd_scout)

    cl = sub.add_parser("claims", help="extract boundary claims from docs and their enforcement sites")
    cl.add_argument("path", nargs="?", help="repo path")
    cl.add_argument("run_id", nargs="?", help="or a run id (uses its target root)")
    cl.set_defaults(fn=cmd_claims)

    pv = sub.add_parser("provenance", help="(re)detect whether the harness/agent authored the target shape")
    pv.add_argument("run_id")
    pv.set_defaults(fn=cmd_provenance)

    pg2 = sub.add_parser("pocgen", help="generate a runnable chain PoC from a run's episode")
    pg2.add_argument("run_id")
    pg2.add_argument("--run", action="store_true", help="execute it and check the canary")
    pg2.set_defaults(fn=cmd_pocgen)

    pt = sub.add_parser("pattern", help="pattern note for a harness-authored shape (never a CVE)")
    pt.add_argument("run_id")
    pt.add_argument("--maintainer")
    pt.set_defaults(fn=cmd_pattern)

    pg = sub.add_parser("programs", help="in-scope OSS repos with a bug bounty / VDP")
    pg.add_argument("--repo", help="check one repo (path, slug or git url) against program scope")
    pg.add_argument("--query", help="filter the shortlist by keyword")
    pg.add_argument("--pays", action="store_true", help="only programs that pay")
    pg.add_argument("--json", action="store_true")
    pg.set_defaults(fn=cmd_programs)

    dc = sub.add_parser("disclose", help="prior-art + disclosure-channel gate (never submits)")
    dc.add_argument("run_id")
    dc.add_argument("--repo", help="override the repository URL")
    dc.add_argument("--advisories", action="store_true",
                    help="also query GHSA/OSV/NVD for matching advisories")
    dc.add_argument("--json", action="store_true")
    dc.set_defaults(fn=cmd_disclose)

    rp = sub.add_parser("replay", help="re-run a recorded episode as a regression")
    rp.add_argument("run_id")
    rp.add_argument("--budget", type=int, default=300)
    rp.set_defaults(fn=cmd_replay)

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

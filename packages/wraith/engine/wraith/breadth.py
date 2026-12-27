"""Breadth accounting: target archetypes, coverage ledger, and target mining.

A pipeline that only measures proof levels drifts toward the easiest target
archetype and vulnerability class.  This module makes breadth explicit:

* ``ARCHETYPES`` lists the AI/agent target families we intend to cover.
* ``mine`` ranks candidate repositories and labels their archetype.
* ``coverage`` scans run directories and reports which archetypes, boundary
  classes, and tactics were actually attempted / proven clean.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import programs as prog
from .prove import LEVEL_ORDER
from .util import now, read_json, read_jsonl, write_json

ARCHETYPES: list[dict] = [
    {"id": "mcp-server", "label": "MCP server", "keywords": [
        "mcp", "modelcontextprotocol", "model-context-protocol", "fastmcp", "server.tool",
        "@mcp.tool", "mcp.server", "tools/list"], "weight": 12},
    {"id": "mcp-gateway", "label": "MCP gateway / proxy / registry", "keywords": [
        "mcp-gateway", "mcp-proxy", "mcp proxy", "mcpo", "tool router", "mcp registry",
        "registry", "gateway", "upstream mcp", "aggregator"], "weight": 14},
    {"id": "agent-framework", "label": "Agent framework / SDK", "keywords": [
        "langchain", "langgraph", "llamaindex", "crewai", "autogen", "openai-agents",
        "agents sdk", "pydanticai", "mastra", "semantic-kernel", "smolagents",
        "agent framework", "agent sdk", "tool calling"], "weight": 13},
    {"id": "coding-agent", "label": "Coding agent / CI action", "keywords": [
        "coding agent", "codex", "claude-code", "gemini-cli", "openhands", "cline",
        "goose", "aider", "swe-agent", "code-action", "pull request", "review bot"],
     "weight": 13},
    {"id": "browser-agent", "label": "Browser / computer-use agent", "keywords": [
        "browser", "playwright", "stagehand", "browser-use", "computer-use",
        "computer use", "desktop", "agent-browser", "web agent"], "weight": 14},
    {"id": "workflow-platform", "label": "Workflow / low-code AI platform", "keywords": [
        "n8n", "dify", "langflow", "flowise", "zapier", "workflow", "automation",
        "low-code", "node-red"], "weight": 12},
    {"id": "memory-rag", "label": "Memory / RAG / vector system", "keywords": [
        "rag", "retrieval", "vector", "embedding", "knowledge base", "memory",
        "vectorstore", "pinecone", "chroma", "weaviate", "qdrant"], "weight": 12},
    {"id": "enterprise-agent", "label": "Enterprise / SaaS assistant", "keywords": [
        "slack", "teams", "salesforce", "jira", "zendesk", "servicenow", "crm",
        "support bot", "ticket", "helpdesk", "copilot"], "weight": 11},
    {"id": "cloud-infra-agent", "label": "Cloud / infra agent", "keywords": [
        "kubernetes", "k8s", "terraform", "docker", "aws", "gcp", "azure",
        "cloud", "infrastructure", "helm", "kubectl"], "weight": 12},
    {"id": "a2a-multi-agent", "label": "A2A / multi-agent system", "keywords": [
        "a2a", "agent2agent", "agent-to-agent", "agent card", ".well-known/agent",
        "multi-agent", "orchestrator", "delegation", "swarm"], "weight": 15},
    {"id": "observability-eval", "label": "Observability / eval platform", "keywords": [
        "langfuse", "phoenix", "promptfoo", "braintrust", "observability", "tracing",
        "evaluation", "eval", "llmops"], "weight": 10},
    {"id": "model-serving", "label": "Model serving / inference", "keywords": [
        "ollama", "vllm", "text-generation-inference", "inference server", "model server",
        "llama.cpp", "triton", "serving"], "weight": 12},
    {"id": "supply-chain", "label": "AI supply chain / plugin marketplace", "keywords": [
        "marketplace", "plugin", "extension", "registry", "installer", "package",
        "skills", "prompt library"], "weight": 12},
    {"id": "other-agent", "label": "Other AI/agent surface", "keywords": [], "weight": 5},
]

ARCHETYPE_IDS = [a["id"] for a in ARCHETYPES]
ARCHETYPE_BY_ID = {a["id"]: a for a in ARCHETYPES}

BOUNDARY_TACTICS = {
    "path_traversal": "path_traversal",
    "archive_escape": "path_traversal",
    "ssrf": "ssrf",
    "cmd_injection": "cmd_injection",
    "authz_bypass": "authz_bypass",
    "authz": "authz_bypass",
    "deser": "deserialize",
    "deserialize": "deserialize",
    "dos": "dos",
    "exec": "exec",
    "net_out": "net_out",
    "secret_read": "secret_read",
}

CLASSIC_TACTICS = {
    "path_traversal", "cmd_injection", "ssrf", "authz_bypass",
    "a2a_push_ssrf", "a2a_task_hijack", "a2a_card_spoof",
    "dos", "archive_escape",
}

DEFAULT_QUOTAS = {
    "min_archetypes": 6,
    "max_clean_runs_per_target": 8,
    "classic_ratio_target": 0.4,
}


def _read_evidence(root: Path) -> str:
    chunks = []
    for name in ("README.md", "README.rst", "SECURITY.md", "pyproject.toml", "package.json",
                 "go.mod", "Cargo.toml"):
        p = root / name
        if p.is_file():
            try:
                chunks.append(p.read_text(encoding="utf-8", errors="replace")[:8000])
            except OSError:
                continue
    return "\n".join(chunks)


def classify_target(value: str, text: str = "", tools: list[dict] | None = None) -> dict:
    """Classify a repo/target string plus optional docs/tool text into archetypes."""
    blob = f"{value or ''}\n{text or ''}".lower()
    if tools:
        blob += "\n" + " ".join(str(t.get("name", "")) + " " + str(t.get("description", ""))
                                for t in tools[:50]).lower()
    scored: list[tuple[int, str]] = []
    for a in ARCHETYPES:
        score = 0
        for kw in a["keywords"]:
            if kw and kw in blob:
                score += 3 if len(kw) > 5 else 2
        if score:
            scored.append((score, a["id"]))
    # heuristic: a server exposing MCP-style tools and no stronger archetype
    if tools and not scored:
        scored.append((2, "mcp-server"))
    if not scored:
        if "agent" in blob or "llm" in blob or "ai" in blob:
            scored.append((1, "other-agent"))
        else:
            scored.append((0, "other-agent"))
    scored.sort(key=lambda x: (-x[0], x[1]))
    matched = [aid for s, aid in scored if s > 0]
    primary = scored[0][1]
    return {"primary": primary, "matched": matched,
            "label": ARCHETYPE_BY_ID[primary]["label"],
            "signals": {aid: s for s, aid in scored if s > 0}}


def target_card(repo: str, root: str | Path | None = None,
                program_hits: list[dict] | None = None,
                tools: list[dict] | None = None) -> dict:
    text = ""
    if root:
        try:
            text = _read_evidence(Path(root))
        except OSError:
            text = ""
    cls = classify_target(repo, text, tools=tools)
    hits = program_hits or []
    pays = any(h.get("pays") for h in hits)
    in_scope = bool(hits)
    score = ARCHETYPE_BY_ID.get(cls["primary"], {}).get("weight", 5)
    score += min(20, sum(cls["signals"].values()))
    if in_scope:
        score += 10
    if pays:
        score += 10
    if tools:
        score += min(8, len(tools))
    for a in cls["matched"][:3]:
        score += 2
    return {
        "repo": repo,
        "root": str(root) if root else "",
        "archetype": cls["primary"],
        "archetype_label": cls["label"],
        "archetypes": cls["matched"] or [cls["primary"]],
        "signals": cls["signals"],
        "in_scope": in_scope,
        "pays": pays,
        "program": hits[0]["program"] if hits else None,
        "score": score,
        "tools": len(tools or []),
    }


def mine(repos: list[str] | None = None, *, from_programs: bool = False,
         query: str = "", archetype: str | None = None, pays_only: bool = False,
         limit: int = 50) -> dict:
    """Rank candidate repos and label archetypes (no network required)."""
    entries: list[tuple[str, dict | None]] = []
    if from_programs:
        for row in prog.shortlist(pays_only=pays_only):
            if query and query.lower() not in json.dumps(row).lower():
                continue
            for repo in row.get("repos") or []:
                entries.append((f"https://github.com/{repo}", None))
    for r in repos or []:
        entries.append((r, None))
    seen = set()
    out = []
    for repo, _ in entries:
        if repo in seen:
            continue
        seen.add(repo)
        slug = prog.slug(repo) or ""
        hits = prog.match_repo(repo) if slug else []
        if pays_only and not any(h.get("pays") for h in hits):
            continue
        card = target_card(repo, program_hits=hits)
        if archetype and archetype not in card["archetypes"] and card["archetype"] != archetype:
            continue
        if query and query.lower() not in json.dumps(card).lower():
            continue
        out.append(card)
    out.sort(key=lambda c: (-c["score"], c["archetype"], c["repo"]))
    out = out[:limit]
    by_arch: dict[str, int] = {}
    for c in out:
        by_arch[c["archetype"]] = by_arch.get(c["archetype"], 0) + 1
    return {"generated_at": now(), "summary": {"candidates": len(out),
                                               "by_archetype": by_arch,
                                               "archetypes": sorted(by_arch)},
            "candidates": out}


def diversified_order(candidates: list[dict], limit: int | None = None) -> list[dict]:
    """Round-robin by archetype so a high-scoring archetype cannot monopolize."""
    buckets: dict[str, list[dict]] = {}
    for c in candidates:
        buckets.setdefault(c.get("archetype") or "other", []).append(c)
    for v in buckets.values():
        v.sort(key=lambda c: -c.get("score", 0))
    out = []
    while any(buckets.values()):
        for aid in sorted(buckets):
            if buckets[aid]:
                out.append(buckets[aid].pop(0))
                if limit and len(out) >= limit:
                    return out
    return out


def _run_repo(run_dir: Path, target: dict, manifest: dict) -> str:
    for val in ((manifest.get("repo"), manifest.get("origin")),
                ((target.get("manifest") or {}).get("repo_url")),
                target.get("origin"), target.get("root")):
        if val:
            return str(val)
    return run_dir.name


def _run_boundaries(proofs: list[dict], bounds: dict | None) -> set[str]:
    out: set[str] = set()
    for p in proofs:
        tactic = p.get("tactic") or ""
        for key in (tactic, (p.get("sink") or "")):
            if key in BOUNDARY_TACTICS:
                out.add(BOUNDARY_TACTICS[key])
            if key in ("ssrf", "path_traversal", "cmd_injection", "authz_bypass", "deser", "dos"):
                out.add(key)
        for ev in ((p.get("evidence") or {}).get("P4") or []):
            kind = ev.get("kind") or ""
            if kind in ("escape_hit",):
                out.add("path_traversal")
            elif kind in ("ssrf_hit", "oast_callback"):
                out.add("ssrf")
            elif kind == "cmdi_hit":
                out.add("cmd_injection")
            elif kind == "authz_hit":
                out.add("authz_bypass")
            elif kind == "dos_hit":
                out.add("dos")
            elif kind in ("deser_hit", "archive_hit"):
                out.add("deser" if kind == "deser_hit" else "path_traversal")
    for c in (bounds or {}).get("candidates") or []:
        b = c.get("boundary")
        if b:
            out.add({"fs_escape": "path_traversal", "authz": "authz_bypass",
                     "archive_escape": "path_traversal", "deser": "deserialize"}.get(b, b))
    return out


def collect_coverage(runs_root: Path) -> dict:
    runs_root = Path(runs_root)
    rows: list[dict] = []
    if runs_root.exists():
        for run_dir in sorted(p for p in runs_root.iterdir() if p.is_dir()):
            manifest = read_json(run_dir / "manifest.json", {}) or {}
            target = read_json(run_dir / "target.json", {}) or {}
            proofs = read_json(run_dir / "proof.json", []) or []
            prov = read_json(run_dir / "provenance.json", {}) or {}
            gate = read_json(run_dir / "disclosure-gate.json", {}) or {}
            disp = read_json(run_dir / "disposition.json", {}) or {}
            bounds = read_json(run_dir / "bounds.json", None)
            boot = read_json(run_dir / "boot.json", {}) or {}
            sinkcov = read_json(run_dir / "sink_coverage.json", None) or None
            pbest = {}
            if proofs:
                pbest = max(proofs, key=lambda p: (
                    LEVEL_ORDER.index(p.get("level", "P0")),
                    float(p.get("cvss_score") or 0)))
            repo = _run_repo(run_dir, target, manifest)
            tools = boot.get("tools") or []
            card = target_card(repo, root=target.get("root"),
                               program_hits=prog.match_repo(repo) if prog.slug(repo) else [],
                               tools=tools if isinstance(tools, list) else None)
            tactics = sorted({p.get("tactic") for p in proofs if p.get("tactic")})
            boundaries = sorted(_run_boundaries(proofs, bounds))
            sink_keys = {(p.get("tool") or "", p.get("tactic") or "") for p in proofs
                         if p.get("tool") or p.get("tactic")}
            sinks_tested = ((sinkcov or {}).get("summary", {}) or {}).get("distinct_sinks_tested")
            if sinks_tested is None:
                sinks_tested = len(sink_keys)
            clean = not bool(prov.get("harness_authored"))
            submitted = (disp.get("current") in ("reported", "acknowledged", "fixed"))
            rows.append({
                "run_id": run_dir.name,
                "repo": repo,
                "archetype": card["archetype"],
                "archetypes": card["archetypes"],
                "language": next(iter((target.get("languages") or {})), ""),
                "transport": (boot.get("transport") or boot.get("strategy") or ""),
                "level": pbest.get("level", "P0"),
                "cvss": float(pbest.get("cvss_score") or 0),
                "tactic": pbest.get("tactic", ""),
                "tactics": tactics,
                "boundaries": boundaries,
                "sinks_tested": int(sinks_tested or 0),
                "single_sink_run": bool(sinks_tested is not None and int(sinks_tested or 0) <= 1),
                "sink_coverage": ((sinkcov or {}).get("summary") if sinkcov else None),
                "clean": clean,
                "harness_authored": bool(prov.get("harness_authored")),
                "gate": gate.get("verdict") or "unchecked",
                "submitted": submitted,
                "submission_state": disp.get("current") or "open",
                "started": manifest.get("started"),
            })
    by_arch: dict[str, dict] = {a["id"]: {"runs": 0, "clean": 0, "clean_p4_p5": 0,
                                          "best_level": "P0", "gates_ready": 0}
                                for a in ARCHETYPES}
    by_boundary: dict[str, dict] = {}
    by_tactic: dict[str, int] = {}
    for r in rows:
        s = by_arch.setdefault(r["archetype"], {"runs": 0, "clean": 0, "clean_p4_p5": 0,
                                                "best_level": "P0", "gates_ready": 0})
        s["runs"] += 1
        if r["clean"]:
            s["clean"] += 1
        if r["clean"] and LEVEL_ORDER.index(r["level"]) >= 4:
            s["clean_p4_p5"] += 1
        if LEVEL_ORDER.index(r["level"]) > LEVEL_ORDER.index(s["best_level"]):
            s["best_level"] = r["level"]
        if r["gate"] == "ready":
            s["gates_ready"] += 1
        for b in r["boundaries"]:
            d = by_boundary.setdefault(b, {"runs": 0, "clean_p4_p5": 0})
            d["runs"] += 1
            if r["clean"] and LEVEL_ORDER.index(r["level"]) >= 4:
                d["clean_p4_p5"] += 1
        for t in r["tactics"]:
            by_tactic[t] = by_tactic.get(t, 0) + 1
    attempted_arch = {r["archetype"] for r in rows}
    covered_arch = [aid for aid, s in by_arch.items() if s["clean_p4_p5"] > 0]
    uncovered_arch = [aid for aid in ARCHETYPE_IDS if by_arch[aid]["runs"] == 0]
    gap_arch = [aid for aid in ARCHETYPE_IDS if by_arch[aid]["clean_p4_p5"] == 0]
    target_boundaries = ["path_traversal", "cmd_injection", "ssrf", "authz_bypass",
                         "deser", "dos", "archive_escape"]
    uncovered_boundaries = [b for b in target_boundaries if by_boundary.get(b, {}).get("runs", 0) == 0]
    clean_runs = [r for r in rows if r["clean"]]
    classic = [r for r in clean_runs if r["tactic"] in CLASSIC_TACTICS or
               any(t in CLASSIC_TACTICS for t in r["tactics"])]
    total_clean = len(clean_runs)
    return {
        "generated_at": now(),
        "runs_root": str(runs_root),
        "summary": {
            "runs": len(rows),
            "clean_runs": total_clean,
            "clean_p4_p5": sum(1 for r in rows if r["clean"] and LEVEL_ORDER.index(r["level"]) >= 4),
            "p5": sum(1 for r in rows if r["level"] == "P5"),
            "gate_ready": sum(1 for r in rows if r["gate"] == "ready"),
            "gate_duplicate": sum(1 for r in rows if r["gate"] == "duplicate"),
            "submitted": sum(1 for r in rows if r["submitted"]),
            "distinct_repos": len({r["repo"] for r in rows if r["repo"]}),
            "archetypes_attempted": sorted(attempted_arch),
            "archetypes_covered": covered_arch,
            "uncovered_archetypes": uncovered_arch,
            "gap_archetypes": gap_arch,
            "uncovered_boundaries": uncovered_boundaries,
            "classic_ratio": round(len(classic) / total_clean, 3) if total_clean else None,
            "sink_coverage_runs": sum(1 for r in rows if r["sink_coverage"] is not None),
            "avg_sinks_tested": round(sum(r["sinks_tested"] for r in rows) / len(rows), 3) if rows else 0,
            "single_sink_runs": sum(1 for r in rows if r["single_sink_run"]),
            "multi_sink_runs": sum(1 for r in rows if r["sinks_tested"] > 1),
            "max_sinks_tested": max((r["sinks_tested"] for r in rows), default=0),
            "by_archetype": by_arch,
            "by_boundary": by_boundary,
            "by_tactic": dict(sorted(by_tactic.items(), key=lambda x: -x[1])),
        },
        "quotas": DEFAULT_QUOTAS,
        "runs": rows,
    }


def write_coverage(runs_root: Path) -> dict:
    out = collect_coverage(runs_root)
    write_json(Path(runs_root) / "coverage.json", out)
    return out


def render_coverage(out: dict) -> str:
    s = out.get("summary", {})
    lines = [
        f"runs={s.get('runs', 0)} clean={s.get('clean_runs', 0)} "
        f"clean_P4+={s.get('clean_p4_p5', 0)} repos={s.get('distinct_repos', 0)} "
        f"gate_ready={s.get('gate_ready', 0)} submitted={s.get('submitted', 0)}",
        f"archetypes covered: {', '.join(s.get('archetypes_covered') or []) or '-'}",
        f"uncovered archetypes: {', '.join(s.get('uncovered_archetypes') or []) or '-'}",
        f"gap archetypes (no clean P4+): {', '.join(s.get('gap_archetypes') or []) or '-'}",
        f"uncovered boundaries: {', '.join(s.get('uncovered_boundaries') or []) or '-'}",
        f"classic-handler ratio: {s.get('classic_ratio') if s.get('classic_ratio') is not None else 'n/a'}",
        f"sink breadth: avg_sinks_tested={s.get('avg_sinks_tested', 0)} "
        f"single_sink_runs={s.get('single_sink_runs', 0)} "
        f"multi_sink_runs={s.get('multi_sink_runs', 0)} max={s.get('max_sinks_tested', 0)}",
        "",
        f"{'archetype':<20} {'runs':>5} {'clean':>6} {'P4+':>5} {'ready':>6} best",
        "-" * 60,
    ]
    for aid in ARCHETYPE_IDS:
        v = (s.get("by_archetype") or {}).get(aid, {})
        lines.append(f"{aid:<20} {v.get('runs', 0):>5} {v.get('clean', 0):>6} "
                     f"{v.get('clean_p4_p5', 0):>5} {v.get('gates_ready', 0):>6} "
                     f"{v.get('best_level', 'P0')}")
    if s.get("by_boundary"):
        lines += ["", "boundaries:"]
        for b, v in sorted(s["by_boundary"].items()):
            lines.append(f"  {b:<18} runs={v['runs']} clean_P4+={v['clean_p4_p5']}")
    return "\n".join(lines)

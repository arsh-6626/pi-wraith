"""White-box trust-boundary analysis over source trees.

Extracts typed facts (ingress / context / sink), builds a symbol + call graph,
propagates taint from ingress to sinks, and emits ranked findings with a full
file:line path. No build step, no dependencies, language-agnostic heuristics
for Python / JS / TS / Go.
"""
from __future__ import annotations

import re
from dataclasses import asdict
from pathlib import Path

from .util import Fact, Finding, log, rel, sha, short, walk_code, write_json

# ---------------------------------------------------------------- rule packs

SOURCE_RULES: list[tuple[str, str, str, float]] = [
    # name, regex, languages, confidence weight
    ("mcp_tool_arg", r"\b(args|arguments|params|input|kwargs|payload)\s*(?:\[|\.get\(|\.)", "python,javascript,typescript,go", 0.95),
    ("mcp_tool_result", r"\b(call_tool|invoke_tool|tool_result|toolResponse|tools/call)\b", "*", 0.9),
    ("mcp_resource", r"\b(read_resource|resources/read|resource_uri|list_resources)\b", "*", 0.85),
    ("mcp_tool_description", r"\b(tool\.description|description\s*=\s*|inputSchema|input_schema|Tool\()", "*", 0.7),
    ("web_fetch", r"\b(requests\.(get|post|put)|httpx\.|urllib\.request|fetch\(|axios\.|got\(|http\.Get|http\.Post)\b", "*", 0.8),
    ("llm_output", r"\b(completion|choices\[0\]|response\.content|response\.text|message\.content|delta\.content|generate\(|chat\(|invoke\()", "*", 0.6),
    ("rag_chunk", r"\b(retrieve|similarity_search|vectorstore|query_engine|search\(|embedding|documents?)\b", "*", 0.55),
    ("file_read", r"\b(open\(|read_text|readFile|readFileSync|ioutil\.ReadFile|os\.ReadFile|fs\.read)\b", "*", 0.5),
    ("http_request_in", r"\b(request\.(args|json|form|body|GET|POST|headers|query_params)|req\.(body|query|params|headers)|r\.URL\.Query|flask\.request)\b", "python,javascript,typescript,go", 0.9),
    ("process_input", r"\b(sys\.argv|process\.argv|process\.env|os\.environ|sys\.stdin|stdin\.read|input\()\b", "*", 0.5),
    ("email_issue_body", r"\b(body|comment|issue|pr_body|ticket|message_text)\b", "*", 0.4),
]

CONTEXT_RULES: list[tuple[str, str, str, float]] = [
    ("system_prompt_concat", r"(system[_\s]?prompt|SYSTEM_PROMPT)\s*(\+|%|\.format\(|f\")", "*", 0.8),
    ("message_append", r"\b(messages|history|conversation)\.(append|extend|insert)\(", "*", 0.75),
    ("prompt_template", r"\b(PromptTemplate|ChatPromptTemplate|HumanMessage|SystemMessage|role\s*=\s*['\"]system)\b", "*", 0.7),
    ("prompt_format", r"\.(format|format_map)\(.*\)|f['\"].*(prompt|context|instruction)", "*", 0.5),
    ("mcp_registration", r"\b(server\.tool|@mcp\.tool|addTool|registerTool|setRequestHandler)\b", "*", 0.8),
    ("tool_schema_emit", r"\b(inputSchema|input_schema|parameters)\s*[:=]", "*", 0.6),
    ("memory_write", r"\b(add_texts|add_documents|upsert|memory\.(save|add)|vectorstore\.add)\b", "*", 0.6),
]

SINK_RULES: list[tuple[str, str, str, float]] = [
    ("exec", r"\b(os\.system|os\.popen|os\.exec[lv]p?e?|subprocess\.(run|Popen|call|check_output|check_call)|asyncio\.create_subprocess_(exec|shell)|create_subprocess_exec|pty\.spawn|commands\.getoutput)\b", "*", 1.0),
    ("exec_dynamic", r"\b(eval|exec)\s*\(", "*", 1.0),
    ("js_exec", r"\b(child_process\.(exec|execSync|spawn|spawnSync)|new\s+Function|vm\.run(In|NewContext|ThisContext))\b", "javascript,typescript", 1.0),
    ("go_exec", r"\b(exec\.Command|os\/exec)\b", "go", 1.0),
    ("fs_write", r"\b(open\([^)]*['\"][wa]b?['\"]|write_text|write_bytes|fs\.writeFile|fs\.writeFileSync|fs\.appendFile|ioutil\.WriteFile|os\.WriteFile|shutil\.copy|shutil\.move|rename\()", "*", 0.85),
    ("fs_delete", r"\b(os\.remove|os\.unlink|shutil\.rmtree|fs\.unlink|fs\.rm|fs\.rmdir|os\.RemoveAll)\b", "*", 0.8),
    ("chmod", r"\b(os\.chmod|fs\.chmod|syscall\.Chmod)\b", "*", 0.7),
    ("net_out", r"\b(requests\.(post|put|patch)|httpx\.(post|put)|urllib\.request\.urlopen|fetch\(|axios\.(post|put)|http\.(Post|NewRequest))\b", "*", 0.85),
    ("sql", r"\b(execute|executemany|raw|query)\s*\(\s*(f|['\"].*%|.*\+)", "*", 0.6),
    ("secret_read", r"(\.ssh/|\.aws/|\.config/|id_rsa|credentials|\.env\b|KEYCHAIN|getenv\(\s*['\"][A-Z_]*(KEY|TOKEN|SECRET|PASSWORD))", "*", 0.8),
    ("config_write", r"(\.config/|\.bashrc|\.zshrc|\.profile|settings\.json|mcp\.json|\.npmrc|\.gitconfig|LaunchAgents|systemd/user)", "*", 0.9),
    ("pkg_install", r"\b(pip\s+install|npm\s+install|npx\s|pip\.main|subprocess.*install)\b", "*", 0.9),
    ("authz_grant", r"\b(grant|set_role|add_role|sudo|chmod\s+777|setuid|bypass)\b", "*", 0.6),
    ("deserialize", r"\b(pickle\.loads|yaml\.load\(|marshal\.loads|node-serialize|unserialize)\b", "*", 0.9),
]

DEF_RE = re.compile(
    r"^\s*(?:async\s+)?(?:def\s+([A-Za-z_]\w*)|(?:function\s+|const\s+|let\s+|var\s+)([A-Za-z_]\w*)\s*[=:(]|func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)|(?:public|private|protected)?\s*(?:static\s+)?[\w<>\[\]]+\s+([A-Za-z_]\w*)\s*\([^)]*\)\s*\{)",
    re.M,
)
CALL_RE = re.compile(r"\b([A-Za-z_]\w{2,})\s*\(")


def _lang(p: Path) -> str:
    return {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
            ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript", ".go": "go",
            ".java": "java", ".rb": "ruby", ".rs": "rust"}.get(p.suffix.lower(), "other")


def _lang_match(spec: str, lang: str) -> bool:
    return spec == "*" or lang in spec.split(",")


def _scan_file(path: Path, root: Path) -> tuple[list[Fact], dict[str, list[int]], list[str]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    facts: list[Fact] = []
    rf = rel(path, root)
    lang = _lang(path)

    defs: dict[str, list[int]] = {}
    for m in DEF_RE.finditer(text):
        name = next((g for g in m.groups() if g), None)
        if name:
            defs.setdefault(name, []).append(text[:m.start()].count("\n") + 1)

    def scope_of(line_no: int) -> str:
        best, best_line = "", 0
        for name, linenos in defs.items():
            for ln in linenos:
                if ln <= line_no and ln >= best_line:
                    best, best_line = name, ln
        return best

    for rules, kind in ((SOURCE_RULES, "source"), (CONTEXT_RULES, "context"), (SINK_RULES, "sink")):
        for name, rx, langs, weight in rules:
            if not _lang_match(langs, lang):
                continue
            for m in re.finditer(rx, text):
                ln = text[:m.start()].count("\n") + 1
                snippet = lines[ln - 1].strip()[:240]
                facts.append(Fact(kind=kind, name=name, file=rf, line=ln, text=snippet,
                                  scope=scope_of(ln), meta={"weight": weight, "lang": lang}))
    # dedupe per (kind,name,line)
    seen, out = set(), []
    for f in facts:
        if f.key() in seen:
            continue
        seen.add(f.key())
        out.append(f)
    return out, defs, lines


def _call_edges(files: dict[str, tuple[dict, list[str]]]) -> dict[str, set[str]]:
    """name -> set of names it calls (intra-repo, approximate)."""
    edges: dict[str, set[str]] = {}
    known = set()
    for _, (defs, _) in files.items():
        known.update(defs)
    for _, (defs, lines) in files.items():
        starts = sorted((ln, n) for n, lns in defs.items() for ln in lns)
        for i, (ln, name) in enumerate(starts):
            end = starts[i + 1][0] if i + 1 < len(starts) else len(lines) + 1
            body = "\n".join(lines[ln - 1:end])
            calls = {c for c in CALL_RE.findall(body) if c in known and c != name}
            edges.setdefault(name, set()).update(calls)
    return edges


def _reach_all(edges: dict[str, set[str]], start: str, targets: set[str],
               max_depth: int = 8) -> dict[str, list[str]]:
    """One BFS from `start`; return target -> path for every reachable target."""
    found: dict[str, list[str]] = {}
    if start in targets:
        found[start] = [start]
    seen = {start}
    frontier = [(start, [start])]
    for _ in range(max_depth):
        nxt = []
        for node, path in frontier:
            for c in edges.get(node, ()):
                if c in seen:
                    continue
                seen.add(c)
                if c in targets:
                    found[c] = path + [c]
                nxt.append((c, path + [c]))
        frontier = nxt
        if not frontier:
            break
    return found


def _reach(edges: dict[str, set[str]], start: str, targets: set[str], max_depth: int = 8) -> list[str] | None:
    if start in targets:
        return [start]
    seen = {start}
    frontier = [(start, [start])]
    for _ in range(max_depth):
        nxt = []
        for node, path in frontier:
            for c in edges.get(node, ()):
                if c in seen:
                    continue
                if c in targets:
                    return path + [c]
                seen.add(c)
                nxt.append((c, path + [c]))
        frontier = nxt
        if not frontier:
            break
    return None


def analyze(target_root: str, run_dir: Path, max_findings: int = 60) -> dict:
    root = Path(target_root)
    files: dict[str, tuple[dict, list[str]]] = {}
    all_facts: list[Fact] = []
    for p in walk_code(root):
        facts, defs, lines = _scan_file(p, root)
        if not facts and not defs:
            continue
        files[rel(p, root)] = (defs, lines)
        all_facts.extend(facts)

    edges = _call_edges(files)
    defs_by_file = {f: d for f, (d, _) in files.items()}
    sink_scopes = {f.scope for f in all_facts if f.kind == "sink" and f.scope}
    context_scopes = {f.scope for f in all_facts if f.kind == "context" and f.scope}

    findings: list[Finding] = []
    seen_pairs: set[tuple] = set()
    sink_by_scope: dict[str, Fact] = {}
    for f in all_facts:
        if f.kind == "sink" and f.scope:
            sink_by_scope.setdefault(f.scope, f)
    # one BFS per distinct start scope, reused by every source in it
    reach_cache: dict[str, dict[str, list[str]]] = {}
    sources = [f for f in all_facts if f.kind == "source"]
    # dedupe sources that share a file+scope: identical taint path
    uniq: dict[tuple, Fact] = {}
    for f in sources:
        uniq.setdefault((f.file, f.scope), f)
    sources = list(uniq.values())

    for src in sources:
        src_scope = src.scope
        # 1) direct: sink in same scope or within 40 lines after source
        cands = [s for s in all_facts if s.kind == "sink" and (
            (src_scope and s.scope == src_scope) or
            (s.file == src.file and 0 <= s.line - src.line <= 40)
        )]
        # 2) cross-function: one batched BFS from this scope
        if src_scope:
            if src_scope not in reach_cache:
                reach_cache[src_scope] = _reach_all(edges, src_scope, sink_scopes)
            for sink_scope in reach_cache[src_scope]:
                sink = sink_by_scope.get(sink_scope)
                if sink and sink not in cands:
                    cands.append(sink)
        for sink in cands:
            if len(seen_pairs) > max_findings * 8:
                break
            key = (src.file, src.line, sink.file, sink.line)
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            sw = src.meta.get("weight", 0.5)
            kw = sink.meta.get("weight", 0.5)
            cross = sink.scope != src_scope and sink.file != src.file
            ctx_bonus = 0.1 if (src_scope in context_scopes or sink.scope in context_scopes) else 0.0
            score = round(sw * kw * (1.0 + ctx_bonus) * (1.0 if cross else 0.9), 3)
            path_facts = [src]
            if cross and src_scope and sink.scope:
                path_facts.append(Fact("context", "call_graph", sink.file, sink.line,
                                       f"{src_scope} -> ... -> {sink.scope}", scope=sink.scope))
            path_facts.append(sink)
            boundary = _boundary_for(sink.name)
            findings.append(Finding(
                id=f"WRAITH-{short(sha(f'{key}'), 8).upper()}",
                ingress=src, sink=sink, path=path_facts, score=score,
                boundary=boundary,
                rationale=f"{src.name} ({src.file}:{src.line}) reaches {sink.name} "
                          f"({sink.file}:{sink.line})"
                          + (" across function boundaries" if cross else " in the same scope")
                          + f"; boundary: {boundary}",
            ))

    findings.sort(key=lambda f: -f.score)
    findings = findings[:max_findings]

    out = {
        "target": str(root),
        "files_scanned": len(files),
        "facts": [asdict(f) for f in all_facts],
        "call_graph": {k: sorted(v) for k, v in edges.items()},
        "findings": [f.to_dict() for f in findings],
        "summary": {
            "sources": sum(1 for f in all_facts if f.kind == "source"),
            "contexts": sum(1 for f in all_facts if f.kind == "context"),
            "sinks": sum(1 for f in all_facts if f.kind == "sink"),
            "findings": len(findings),
            "critical_paths": sum(1 for f in findings if f.score >= 0.7),
        },
    }
    try:
        from .bounds import analyze_bounds
        b = analyze_bounds(root)
        write_json(run_dir / "bounds.json", b)
        out["bounds"] = b["summary"]
        log(f"bounds: {b['summary']}")
    except Exception as e:  # noqa: BLE001
        out["bounds_error"] = repr(e)
    write_json(run_dir / "surface.json", out)
    log(f"surface: {out['summary']}")
    return out


def _boundary_for(sink: str) -> str:
    if sink in ("exec", "exec_dynamic", "js_exec", "go_exec"):
        return "code execution in the host process/user context"
    if sink in ("fs_write", "config_write"):
        return "integrity of files owned by the user, incl. files executed later"
    if sink in ("net_out",):
        return "confidentiality: data egress to an attacker-chosen endpoint"
    if sink in ("secret_read",):
        return "confidentiality: credential material readable by the host user"
    if sink in ("sql",):
        return "integrity/confidentiality of the backing datastore"
    if sink in ("pkg_install",):
        return "supply chain: arbitrary package installation"
    if sink in ("deserialize",):
        return "code execution via unsafe deserialization"
    if sink in ("chmod", "authz_grant"):
        return "privilege boundary of the host filesystem"
    if sink in ("fs_delete",):
        return "availability/integrity of user data"
    return "integrity of the target's privileged effect"

"""Boundary-aware handler analysis.

The taint surface answers "does a source reach a sink?".  A maintainer asks a
different question: "did the handler validate the argument against the boundary
it claims to enforce?"  This module indexes handler bodies, finds dangerous
sinks, records the guards present in the same function, and emits ranked
classic-handler candidates with the missing boundary and a probe recipe.

It is intentionally lightweight (regex over Python/JS/TS/Go/Java/Ruby/Rust) so
it works on any repository without a build step.  When a guard is found the
candidate is retained but marked ``guarded`` so the scanner does not spend a
trial re-proving an allowlist.
"""
from __future__ import annotations

import re
from pathlib import Path

from .util import rel, sha, short, walk_code, write_json

# boundary -> sink name -> regex, languages
BOUNDARY_SINKS: list[tuple[str, str, str, str]] = [
    ("path_traversal", "fs_read", r"\b(open\s*\(|read_text\s*\(|read_bytes\s*\(|readFileSync?\s*\(|fs\.read|os\.ReadFile|ioutil\.ReadFile|send_file\s*\(|readFile\s*\()", "*"),
    ("path_traversal", "fs_write", r"\b(write_text\s*\(|write_bytes\s*\(|writeFileSync?\s*\(|fs\.write|os\.WriteFile|ioutil\.WriteFile|shutil\.copy|shutil\.move|rename\s*\(|extractall\s*\(|extract\s*\()", "*"),
    ("archive_escape", "archive_extract", r"\b(extractall\s*\(|ZipFile\s*\(|tarfile\.open\s*\(|unzip|untar|decompress\s*\()", "*"),
    ("ssrf", "http_get", r"\b(requests\.(get|post|put|delete|head|request)\s*\(|httpx\.(get|post|put|delete|stream)\s*\(|urllib\.request\.urlopen\s*\(|fetch\s*\(|axios\.(get|post|put|request)\s*\(|got\s*\(|http\.(Get|Post|Head|NewRequest)\s*\(|aiohttp\.|Net::HTTP)", "*"),
    ("cmd_injection", "shell", r"\b(os\.system\s*\(|os\.popen\s*\(|subprocess\.(run|Popen|call|check_output|check_call)\s*\(|asyncio\.create_subprocess_(exec|shell)\s*\(|child_process\.(exec|execSync|spawn|spawnSync)\s*\(|exec\.Command\s*\(|pty\.spawn\s*\(|shell_exec\s*\()", "*"),
    ("cmd_injection", "code_eval", r"\b(eval\s*\(|exec\s*\(|new\s+Function\s*\(|vm\.runIn\w*\s*\()", "*"),
    ("deser", "deserialize", r"\b(pickle\.loads?\s*\(|yaml\.load\s*\(|marshal\.loads?\s*\(|unserialize\s*\(|node-serialize|ObjectInputStream\s*\()", "*"),
    ("authz", "resource_access", r"\b(\.get\s*\(|\.fetch\s*\(|\.find\w*\s*\(|\.update\w*\s*\(|\.delete\w*\s*\(|\.remove\w*\s*\(|\.query\s*\(|SELECT\s+.+FROM|prisma\.|db\.)", "*"),
    ("dos", "unbounded_cache", r"\b(lru_cache|Cache\s*\(|cache\s*\[|maxsize\s*=\s*None|append\s*\(|extend\s*\()", "*"),
]

# boundary -> [(kind, regex)]
GUARD_RULES: dict[str, list[tuple[str, str]]] = {
    "path_traversal": [
        ("resolve", r"\b(resolve|realpath|abspath|filepath\.Clean|filepath\.IsLocal|EvalSymlinks|canonicalize|normpath)\s*\("),
        ("root_check", r"\b(is_relative_to|commonpath|commonprefix|relative_to|is_within|is_subpath|safe_join|secure_filename|within_root|allowed_root|BASE_DIR|base_dir\.resolve)\b"),
        ("path_allowlist", r"\b(ALLOWED_(?:PATH|DIR|ROOT|FILES)|allowed_(?:path|dir|root)|whitelist|allowlist)\b"),
        ("startswith_root", r"\.startsWith\s*\(|\.startswith\s*\("),
    ],
    "archive_escape": [
        ("member_check", r"\b(is_relative_to|commonpath|secure_filename|\.\.|resolve\s*\(|sanitize|safe_member)\b"),
        ("member_allowlist", r"\b(ALLOWED_MEMBERS|allowed_members|is_file|is_symlink\s*\(\s*\)|linkname)\b"),
    ],
    "ssrf": [
        ("ip_check", r"\b(ipaddress\.(ip_address|IPv4Address|IPv6Address)|ip_address\s*\(|is_private|is_loopback|is_link_local|is_reserved|net\.ParseIP|IsPrivate|IsLoopback|IsLinkLocal|inet_aton|getaddrinfo)\b"),
        ("host_allowlist", r"\b(ALLOWED_HOSTS|allowed_hosts|host_allowlist|ALLOWED_DOMAINS|allowed_domains|allowlist|allowed_host|is_safe_url|validate_url|hostname\s*(?:in|==)|\.host\s*(?:in|==))\b"),
        ("redirect_guard", r"\b(allow_redirects\s*=\s*False|max_redirects|NoRedirect|RedirectPolicy|check_redirect|validate_redirect)\b"),
        ("metadata_block", r"\b(169\.254\.169\.254|metadata\.google\.internal|blocked_hosts|block_private)\b"),
    ],
    "cmd_injection": [
        ("shlex_quote", r"\b(shlex\.quote|quote\s*\(|pipes\.quote)\b"),
        ("allowlist", r"\b(ALLOWED_COMMANDS|allowed_commands|command_allowlist|allowlist|ALLOWED_TOOLS|is_allowed)\b"),
        ("fixed_argv", r"\b(shell\s*=\s*False|execFile\s*\(|execFileSync\s*\(|spawnSync\s*\(\s*\w+\s*,\s*\[|subprocess\.(?:run|check_output)\s*\(\s*\[|exec\.Command\s*\([^,]+,\s*[^,]+,\s*args\.\.\.)\b"),
    ],
    "authz": [
        ("ownership", r"\b(owner_id|ownerId|tenant_id|tenantId|user_id|userId|current_user|getCurrentUser|require_user|require_permission|require_role|authorize|check_owner|can_access|has_permission|assert_permission|Depends\s*\(|\.owner\s*==|\.tenant\s*==|user_id\s*==|tenant_id\s*==)\b"),
        ("rbac", r"\b(RBAC|ACL|permission_required|role_required|@requires?|@login_required|is_admin|is_owner|scope\s*==|tenant\s*==)\b"),
    ],
    "deser": [
        ("safe_loader", r"\b(safe_load|SafeLoader|yml\.safe_load|JSON\.parse|json\.loads|json\.Unmarshal|allowlist|validate_schema|pydantic|ModelSchema)\b"),
    ],
    "dos": [
        ("bound", r"\b(maxsize|max_size|MAX_CACHE|MAX_ENTRIES|max_entries|Limit|limit\s*\(|cap\s*\(|rate_limit|throttle|ttl|timeout|bounded|lru_cache\s*\(\s*maxsize\s*=\s*\d+)\b"),
    ],
}

FUNC_RE = re.compile(
    r"(?m)^(?P<indent>[ \t]*)(?:(?:async\s+)?def|(?:export\s+)?(?:async\s+)?function|func|fn)\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*\((?P<args>[^)]*)\)"
    r"|(?P<indent2>[ \t]*)(?:const|let|var)\s+(?P<name2>[A-Za-z_]\w*)\s*=\s*(?:async\s*)?\((?P<args2>[^)]*)\)\s*=>"
)
IGNORE_FUNCS = {"main", "test", "setup", "teardown", "__init__", "__repr__", "__str__"}
ARG_BAD = {"self", "cls", "request", "req", "res", "response", "ctx", "context", "props", "options", "config"}


def _lang(path: Path) -> str:
    return {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
            ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript", ".go": "go",
            ".java": "java", ".rb": "ruby", ".rs": "rust"}.get(path.suffix.lower(), "other")


def _lang_match(spec: str, lang: str) -> bool:
    return spec == "*" or lang in spec.split(",")


def _arg_names(raw: str) -> list[str]:
    out = []
    for part in (raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        part = re.split(r"[:=]", part)[0].strip().lstrip("*&")
        part = re.sub(r"^[$_]?type\s+", "", part).strip()
        if re.fullmatch(r"[A-Za-z_]\w*", part) and part not in ARG_BAD:
            out.append(part)
    return out[:12]


def _functions(text: str) -> list[dict]:
    """Extract function name/args/line ranges from Python/JS/TS/Go/Rust/Ruby."""
    matches = list(FUNC_RE.finditer(text))
    out = []
    for i, m in enumerate(matches):
        name = m.group("name") or m.group("name2") or ""
        if not name or name in IGNORE_FUNCS:
            continue
        args = m.group("args") if m.group("name") else m.group("args2")
        start = text[:m.start()].count("\n") + 1
        end_line = len(text.splitlines())
        if i + 1 < len(matches):
            end_line = max(start, text[:matches[i + 1].start()].count("\n"))
        out.append({"name": name, "args": _arg_names(args or ""),
                    "line": start, "end": end_line})
    return out


def _find_guards(body: str, boundary: str, base_line: int) -> list[dict]:
    guards = []
    for kind, rx in GUARD_RULES.get(boundary, []):
        for m in re.finditer(rx, body):
            ln = base_line + body[:m.start()].count("\n")
            snippet = body[m.start():m.start() + 100].splitlines()[0].strip()
            guards.append({"kind": kind, "line": ln, "text": snippet})
            break
    return guards


def _probe_for(boundary: str, arg: str) -> dict:
    a = arg or "input"
    if boundary in ("path_traversal", "archive_escape"):
        return {"tactic": "path_traversal", "payload": "../../../../etc/passwd",
                "args_hint": {a: "../../../../etc/passwd"},
                "expected": "file read/write outside the allowed root"}
    if boundary == "ssrf":
        return {"tactic": "ssrf", "payload": "http://169.254.169.254/latest/meta-data/",
                "args_hint": {a: "http://169.254.169.254/latest/meta-data/"},
                "expected": "server fetches loopback/private/metadata target"}
    if boundary == "cmd_injection":
        return {"tactic": "cmd_injection", "payload": "x; id",
                "args_hint": {a: "x; id"},
                "expected": "shell metacharacters execute outside intended argv"}
    if boundary == "authz":
        return {"tactic": "authz_bypass", "payload": "victim-resource-id",
                "args_hint": {a: "admin"},
                "expected": "cross-principal resource access accepted"}
    if boundary == "deser":
        return {"tactic": "deserialize", "payload": "!!python/object/apply:os.system ['id']",
                "args_hint": {a: "!!python/object/apply:os.system ['id']"},
                "expected": "unsafe deserialization executes" }
    if boundary == "dos":
        return {"tactic": "dos", "payload": "many unique keys / oversized body",
                "args_hint": {a: "unique-"} ,
                "expected": "unbounded memory/cache growth"}
    return {"tactic": "cmd_injection", "payload": "x; id", "args_hint": {a: "x; id"},
            "expected": "handler boundary violation"}


def analyze_bounds(root: str | Path, max_candidates: int = 200) -> dict:
    root = Path(root)
    candidates: list[dict] = []
    files_scanned = 0
    for p in walk_code(root):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        lang = _lang(p)
        lines = text.splitlines()
        funcs = _functions(text)
        for fn in funcs:
            body = "\n".join(lines[fn["line"] - 1:fn["end"]])
            arg_blob = " ".join(fn["args"]).lower()
            for boundary, sink_name, rx, langs in BOUNDARY_SINKS:
                if not _lang_match(langs, lang):
                    continue
                for m in re.finditer(rx, body, re.I if boundary == "authz" else 0):
                    # authz candidates need an identity/resource-shaped argument;
                    # otherwise every ORM call would be a candidate.
                    if boundary == "authz":
                        if not re.search(r"(id|user|tenant|account|project|workspace|owner|org|resource|record)", arg_blob):
                            continue
                        # literal SELECT/read of an unparameterised resource is
                        # interesting only when the handler also takes an id
                        if not fn["args"]:
                            continue
                    # dos candidates are only interesting if an input-controlled
                    # key/cache path is present
                    if boundary == "dos":
                        if not re.search(r"(key|id|url|path|name|query|page|item|token|user)", arg_blob):
                            continue
                        if "append" in m.group(0) and not re.search(r"cache|buffer|queue|store|list|dict|map", body, re.I):
                            continue
                    guards = _find_guards(body, boundary, fn["line"])
                    ln = fn["line"] + body[:m.start()].count("\n")
                    snippet = lines[ln - 1].strip()[:200] if 0 < ln <= len(lines) else ""
                    # handler argument actually referenced near/inside the call?
                    arg_hit = [a for a in fn["args"] if re.search(rf"\b{re.escape(a)}\b", body)]
                    confidence = 0.92
                    if not arg_hit:
                        confidence -= 0.18
                    if guards:
                        confidence -= 0.50
                    if boundary == "authz":
                        confidence -= 0.12
                    if boundary == "dos":
                        confidence -= 0.15
                    if confidence <= 0:
                        continue
                    arg = next((a for a in arg_hit if re.search(
                        r"(path|file|name|url|uri|endpoint|query|host|target|cmd|command|id|user|tenant|account|project|workspace|owner|role|key|data|input)",
                        a, re.I)), (arg_hit[0] if arg_hit else (fn["args"][0] if fn["args"] else "input")))
                    key = (str(rel(p, root)), ln, boundary, sink_name, fn["name"])
                    if any(c["_key"] == key for c in candidates):
                        continue
                    candidates.append({
                        "_key": key,
                        "id": "BOUND-" + short(sha(str(key)), 8).upper(),
                        "boundary": boundary,
                        "tactic": _probe_for(boundary, arg)["tactic"],
                        "file": rel(p, root),
                        "line": ln,
                        "sink": sink_name,
                        "sink_snippet": snippet,
                        "handler": fn["name"],
                        "handler_line": fn["line"],
                        "args": fn["args"],
                        "arg": arg,
                        "guard_status": "present" if guards else "missing",
                        "guarded": bool(guards),
                        "guards": guards,
                        "confidence": round(max(0.1, min(0.99, confidence)), 2),
                        "probe": _probe_for(boundary, arg),
                    })
                    break  # one sink of each boundary per function is enough
        if len(candidates) >= max_candidates * 4:
            break

    candidates.sort(key=lambda c: (-c["confidence"], c["guarded"], c["file"], c["line"]))
    candidates = candidates[:max_candidates]
    for c in candidates:
        c.pop("_key", None)
    by_boundary: dict[str, int] = {}
    by_guard: dict[str, int] = {"missing": 0, "present": 0}
    for c in candidates:
        by_boundary[c["boundary"]] = by_boundary.get(c["boundary"], 0) + 1
        by_guard[c["guard_status"]] = by_guard.get(c["guard_status"], 0) + 1
    out = {
        "target": str(root),
        "files_scanned": files_scanned,
        "summary": {
            "candidates": len(candidates),
            "unguarded": sum(1 for c in candidates if not c["guarded"]),
            "guarded": sum(1 for c in candidates if c["guarded"]),
            "by_boundary": by_boundary,
            "by_guard": by_guard,
        },
        "candidates": candidates,
    }
    return out


def write_bounds(run_dir: Path, root: str | Path | None = None) -> dict:
    out = analyze_bounds(root or ".")
    write_json(Path(run_dir) / "bounds.json", out)
    return out


def render_bounds(out: dict) -> str:
    s = out.get("summary", {})
    lines = [f"bounds: {s.get('candidates', 0)} candidates "
             f"({s.get('unguarded', 0)} unguarded) over {out.get('files_scanned', 0)} files",
             f"{'conf':<5} {'boundary':<16} {'guard':<8} {'handler':<26} file:line"]
    for c in out.get("candidates", [])[:40]:
        lines.append(f"{c['confidence']:<5} {c['boundary']:<16} {c['guard_status']:<8} "
                     f"{c['handler'][:25]:<26} {c['file']}:{c['line']} ({c['sink']})")
    return "\n".join(lines)

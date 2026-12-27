"""Ingest: acquire a target tree, detect ecosystem + entrypoints, fingerprint it."""
from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .util import log, rel, run_cmd, tree_hash, walk_code, write_json, read_json, sha


MCP_HINTS = [
    r"\bmcp\.server\b", r"MCP_", r"modelcontextprotocol", r"@modelcontextprotocol/",
    r"FastMCP\(", r"Server\(\s*[\"'][^\"']+[\"']\s*\)", r"list_tools", r"call_tool",
    r"tools/list", r"tools/call", r"stdio_server", r"setRequestHandler",
]
AGENT_HINTS = [
    r"langchain", r"llama_index", r"llamaindex", r"autogen", r"crewai", r"semantic_kernel",
    r"openai\.chat\.completions", r"prompt_template", r"ChatPromptTemplate",
    r"system_prompt", r"tool_choice", r"function_call", r"ReAct",
]
FRAMEWORKS = {
    "fastmcp": [r"from\s+mcp\.server\.fastmcp", r"FastMCP\("],
    "mcp-python-sdk": [r"from\s+mcp\.server", r"from\s+mcp\s+import"],
    "mcp-ts-sdk": [r"@modelcontextprotocol/sdk"],
    "langchain": [r"\blangchain\b"],
    "llamaindex": [r"llama[_-]index"],
    "crewai": [r"\bcrewai\b"],
    "autogen": [r"\bautogen\b"],
    "openai-sdk": [r"\bfrom\s+openai\b", r"\bnew\s+OpenAI\("],
    "anthropic-sdk": [r"\bfrom\s+anthropic\b", r"\bnew\s+Anthropic\("],
    "streamlit": [r"\bstreamlit\b"],
    "gradio": [r"\bgradio\b"],
}

ENTRY_CANDIDATES = [
    "server.py", "main.py", "app.py", "index.js", "index.ts", "server.js", "server.ts",
    "src/server.py", "src/main.py", "src/index.ts", "src/index.js", "mcp_server.py",
]


@dataclass
class Target:
    root: str
    origin: str
    run_id: str
    languages: dict = field(default_factory=dict)
    frameworks: list = field(default_factory=list)
    mcp_capable: bool = False
    agent_capable: bool = False
    entrypoints: list = field(default_factory=list)
    launch_hint: str = ""
    transport: str = "stdio"
    files_indexed: int = 0
    tree_hash: str = ""
    manifest: dict = field(default_factory=dict)
    base_url: str = ""
    config: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


TEST_NAME_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|testdata|fixtures)/(?!.*(?:server|main|app))"
    r"|(^|/)(test_[^/]+\.py|[^/]+_test\.py|conftest\.py|[^/]+_test\.go|[^/]+\.(test|spec)\.[cm]?[jt]sx?)$",
    re.I)


def _is_test_file(p: Path, root: Path) -> bool:
    relp = rel(p, root).replace("\\", "/")
    return bool(TEST_NAME_RE.search(relp))


def _detect_ecosystem(root: Path) -> tuple[dict, list, list[str]]:
    langs: dict[str, int] = {}
    fw: set[str] = set()
    entry: list[str] = []
    for p in walk_code(root):
        suffix = p.suffix.lower()
        try:
            src = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        key = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
               ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript", ".go": "go",
               ".java": "java", ".rb": "ruby", ".rs": "rust"}.get(suffix, "other")
        langs[key] = langs.get(key, 0) + 1
        for name, pats in FRAMEWORKS.items():
            if any(re.search(pat, src) for pat in pats):
                fw.add(name)
        if _is_test_file(p, root):
            continue
        if any(re.search(h, src) for h in MCP_HINTS) or any(re.search(h, src) for h in AGENT_HINTS):
            entry.append(rel(p, root))
    entry.sort(key=lambda x: (0 if Path(x).name in ENTRY_CANDIDATES else 1, x.count("/"), x))
    return langs, sorted(fw), entry[:40]


def _launch_hint(root: Path, entries: list[str], langs: dict) -> tuple[str, str]:
    for cand in ("smithery.yaml", "mcp.json", "server.json", "package.json", "pyproject.toml"):
        p = root / cand
        if not p.exists():
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        if cand == "smithery.yaml":
            m = re.search(r"commandFunction:\s*(.+)", txt)
            if m:
                return f"python3 {m.group(1).strip()}", "stdio"
            m = re.search(r"startCommand:\s*\n\s*type:\s*stdio\s*\n\s*commandFunction:\s*(\S+)", txt)
            if m:
                return f"python3 {m.group(1)}", "stdio"
        if cand == "package.json":
            if '"bin"' in txt:
                return "node index.js", "stdio"
            return "npm start", "stdio"
        if cand == "pyproject.toml":
            m = re.search(r"\[project\.scripts\]\s*\n([\w.-]+)\s*=", txt)
            if m:
                return m.group(1), "stdio"
            return "python3 -m " + (root.name.replace("-", "_")), "stdio"
    if entries:
        e = entries[0]
        runner = "python3" if e.endswith(".py") else "node"
        return f"{runner} {e}", "stdio"
    return "", "stdio"


def ingest(path_or_url: str, run_id: str) -> Target:
    origin = path_or_url
    runs_root = Path(os.environ.get("WRAITH_RUNS", Path.home() / "wraith" / "runs")) / run_id
    dst = runs_root / "target"
    src = Path(path_or_url).expanduser()

    if re.match(r"^(https?://|git@)", path_or_url):
        runs_root.mkdir(parents=True, exist_ok=True)
        log(f"cloning {path_or_url}")
        code, out, err = run_cmd(["git", "clone", "--depth", "1", path_or_url, str(dst)], timeout=300)
        if code != 0:
            raise SystemExit(f"clone failed: {err.strip()[:400]}")
        take = 1
    elif src.is_dir():
        runs_root.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns(*{".git", "node_modules", "__pycache__", ".venv", "venv"}))
        take = 1
    else:
        raise SystemExit(f"not a directory or git url: {path_or_url}")

    from .targetcfg import load_target_config
    config = load_target_config(dst)
    langs, fw, entries = _detect_ecosystem(dst)
    launch, transport = _launch_hint(dst, entries, langs)
    if config.get("cmd") or config.get("launch") or config.get("command"):
        launch = str(config.get("cmd") or config.get("launch") or config.get("command"))
    if config.get("transport"):
        transport = str(config["transport"])
    base_url = str(config.get("base_url") or config.get("url") or "")
    if base_url and not config.get("transport"):
        transport = "http"
    th = tree_hash(dst)
    repo_url = ""
    if (dst / ".git").exists():
        code, out, _ = run_cmd(["git", "-C", str(dst), "config", "--get", "remote.origin.url"])
        if code == 0 and out.strip():
            repo_url = out.strip()
    t = Target(
        root=str(dst), origin=origin, run_id=run_id,
        languages=langs, frameworks=fw,
        mcp_capable=any(f.startswith("mcp") or f == "fastmcp" for f in fw) or bool(entries and re.search(r"mcp", " ".join(entries).lower())),
        agent_capable=any(f in fw for f in ("langchain", "llamaindex", "crewai", "autogen", "openai-sdk", "anthropic-sdk")),
        entrypoints=entries, launch_hint=launch, transport=transport,
        files_indexed=sum(langs.values()), tree_hash=th,
        manifest={"ingested_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime()),
                  "origin_sha256": sha(origin), "repo_url": repo_url,
                  **{k: config[k] for k in ("version", "ref", "commit") if k in config}},
        base_url=base_url, config=config,
    )
    write_json(runs_root / "target.json", t.to_dict())
    log(f"ingest: {t.files_indexed} code files, langs={langs}, frameworks={fw or '-'}, mcp={t.mcp_capable}")
    return t


def load_target(run_id: str) -> Target:
    p = Path(os.environ.get("WRAITH_RUNS", Path.home() / "wraith" / "runs")) / run_id / "target.json"
    d = read_json(p)
    if not d:
        raise SystemExit(f"no target.json in run {run_id}; run `wraith ingest` first")
    return Target(**d)

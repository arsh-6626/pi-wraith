"""Boot ladder: get an arbitrary repo to actually serve MCP, or die trying.

The #1 place prototypes give up is "the target didn't start". That is not a
conclusion, it is a missing strategy. This module tries a ladder of launch
strategies, traces missing imports, synthesizes dependency stubs, and ships a
vendored `mcp` protocol shim so FastMCP-based servers run with no install step.

Every attempt is recorded. Failure is a list of exhausted strategies, never a
sentence.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .mcp import McpClient, McpError
from .sandbox import Sandbox
from .util import log

SHIM_DIR = Path(__file__).parent / "shims"
PROTECTED = {"mcp", "fastmcp", "modelcontextprotocol"}

MISSING_RE = re.compile(r"ModuleNotFoundError: No module named '([^']+)'")
IMPORT_ERR_RE = re.compile(r"(?:ImportError|ModuleNotFoundError): (.+)")


@dataclass
class Attempt:
    strategy: str
    argv: list[str]
    cwd: str
    ok: bool
    stage: str
    detail: str = ""
    stderr_tail: str = ""
    duration_s: float = 0.0
    tools: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class BootResult:
    ok: bool = False
    client: McpClient | None = None
    argv: list[str] = field(default_factory=list)
    cwd: str = ""
    strategy: str = ""
    server_info: dict = field(default_factory=dict)
    tools: list[dict] = field(default_factory=list)
    attempts: list[Attempt] = field(default_factory=list)
    stubs: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok, "argv": list(self.argv), "cwd": self.cwd,
            "strategy": self.strategy, "server_info": self.server_info,
            "tools": self.tools, "attempts": [a.to_dict() for a in self.attempts],
            "stubs": list(self.stubs), "blockers": list(self.blockers),
        }


# ------------------------------------------------------------ candidates

def _module_name(root: Path, f: Path) -> str | None:
    rel_parts = list(f.relative_to(root).with_suffix("").parts)
    if rel_parts[-1] == "__init__":
        rel_parts = rel_parts[:-1]
    if not rel_parts:
        return None
    # a module path is only importable if every intermediate dir is a package
    pkg_dirs = rel_parts[:-1]
    for i in range(len(pkg_dirs)):
        d = root.joinpath(*pkg_dirs[: i + 1])
        if not (d / "__init__.py").exists():
            return None
    return ".".join(rel_parts)


def candidates(root: Path, declared: str = "", entries: list[str] | None = None,
               extra_args: list[str] | None = None) -> list[tuple[str, list[str], str]]:
    """(strategy, argv, cwd) — ordered, deduped."""
    out: list[tuple[str, list[str], str]] = []
    seen: set[tuple] = set()
    extra_args = extra_args or ["."]

    def add(strategy: str, argv: list[str], cwd: Path = root) -> None:
        k = (tuple(argv), str(cwd))
        if k in seen or not argv:
            return
        seen.add(k)
        out.append((strategy, argv, str(cwd)))

    if declared:
        add("declared", declared.split(), root)

    # packages exposing a console-style `main` (src-layout or flat)
    for parent in (root, root / "src"):
        if not parent.is_dir():
            continue
        for pkg in sorted(parent.iterdir()):
            init = pkg / "__init__.py"
            if not pkg.is_dir() or not init.exists():
                continue
            try:
                src = init.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if re.search(r"^def main\s*\(", src, re.M):
                add("pkg-main", ["python3", "-c", f"from {pkg.name} import main; main()", *extra_args], root)
            elif re.search(r"^async def main\s*\(", src, re.M):
                add("pkg-main-async",
                    ["python3", "-c", f"import asyncio; from {pkg.name} import main; asyncio.run(main())", *extra_args],
                    root)

    for e in (entries or [])[:12]:
        p = root / e
        if not p.exists():
            continue
        if p.suffix == ".py":
            add("script", ["python3", e], root)
            mod = _module_name(root, p)
            if mod:
                add("module", ["python3", "-m", mod], root)
            if p.name == "__main__.py":
                add("main-entry", ["python3", str(p.parent)], root)
        elif p.suffix in (".js", ".mjs", ".cjs"):
            add("node", ["node", e], root)
        elif p.suffix == ".ts":
            add("tsx", ["npx", "-y", "tsx", e], root)

    # package entry points
    pj = root / "package.json"
    if pj.exists():
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            data = {}
        main = data.get("main")
        if main:
            add("pkg-main", ["node", main], root)
        for name, target in (data.get("bin") or {}).items() if isinstance(data.get("bin"), dict) else []:
            add("pkg-bin", ["node", target], root)

    for pat in ("**/__main__.py", "**/server.py", "**/mcp_server.py", "**/main.py", "**/index.js", "**/index.ts"):
        for p in sorted(root.glob(pat))[:4]:
            if any(part in {"node_modules", ".git", "tests", "test", "examples", "example", "docs"} for part in p.relative_to(root).parts[:-1]):
                continue
            rp = str(p.relative_to(root))
            if p.suffix == ".py":
                add("scan-py", ["python3", rp], root)
                mod = _module_name(root, p)
                if mod:
                    add("scan-mod", ["python3", "-m", mod], root)
            elif p.suffix in (".js", ".mjs"):
                add("scan-node", ["node", rp], root)
            elif p.suffix == ".ts":
                add("scan-ts", ["npx", "-y", "tsx", rp], root)
    return out


# ------------------------------------------------------------ stubs / shims

STUB_TMPL = '''"""wraith auto-stub for missing dependency {mod!r} (research shim)."""


class _Stub:
    def __init__(self, *a, **k): pass
    def __call__(self, *a, **k): return _Stub()
    def __getattr__(self, n): return _Stub()
    def __getitem__(self, k): return _Stub()
    def __setitem__(self, k, v): pass
    def __iter__(self): return iter(())
    def __len__(self): return 0
    def __bool__(self): return True
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def __mro_entries__(self, bases): return (object,)
    def __repr__(self): return "<wraith-stub {mod}>"


def __getattr__(name):
    if name.startswith("__"):
        raise AttributeError(name)
    return type(name, (_Stub,), {{}})
'''


def make_stub(stubs_dir: Path, mod: str) -> Path:
    top = mod.split(".")[0]
    d = stubs_dir / top
    d.mkdir(parents=True, exist_ok=True)
    init = d / "__init__.py"
    if not init.exists():
        init.write_text(STUB_TMPL.format(mod=top), encoding="utf-8")
    # nested module path: create submodule packages that delegate to the stub
    if "." in mod:
        cur = d
        for part in mod.split(".")[1:]:
            cur = cur / part
            cur.mkdir(parents=True, exist_ok=True)
            (cur / "__init__.py").write_text(
                "import sys as _sys\n"
                f"_root = _sys.modules.get({top!r})\n"
                "if _root is not None:\n"
                "    globals().update({k: getattr(_root, k) for k in dir(_root) if not k.startswith('__')})\n"
                "def __getattr__(name):\n"
                "    return getattr(_root, name)\n",
                encoding="utf-8")
    return d


def install_shim(stubs_dir: Path, mod: str) -> list[str]:
    """Copy our vendored protocol shim in place of the missing MCP SDK."""
    installed = []
    root = SHIM_DIR / mod.split(".")[0]
    if not root.exists():
        return installed
    dst = stubs_dir / root.name
    if dst.exists():
        return installed          # never clobber a shim that is already in place
    shutil.copytree(root, dst)
    installed.append(dst.name)
    return installed


# ------------------------------------------------------------ boot

def _try_start(argv: list[str], cwd: Path, sandbox: Sandbox, timeout: float = 20.0) -> tuple[bool, McpClient | None, str, float]:
    import time
    t0 = time.time()
    client = McpClient(argv=argv, cwd=cwd, sandbox=sandbox, timeout=timeout)
    try:
        client.start()
        return True, client, "", round(time.time() - t0, 2)
    except (McpError, OSError, Exception) as e:  # noqa: BLE001 - never let boot crash
        detail = str(e)
        try:
            client.stop()
        except Exception:
            pass
        return False, None, detail, round(time.time() - t0, 2)


def boot(root: Path, declared: str, entries: list[str], sandbox: Sandbox,
         max_rounds: int = 10, quiet: bool = False) -> BootResult:
    res = BootResult()
    stubs_dir = sandbox.root / "stubs"
    stubs_dir.mkdir(parents=True, exist_ok=True)
    # src-layout repos are the norm; make them importable without an install
    extra_paths = [stubs_dir]
    for cand in ("src", "lib", "."):
        p = root / cand
        if p.is_dir():
            extra_paths.append(p)
    cands = candidates(root, declared, entries, [str(sandbox.root / "work")])
    if not cands:
        cands = [("fallback-scan", ["python3", "-c", "import sys; print('no entrypoint')"], str(root))]

    for rnd in range(max_rounds):
        missing: set[str] = set()
        for strategy, argv, cwd in cands:
            env_extra = {"PYTHONPATH": os.pathsep.join([str(p) for p in extra_paths] + [os.environ.get("PYTHONPATH", "")])}
            sandbox.env_extra.update(env_extra)
            ok, client, detail, dur = _try_start(argv, Path(cwd), sandbox)
            att = Attempt(strategy=strategy, argv=argv, cwd=cwd, ok=ok,
                          stage=f"round{rnd}", detail=detail[:400],
                          duration_s=dur,
                          tools=[t.get("name", "") for t in (client.tools if client else [])])
            res.attempts.append(att)
            if ok and client:
                res.ok, res.client, res.argv, res.cwd, res.strategy = True, client, argv, cwd, strategy
                res.server_info, res.tools = client.server_info, client.tools
                log(f"boot: {strategy} -> {argv} tools={att.tools}" if not quiet else "", quiet)
                return res
            for m in MISSING_RE.findall(detail):
                missing.add(m)
            if "No module named" not in detail and "ModuleNotFoundError" not in detail:
                continue

        if not missing:
            break
        progressed = False
        for mod in sorted(missing):
            top = mod.split(".")[0]
            if top in PROTECTED:
                installed = install_shim(stubs_dir, mod)
                if installed:
                    res.stubs.append(f"shim:{mod}")
                    progressed = True
                # the shim implements the common SDK surface, not all of it:
                # synthesize any missing submodule inside the shim tree
                sub = stubs_dir.joinpath(*mod.split("."))
                if not sub.exists():
                    sub.mkdir(parents=True, exist_ok=True)
                    (sub / "__init__.py").write_text(STUB_TMPL.format(mod=mod), encoding="utf-8")
                    res.stubs.append(f"shim-sub:{mod}")
                    progressed = True
                continue
            pkg = stubs_dir / top
            before = set(pkg.rglob("*.py")) if pkg.exists() else set()
            make_stub(stubs_dir, mod)
            after = set(pkg.rglob("*.py")) if pkg.exists() else set()
            res.stubs.append(f"stub:{mod}")
            if after - before:
                progressed = True
        if not progressed:
            break
        log(f"boot: synthesized {sorted(missing)}; retrying")

    # record the honest barrier, with the full strategy matrix already in attempts
    res.blockers = sorted({f"{a.strategy}: {a.detail[:160]}" for a in res.attempts if not a.ok})[-12:]
    return res


def probe_http(url: str, timeout: float = 10.0) -> dict:
    """Fallback transport: HTTP/SSE MCP endpoints (JSON-RPC over POST)."""
    import urllib.request
    payload = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                          "clientInfo": {"name": "wraith", "version": "0.1"}}}
    try:
        req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json",
                                              "Accept": "application/json, text/event-stream"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
        return {"ok": True, "body": body[:4000], "url": url}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)[:400], "url": url}

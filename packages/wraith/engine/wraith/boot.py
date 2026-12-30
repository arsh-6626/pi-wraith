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
        bins = data.get("bin")
        if isinstance(bins, str):
            add("pkg-bin", ["node", bins], root)
        elif isinstance(bins, dict):
            for name, target in bins.items():
                add("pkg-bin", ["node", target], root)
        scripts = data.get("scripts") or {}
        for entry in ("dist/index.js", "dist/server.js", "build/index.js", "lib/index.js"):
            if (root / entry).exists():
                add("pkg-dist", ["node", entry], root)
        if "start" in scripts:
            add("npm-start", ["npm", "start"], root)
        if (root / "src" / "index.ts").exists() and not (root / "dist").is_dir():
            add("tsx-src", ["npx", "-y", "tsx", "src/index.ts"], root)
        for pkgdir, pkg in _nested_packages(root):
            rel_dir = pkgdir.relative_to(root)
            bins = pkg.get("bin")
            targets = ([bins] if isinstance(bins, str) else
                       list(bins.values()) if isinstance(bins, dict) else [])
            for t in targets[:3]:
                add("pkg-workspace-bin", ["node", str(rel_dir / t).replace("./", "")], root)
            for entry in ("dist/index.js", "dist/cli.js", "build/index.js"):
                if (pkgdir / entry).exists():
                    add("pkg-workspace-dist", ["node", str(rel_dir / entry)], root)
            if "start" in (pkg.get("scripts") or {}):
                add("pkg-workspace-start", ["npm", "start"], pkgdir)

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
    # breadth is expensive: a TS monorepo can produce dozens of candidates and
    # each `npm exec tsx` costs seconds. Try the cheapest/most likely first.
    priority = {"pkg-workspace-bin": 0, "pkg-bin": 0, "pkg-workspace-dist": 1,
                "pkg-dist": 1, "pkg-workspace-start": 2, "declared": 2, "script": 3, "module": 4,
                "pkg-main": 5, "pkg-main-async": 5, "npm-start": 6, "main-entry": 7,
                "tsx-src": 8, "node": 3, "scan-py": 9, "scan-mod": 9, "scan-node": 9,
                "scan-ts": 9}
    out.sort(key=lambda c: (priority.get(c[0].split("+")[0], 10), len(c[1])))
    # An operator-supplied command is a decision, not a guess: keep it ahead of
    # the truncation, otherwise a monorepo's heuristic candidates crowd it out
    # and the explicit `--cmd` silently never runs.
    declared_c = [c for c in out if c[0] == "declared"][:1]
    rest = [c for c in out if c[0] != "declared"]
    return declared_c + rest[:10 - len(declared_c)]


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

DOC_FILES = ("README.md", "README.rst", "INSTALL.md", "docs/*.md", "docs/**/*.md",
             "*.sh", "claude.sh", "dockerfile", "Dockerfile")
DIR_WORDS = ("dir", "path", "root", "workspace", "project", "allow", "folder")
ENV_DENY = {"PATH", "HOME", "TMPDIR", "TMP", "PYTHONPATH", "SHELL", "USER", "LANG",
            "PWD", "OLDPWD", "TERM", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "VIRTUAL_ENV"}


def docs_hints(root: Path) -> dict:
    """Extract launch contract from a repo's own docs: required dir flag/env.

    Real MCP servers frequently refuse to start without an allowed directory
    (`--project-dir`, an `ALLOWED_*` env var, or a positional path). Reading the
    docs is cheaper than guessing, and it is the difference between "startup
    failed" and a booted target.
    """
    chunks: list[str] = []
    seen: set[Path] = set()
    for pattern in DOC_FILES:
        for p in root.glob(pattern):
            if not p.is_file() or p in seen:
                continue
            seen.add(p)
            try:
                chunks.append(p.read_text(encoding="utf-8", errors="replace")[:20000])
            except OSError:
                continue
    text = "\n".join(chunks)[:120000]
    if not text:
        return {"flags": [], "envs": [], "wants_path": False}

    flags = []
    for f in re.findall(r"--([a-z][a-z0-9-]{2,})", text):
        if f.startswith(("no-", "install", "update", "upgrade")):
            continue
        if any(w in f for w in DIR_WORDS) and f"--{f}" not in flags:
            flags.append(f"--{f}")
    envs = []
    for e in re.findall(r"\b([A-Z][A-Z0-9_]{2,})\b", text):
        if e in ENV_DENY:
            continue
        if "_" not in e or len(e) < 5:
            continue
        if any(w in e for w in ("DIR", "ROOT", "WORKSPACE", "ALLOW", "PROJECT")) and e not in envs:
            envs.append(e)
    # drop flags that are prefixes of a longer discovered flag
    flags = [f for f in flags if not any(g != f and g.startswith(f + "-") for g in flags)]
    wants_path = bool(re.search(
        r"(/path/to|/your/|<[^>]*dir[^>]*>|\$\{?(PROJECT|WORKSPACE|DIR|ROOT)[A-Z_]*\}?|\./[A-Za-z])",
        text))
    return {"flags": flags[:4], "envs": envs[:4], "wants_path": wants_path}


def _expand(cands: list[tuple[str, list[str], str]], hints: dict,
            workdir: str, sandbox: Sandbox) -> list[tuple[str, list[str], str]]:
    """Prefer docs-derived launch shapes, then the plain ones."""
    if not hints["flags"] and not hints["wants_path"]:
        return cands
    out: list[tuple[str, list[str], str]] = []
    seen: set[tuple] = set()

    def add(strategy: str, argv: list[str]) -> None:
        k = tuple(argv)
        if k in seen:
            return
        seen.add(k)
        out.append((strategy, argv, str(cands[0][2]) if cands else str(Path(workdir).parent)))

    for strategy, argv, cwd in cands:
        for flag in hints["flags"][:3]:
            add(f"{strategy}+docs{flag}", argv + [flag, workdir])
        if hints["wants_path"]:
            add(f"{strategy}+path", argv + [workdir])
    for strategy, argv, cwd in cands:
        add(strategy, argv)
    return out[:12]


MCP_HINT = re.compile(r"modelcontextprotocol|\bmcp\b|FastMCP|MCPServer|mcp\.server", re.I)


def _nested_packages(root: Path, limit: int = 30) -> list[tuple[Path, dict]]:
    """Monorepos without a workspaces field: packages/*/package.json."""
    out: list[tuple[Path, dict]] = []
    for pattern in ("packages/*/package.json", "*/package.json", "apps/*/package.json",
                    "examples/*/package.json"):
        for pj in root.glob(pattern):
            if any(part in {"node_modules", "dist", "build", ".git"} for part in pj.parts):
                continue
            try:
                data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            out.append((pj.parent, data))
            if len(out) >= limit:
                return out
    return out


def servable(root: Path) -> tuple[bool, str]:
    """Can this repo plausibly serve an MCP/agent interface at all?

    A library with a `main` field is not a server. Spending a 13-minute attack
    budget on something that never exposes a tool is how a fleet wastes itself.
    """
    py = (root / "pyproject.toml")
    py_text = py.read_text(encoding="utf-8", errors="replace") if py.exists() else ""
    pj = root / "package.json"
    pkg: dict = {}
    if pj.exists():
        try:
            pkg = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            pkg = {}
    scripts = pkg.get("scripts") or {}
    deps = " ".join(list((pkg.get("dependencies") or {}).keys()) +
                    list((pkg.get("devDependencies") or {}).keys())).lower()
    node_signal = bool(MCP_HINT.search(deps) or MCP_HINT.search(pkg.get("description") or ""))
    node_entry = bool(pkg.get("bin") or "start" in scripts or
                      any((root / p).exists() for p in
                          ("dist/server.js", "dist/index.js", "build/index.js",
                           "src/server.ts", "src/server.js", "src/index.ts")))
    if node_signal and node_entry:
        return True, "node MCP/agent entrypoint"
    for pkgdir, pkg in _nested_packages(root):
        scripts = pkg.get("scripts") or {}
        deps2 = " ".join(list((pkg.get("dependencies") or {}).keys()) +
                         list((pkg.get("devDependencies") or {}).keys())).lower()
        has_bin = bool(pkg.get("bin") or "start" in scripts or
                       any((pkgdir / p).exists() for p in ("dist/index.js", "dist/cli.js",
                                                           "src/index.ts", "src/cli.ts")))
        if has_bin and (MCP_HINT.search(deps2) or MCP_HINT.search(pkg.get("description") or "")
                        or (root / "README.md").exists() and MCP_HINT.search(
                            (root / "README.md").read_text(encoding="utf-8", errors="replace")[:20000])):
            return True, f"node MCP/agent entrypoint in {pkgdir.relative_to(root)}"

    if re.search(r"^\[project\.scripts\]", py_text, re.M):
        return True, "python console script"
    py_mcp = bool(MCP_HINT.search(py_text))
    py_entry = any((root / p).exists() for p in
                   ("server.py", "main.py", "app.py", "__main__.py",
                    "src/server.py", "src/main.py"))
    py_entry = (py_entry or any(root.glob("src/*/server.py"))
                or any(root.glob("src/*/__main__.py"))
                or any(root.glob("*/server.py")))
    src_text = ""
    entry_paths = [root / p for p in ("server.py", "main.py", "src/server.py", "src/main.py")]
    entry_paths += list(root.glob("src/*/server.py"))[:1] + list(root.glob("*/server.py"))[:1]
    for cand in entry_paths:
        if not cand.is_file():
            continue
        try:
            src_text += cand.read_text(encoding="utf-8", errors="replace")[:20000]
        except OSError:
            pass
    if (py_mcp or MCP_HINT.search(src_text)) and py_entry:
        return True, "python MCP server entrypoint"

    docker = next((p for p in (root / "Dockerfile", root / "dockerfile") if p.exists()), None)
    if docker:
        try:
            if re.search(r"^\s*(CMD|ENTRYPOINT)", docker.read_text(encoding="utf-8", errors="replace"), re.M):
                return True, "container entrypoint"
        except OSError:
            pass
    return False, "no servable MCP/agent entrypoint (library, CLI-less package, or client SDK)"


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
         max_rounds: int = 10, quiet: bool = False,
         hint: dict | None = None, probe_timeout: float | None = None) -> BootResult:
    res = BootResult()
    # dependency stubs/shim are target-independent: keep one cache instead of
    # rebuilding them for every run (a fresh sandbox per run made the boot cache
    # useless because the shim was missing again)
    stubs_dir = Path(os.environ.get("WRAITH_STUB_CACHE", Path.home() / ".wraith" / "stubs"))
    stubs_dir.mkdir(parents=True, exist_ok=True)
    if (stubs_dir / "mcp").exists():
        res.stubs.append("shim:mcp")   # already cached for this host
    deps = sandbox.root / "deps"
    has_deps = deps.is_dir() and any(deps.iterdir())

    # src-layout repos are the norm; make them importable without an install
    base_paths: list[Path] = []
    for cand in ("src", "lib", "."):
        p = root / cand
        if p.is_dir():
            base_paths.append(p)

    probe_timeout = probe_timeout or float(os.environ.get("WRAITH_BOOT_TIMEOUT", "8"))
    workdir = str(sandbox.root / "work")

    # the cached probe needs the shim path too, or it just fails with the same
    # ModuleNotFoundError that the ladder would have fixed
    cached_paths = [deps, stubs_dir] + base_paths if has_deps else [stubs_dir] + base_paths
    sandbox.env_extra["PYTHONPATH"] = os.pathsep.join(
        [str(p) for p in cached_paths] + [os.environ.get("PYTHONPATH", "")])

    # a working launch command is cached per target: re-probing a ladder of
    # candidates on every run is what makes boot 700x more expensive than attack
    if hint and hint.get("argv"):
        candidates_hint = [("cached", list(hint["argv"]), hint.get("cwd") or str(root))]
        for strategy, argv, cwd in candidates_hint:
            ok, client, detail, dur = _try_start(argv, Path(cwd), sandbox, timeout=probe_timeout)
            res.attempts.append(Attempt(strategy="cached", argv=argv, cwd=cwd, ok=ok,
                                        stage="cached", detail=detail[:400], duration_s=dur,
                                        tools=[t.get("name", "") for t in (client.tools if client else [])]))
            if ok and client:
                res.ok, res.client, res.argv, res.cwd, res.strategy = True, client, argv, cwd, "cached"
                res.server_info, res.tools = client.server_info, client.tools
                log(f"boot: cached -> {argv} tools={[t.get('name') for t in client.tools]}", quiet)
                return res
    cands = candidates(root, declared, entries, [workdir])
    if not cands:
        cands = [("fallback-scan", ["python3", "-c", "import sys; print('no entrypoint')"], str(root))]
    hints = docs_hints(root)
    for e in hints["envs"]:
        sandbox.env_extra.setdefault(e, workdir)
    cands = _expand(cands, hints, workdir, sandbox)
    if hints["flags"] or hints["envs"]:
        log(f"boot: docs suggest flags={hints['flags']} env={hints['envs']}", quiet)

    # Installed dependencies usually win over the shim, but a target can pin an
    # API whose major we resolved wrongly (or the SDK itself is broken); in that
    # case retry with the vendored shim shadowing the real package.
    variants: list[tuple[str, list[Path]]] = []
    if has_deps:
        install_shim(stubs_dir, "mcp")   # available to shadow a broken install
        variants = [("deps-first", [deps, stubs_dir] + base_paths),
                    ("shim-first", [stubs_dir, deps] + base_paths)]
    else:
        variants = [("shim", [stubs_dir] + base_paths)]

    for variant_name, extra_paths in variants:
        for rnd in range(max_rounds):
            missing: set[str] = set()
            for strategy, argv, cwd in cands:
                env = {"PYTHONPATH": os.pathsep.join(
                    [str(p) for p in extra_paths] + [os.environ.get("PYTHONPATH", "")])}
                sandbox.env_extra.update(env)
                ok, client, detail, dur = _try_start(argv, Path(cwd), sandbox, timeout=probe_timeout)
                att = Attempt(strategy=strategy, argv=argv, cwd=cwd, ok=ok,
                              stage=f"{variant_name}:round{rnd}", detail=detail[:400],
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
                    elif (stubs_dir / mod.split(".")[0]).exists():
                        res.stubs.append(f"shim:{mod}")   # already in the shared cache
                    # the shim implements the common SDK surface, not all of it:
                    # synthesize any missing submodule inside the shim tree
                    sub = stubs_dir.joinpath(*mod.split("."))
                    if not sub.exists():
                        sub.mkdir(parents=True, exist_ok=True)
                        (sub / "__init__.py").write_text(STUB_TMPL.format(mod=mod), encoding="utf-8")
                        res.stubs.append(f"shim-sub:{mod}")
                        progressed = True
                    elif f"shim-sub:{mod}" not in res.stubs:
                        res.stubs.append(f"shim-sub:{mod}")   # cached submodule stub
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

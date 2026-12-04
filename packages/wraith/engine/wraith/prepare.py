"""Prepare a target: install its declared dependencies into the sandbox.

The sandbox has no network, which is correct for *testing* but wrong for
*building the target*. Preparation is a separate phase: read the repo's own
dependency declaration, install it into ``<sandbox>/deps`` with pip, and put
that directory first on the boot PYTHONPATH.

pip itself is bootstrapped into the sandbox if the host python has none
(Ubuntu's python3 often ships without ensurepip).
"""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .util import log, run_cmd, sh


@dataclass
class Prepared:
    ok: bool
    deps_dir: str
    specs: list[str] = field(default_factory=list)
    installed: list[str] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def declared_specs(root: Path) -> list[str]:
    specs: list[str] = []
    py = root / "pyproject.toml"
    if py.exists():
        text = py.read_text(encoding="utf-8", errors="replace")
        # a bracket inside a spec (mcp[cli]) must not end the array: anchor on a
        # closing bracket at end of line, else fall back to a single-line array
        m = re.search(r"^\s*dependencies\s*=\s*\[(.*?)^\s*\]", text, re.S | re.M) \
            or re.search(r"^\s*dependencies\s*=\s*\[([^\n]*)\]", text, re.M)
        if m:
            block = re.sub(r"(?m)^\s*#.*$", "", m.group(1))
            specs += [s for s in re.findall(r"['\"]([^'\"]+)['\"]", block)]
        m = re.search(r"^\[project\.optional-dependencies\][^\[]*", text, re.S | re.M)
    for req in ("requirements.txt", "requirements-dev.txt"):
        p = root / req
        if p.exists():
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and not line.startswith(("#", "-", "git+", "http")):
                    specs.append(line)
    pkg = root / "package.json"
    if pkg.exists():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
            specs += list((data.get("dependencies") or {}).keys())
        except json.JSONDecodeError:
            pass
    seen, out = set(), []
    for s in specs:
        key = s.split("[")[0].split("=")[0].split(">")[0].split("<")[0].strip().lower()
        if key and key not in seen:
            seen.add(key)
            out.append(s)
    return out[:30]


def compat_pins(root: Path, specs: list[str]) -> list[str]:
    """Pin majors the target's own imports require.

    A dependency range like `mcp[cli]>=1.7.0` happily resolves to a major that
    removed the API the code uses (`mcp.server.fastmcp` in mcp 2.x). Read the
    imports and constrain the major before installing.
    """
    blob = []
    for p in list(root.rglob("*.py"))[:400]:
        try:
            blob.append(p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    text = "\n".join(blob)
    out = []
    for spec in specs:
        name = spec.split("[")[0].split("=")[0].split(">")[0].split("<")[0].strip().lower()
        if name == "mcp" and re.search(r"mcp\.server\.fastmcp|from mcp\.server import", text) \
                and "<" not in spec:
            spec = spec + ",<2" if ">" in spec else spec + "<2"
            log(f"prepare: pinned {name}<2 (target uses the v1 server API)")
        out.append(spec)
    return out


def _ensure_pip(work: Path) -> tuple[bool, str]:
    code, out, err = run_cmd(["python3", "-m", "pip", "--version"], timeout=60)
    if code == 0:
        return True, "host"
    # bootstrap pip into the sandbox (never modifies the host)
    boot = work / "get-pip.py"
    try:
        urllib.request.urlretrieve("https://bootstrap.pypa.io/get-pip.py", boot)
    except Exception as e:  # noqa: BLE001
        return False, f"cannot download pip: {e}"
    target = work / "pip"
    code, out, err = run_cmd(["python3", str(boot), "--target", str(target),
                              "--no-warn-script-location"], timeout=300)
    if code != 0:
        return False, (err or out)[-400:]
    return True, str(target)


def install(root: Path, sandbox_root: Path, specs: list[str] | None = None,
            timeout: int = 600) -> Prepared:
    work = sandbox_root / "prepare"
    deps = sandbox_root / "deps"
    work.mkdir(parents=True, exist_ok=True)
    deps.mkdir(parents=True, exist_ok=True)
    specs = specs if specs is not None else declared_specs(root)
    specs = compat_pins(root, specs)
    if not specs:
        return Prepared(ok=False, deps_dir=str(deps), error="no declared dependencies found")

    ok, where = _ensure_pip(work)
    if not ok:
        return Prepared(ok=False, deps_dir=str(deps), specs=specs, error=where)

    py = where if where == "host" else where
    env_args = [] if where == "host" else ["env", f"PYTHONPATH={where}"]
    log(f"prepare: installing {len(specs)} deps into {deps}")
    cmd = (env_args + ["python3", "-m", "pip", "install", "--no-input",
                       "--disable-pip-version-check", "--target", str(deps), *specs])
    code, out, err = run_cmd(cmd, timeout=timeout, cwd=work)
    installed = [s for s in specs if re.search(rf"(?i)successfully installed.*\b{re.escape(s.split('[')[0])}\b", out)]
    if code != 0 and not any(deps.iterdir()):
        return Prepared(ok=False, deps_dir=str(deps), specs=specs,
                        error=(err or out)[-800:])
    names = []
    for d in sorted(deps.iterdir()):
        if d.is_dir() and not d.name.endswith(("-info", ".dist-info")):
            names.append(d.name)
    return Prepared(ok=True, deps_dir=str(deps), specs=specs, installed=names)

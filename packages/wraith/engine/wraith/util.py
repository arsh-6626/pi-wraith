"""Shared helpers: ids, hashing, process execution, sandbox-free utilities."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Iterable, Iterator

RUNS = Path(os.environ.get("WRAITH_RUNS", Path.home() / "wraith" / "runs")).resolve()


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def uid(prefix: str = "run", n: int = 6) -> str:
    h = hashlib.sha256(f"{prefix}:{time.time_ns()}:{os.getpid()}".encode()).hexdigest()
    return f"{prefix}-{time.strftime('%Y%m%d-%H%M%S')}-{h[:n]}"


def sha(b: bytes | str) -> str:
    if isinstance(b, str):
        b = b.encode()
    return hashlib.sha256(b).hexdigest()


def short(h: str, n: int = 12) -> str:
    return h[:n]


def jsonl(path: Path, records: Iterable[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def read_json(path: Path, default: Any = None) -> Any:
    """Tolerant read: a run may be mid-write when another command reads it."""
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def rel(p: Path, root: Path) -> str:
    try:
        return str(p.relative_to(root))
    except ValueError:
        return str(p)


BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".tar", ".bz2", ".xz", ".7z", ".so", ".dylib", ".dll", ".exe", ".bin",
    ".wasm", ".pt", ".pth", ".onnx", ".mp4", ".mp3", ".wav", ".lock",
}
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".mypy_cache", ".pytest_cache", "target", "vendor", ".next", "coverage",
}
CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".java", ".rb", ".rs"}


def walk_code(root: Path, max_bytes: int = 400_000) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix.lower() not in CODE_EXT:
                continue
            try:
                if p.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            yield p


def tree_hash(root: Path, limit: int = 5000) -> str:
    h = hashlib.sha256()
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            try:
                st = p.stat()
            except OSError:
                continue
            h.update(f"{p.relative_to(root)}|{st.st_size}|{st.st_mtime_ns}\n".encode())
            n += 1
            if n >= limit:
                break
        if n >= limit:
            break
    return h.hexdigest()


def run_cmd(argv: list[str], cwd: Path | None = None, env: dict | None = None,
            timeout: int = 120, stdin: bytes | None = None) -> tuple[int, str, str]:
    try:
        p = subprocess.run(argv, cwd=str(cwd) if cwd else None, env=env,
                           input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except FileNotFoundError as e:
        return 127, "", str(e)
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"


def sh(cmd: str) -> tuple[int, str, str]:
    return run_cmd(["/bin/sh", "-c", cmd])


@dataclass
class Fact:
    kind: str          # source | sink | context | sanitizer
    name: str          # rule name, e.g. subprocess_exec
    file: str
    line: int
    text: str
    scope: str = ""    # enclosing function/class if known
    meta: dict = field(default_factory=dict)

    def key(self) -> tuple:
        return (self.kind, self.name, self.file, self.line)


@dataclass
class Finding:
    id: str
    ingress: Fact
    sink: Fact
    path: list[Fact]
    score: float
    boundary: str
    rationale: str = ""
    confirmed: bool = False
    proof_level: str = "P0"

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


def log(msg: str, quiet: bool = False) -> None:
    if not quiet:
        print(f"[wraith] {msg}", file=sys.stderr, flush=True)


SAFE_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def slug(s: str, n: int = 48) -> str:
    return SAFE_RE.sub("-", s).strip("-")[:n] or "x"


def require_lab_or_auth(lab: bool, authorized: str | None) -> str:
    if lab:
        return "lab"
    if not authorized:
        raise SystemExit(
            "refusing to run: pass --lab for bundled fixtures, or --authorized <owner/ticket> "
            "for a target you own or have written permission to test"
        )
    return authorized

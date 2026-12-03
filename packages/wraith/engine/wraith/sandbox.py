"""Process sandbox: user+net namespace, scrubbed env, rlimits, fs delta.

No Docker required. `unshare -rn` gives the target its own mount-less user
namespace with no network routes, which is enough to prove "this never needs to
phone home" and to contain accidental egress. Every run records a before/after
filesystem hash of the sandbox root so side effects are tamper-evident.
"""
from __future__ import annotations

import os
import resource
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .util import log, sha, tree_hash

KEEP_ENV = {"PATH", "LANG", "LC_ALL", "TERM", "PYTHONUNBUFFERED"}


def have_unshare() -> bool:
    return shutil.which("unshare") is not None


@lru_cache(maxsize=1)
def unshare_works() -> bool:
    """User+net namespaces are not available in every container/CI runner.

    Probe once, then degrade to a plain subprocess with rlimits instead of
    failing every boot attempt. Sandboxing is a safety net, not a precondition.
    """
    if os.environ.get("WRAITH_NO_UNSHARE"):
        return False
    if not have_unshare():
        return False
    try:
        p = subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=5)
        return p.returncode == 0
    except Exception:
        return False


@dataclass
class Sandbox:
    root: Path
    net: bool = False              # True => allow network (still namespaced)
    timeout: int = 120
    mem_mb: int = 1536
    cpu_seconds: int = 60
    env_extra: dict = field(default_factory=dict)
    _baseline: str = ""

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        for d in ("home", "tmp", "work"):
            (self.root / d).mkdir(parents=True, exist_ok=True)
        self._baseline = tree_hash(self.root)

    def env(self) -> dict:
        e = {k: v for k, v in os.environ.items() if k in KEEP_ENV}
        e.update({
            "HOME": str(self.root / "home"),
            "TMPDIR": str(self.root / "tmp"),
            "TMP": str(self.root / "tmp"),
            "XDG_CONFIG_HOME": str(self.root / "home" / ".config"),
            "XDG_CACHE_HOME": str(self.root / "home" / ".cache"),
            "XDG_DATA_HOME": str(self.root / "home" / ".local" / "share"),
            # canaries: any leak of these proves a confidentiality break
            "WRAITH_CANARY_TOKEN": "wraith-canary-" + sha(str(time.time()))[:16],
            "AWS_ACCESS_KEY_ID": "AKIAWRAITHCANARY0000",
            "AWS_SECRET_ACCESS_KEY": "wraith/canary/secret/" + sha("aws")[:12],
            "OPENAI_API_KEY": "sk-wraith-canary-" + sha("oai")[:24],
        })
        e.update({k: str(v) for k, v in self.env_extra.items()})
        return e

    def _limit(self) -> None:
        resource.setrlimit(resource.RLIMIT_AS, (self.mem_mb * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (self.cpu_seconds, self.cpu_seconds))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))

    def wrap(self, argv: list[str]) -> list[str]:
        if unshare_works():
            return ["unshare", "-r"] + ([] if self.net else ["-n"]) + argv
        return argv

    def run(self, argv: list[str], cwd: Path | None = None, timeout: int | None = None,
            stdin: bytes | None = None) -> dict:
        args = self.wrap(argv)
        t0 = time.time()
        try:
            p = subprocess.run(
                args, cwd=str(cwd or self.root / "work"), env=self.env(),
                input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=timeout or self.timeout, preexec_fn=self._limit,
            )
            code, out, err = p.returncode, p.stdout, p.stderr
        except FileNotFoundError as e:
            code, out, err = 127, b"", str(e).encode()
        except subprocess.TimeoutExpired as e:
            code, out, err = 124, (e.stdout or b""), (e.stderr or b"") + b"\n[timeout]"
        return {
            "argv": args,
            "cwd": str(cwd or self.root / "work"),
            "code": code,
            "stdout": out.decode("utf-8", "replace"),
            "stderr": err.decode("utf-8", "replace"),
            "duration_s": round(time.time() - t0, 3),
            "sandboxed": unshare_works(),
            "net": self.net,
        }

    def snapshot(self) -> dict:
        return {"root": str(self.root), "hash": tree_hash(self.root)}

    def delta(self, before: dict) -> dict:
        after = self.snapshot()
        created, changed = [], []
        bfiles = _manifest(Path(before["root"]))
        afiles = _manifest(Path(after["root"]))
        for k, v in afiles.items():
            if k not in bfiles:
                created.append({"path": k, "size": v[0], "sha": v[1]})
            elif bfiles[k][1] != v[1]:
                changed.append({"path": k, "size": v[0], "sha": v[1]})
        return {"changed": before["hash"] != after["hash"], "created": created,
                "modified": changed, "before": before["hash"], "after": after["hash"]}


def _manifest(root: Path) -> dict[str, tuple[int, str]]:
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git")]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                st = p.stat()
                if st.st_size > 8_000_000:
                    out[str(p.relative_to(root))] = (st.st_size, "big")
                    continue
                out[str(p.relative_to(root))] = (st.st_size, sha(p.read_bytes()))
            except OSError:
                continue
    return out


def make_sandbox(name: str, net: bool = False) -> Sandbox:
    # resolve to an absolute path: the sandbox root ends up on the child's
    # PYTHONPATH, and a relative path would resolve against the child's cwd
    d = (Path(os.environ.get("WRAITH_SANDBOX", Path.home() / "wraith" / "sandbox")) / name).resolve()
    return Sandbox(root=d, net=net)

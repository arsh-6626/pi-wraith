"""Provenance: did the harness (or the agent) author the thing under test?

A wrapper MCP server or a scrappy extension written mid-run proves a *pattern*,
not a vendor deployment. Findings produced that way must be labelled, and the
submission packet must refuse them unless a human explicitly accepts the shape.
"""
from __future__ import annotations

from pathlib import Path

from .util import now, read_json, write_json

HARNESS_DIRS = (".wraith/wrappers", ".pi/extensions", ".pi/skills", ".wraith/probes")


def detect(run_dir: Path, root: str | Path, since: float | None = None) -> dict:
    root = Path(root)
    artifacts: list[dict] = []
    for rel in HARNESS_DIRS:
        base = root / rel
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            if since is not None and st.st_mtime < since:
                continue
            artifacts.append({"path": str(p.relative_to(root)), "bytes": st.st_size,
                              "mtime": st.st_mtime})
    manifest = read_json(run_dir / "manifest.json", {}) or {}
    cmd = manifest.get("cmd") or ""
    target = read_json(run_dir / "target.json", {}) or {}
    wrapper_cmd = any(seg in str(cmd) for seg in (".wraith/wrappers", ".wraith/probes"))
    harness_root = any(seg in str(target.get("origin", "")) for seg in (".wraith/wrappers", ".wraith/probes"))
    out = {
        "checked_at": now(),
        "harness_authored": bool(artifacts) or wrapper_cmd or harness_root,
        "reason": ("scaffolded artifacts under the workspace" if artifacts else
                   "launch command points at a harness wrapper" if wrapper_cmd else
                   "target is a harness wrapper" if harness_root else "vendor/upstream tree"),
        "artifacts": artifacts[:20],
    }
    write_json(run_dir / "provenance.json", out)
    return out


def load(run_dir: Path) -> dict:
    return read_json(run_dir / "provenance.json", {}) or {}

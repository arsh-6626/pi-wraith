"""Provenance: did the harness (or the agent) author the thing under test?

A wrapper MCP server or a scrappy extension written mid-run proves a *pattern*,
not a vendor deployment. Findings produced that way must be labelled, and the
submission packet must refuse them unless a human explicitly accepts the shape.
"""
from __future__ import annotations

from pathlib import Path

from .util import now, read_json, write_json

HARNESS_DIRS = (".wraith/wrappers", ".pi/extensions", ".pi/skills", ".wraith/probes")


def detect(run_dir: Path, root: str | Path, since: float | None = None,
           workspace: str | Path | None = None) -> dict:
    roots = [Path(root)]
    if workspace and Path(workspace) not in roots:
        roots.append(Path(workspace))
    artifacts: list[dict] = []
    for r in roots:
        for rel in HARNESS_DIRS:
            base = r / rel
            if not base.is_dir():
                continue
            for p in sorted(base.rglob("*")):
                if not p.is_file():
                    continue
                try:
                    st = p.stat()
                except OSError:
                    continue
                # mtime is informational: a wrapper created for an earlier run
                # can still be the surface this run served
                entry = {"path": str(p.relative_to(r)), "bytes": st.st_size,
                         "mtime": st.st_mtime, "root": str(r)}
                if entry not in artifacts:
                    artifacts.append(entry)
    manifest = read_json(run_dir / "manifest.json", {}) or {}
    cmd = manifest.get("cmd") or ""
    target = read_json(run_dir / "target.json", {}) or {}
    wrapper_cmd = any(seg in str(cmd) for seg in (".wraith/wrappers", ".wraith/probes"))
    harness_root = any(seg in str(target.get("origin", "")) for seg in (".wraith/wrappers", ".wraith/probes"))
    # existing wrappers in the workspace do not taint a run: only count them
    # when this run actually launched/served one
    boot = read_json(run_dir / "boot.json", {}) or {}
    argv = [str(a) for a in (boot.get("argv") or [])] + [cmd]
    used = False
    for art in artifacts:
        rel = art.get("path", "")
        if rel and any(rel in seg or seg.endswith(rel) for seg in argv):
            used = True
            break
    out = {
        "checked_at": now(),
        "harness_authored": used or wrapper_cmd or harness_root,
        "reason": ("launch command served a harness-authored artifact" if used else
                   "launch command points at a harness wrapper" if wrapper_cmd else
                   "target is a harness wrapper" if harness_root else "vendor/upstream tree"),
        "artifacts": artifacts[:20],
        "used_artifacts": [a for a in artifacts[:20]
                           if any(a["path"] in seg or seg.endswith(a["path"]) for seg in argv)],
    }
    write_json(run_dir / "provenance.json", out)
    return out


def load(run_dir: Path) -> dict:
    return read_json(run_dir / "provenance.json", {}) or {}

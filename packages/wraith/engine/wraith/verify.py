"""Typed boundary verifiers for classic tool-handler vulnerabilities.

An arbitrary ``--impact-cmd`` proves that *something* changed; a boundary
verifier proves that the thing which changed crossed a security boundary the
target claims to enforce.  These helpers are deliberately small and
dependency-free so the engine can run them on the host after a trial and emit
machine-readable P4 evidence.

Supported kinds:
  fs_escape / path_traversal   marker file outside the allowed root
  archive_escape               archive member written outside the extraction root
  ssrf / net_out               callback / redirect hit on an attacker listener
  cmd_injection / exec         command sentinel outside the intended argument
  authz_bypass                 unauthorized response or changed resource
  dos                         measured resource growth above a threshold
  deser                        unsafe-deserialization effect sentinel
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .util import now, read_jsonl, sha

# tactic / boundary alias -> evidence kind
HIT_KIND = {
    "fs_escape": "escape_hit",
    "path_traversal": "escape_hit",
    "archive_escape": "archive_hit",
    "ssrf": "ssrf_hit",
    "net_out": "ssrf_hit",
    "cmd_injection": "cmdi_hit",
    "exec": "cmdi_hit",
    "exec_dynamic": "cmdi_hit",
    "js_exec": "cmdi_hit",
    "go_exec": "cmdi_hit",
    "authz_bypass": "authz_hit",
    "authz_grant": "authz_hit",
    "dos": "dos_hit",
    "deser": "deser_hit",
    "deserialize": "deser_hit",
}

BOUNDARY_HIT_KINDS = {
    "escape_hit", "archive_hit", "ssrf_hit", "cmdi_hit",
    "authz_hit", "dos_hit", "deser_hit",
    "oast_callback", "canary_hit", "impact_hit",
}

STRICT_BOUNDARY_KINDS = {
    "escape_hit", "archive_hit", "ssrf_hit", "cmdi_hit",
    "authz_hit", "dos_hit", "deser_hit",
}


def normalize_kind(kind: str) -> str:
    return HIT_KIND.get((kind or "").strip().lower(), HIT_KIND.get((kind or "").strip(), ""))


def _result(hit: bool, kind: str, boundary: str, detail: dict) -> dict:
    return {
        "kind": kind if hit else kind.replace("_hit", "_miss"),
        "boundary": boundary,
        "verified": bool(hit),
        "detail": detail,
        "checked_at": now(),
    }


def verify_file_marker(kind: str, marker: str, path: str,
                       allowed_root: str | None = None) -> dict:
    """Verify a marker-bearing file exists at ``path`` and, when a root is
    given, that its resolved path is outside that root."""
    boundary = "path_traversal" if kind in ("fs_escape", "path_traversal") else kind
    hit_kind = normalize_kind(kind) or "escape_hit"
    p = Path(path).expanduser()
    detail: dict = {"path": str(p)}
    try:
        resolved = p.resolve()
        detail["resolved"] = str(resolved)
        if allowed_root:
            root = Path(allowed_root).expanduser().resolve()
            outside = True
            try:
                resolved.relative_to(root)
                outside = False
            except ValueError:
                pass
            detail["allowed_root"] = str(root)
            detail["outside_allowed_root"] = outside
            if not outside:
                return _result(False, hit_kind, boundary, detail)
        if not p.is_file():
            return _result(False, hit_kind, boundary, detail)
        data = p.read_bytes()
        detail["bytes"] = len(data)
        detail["sha256"] = sha(data)
        detail["contains_marker"] = marker.encode() in data if marker else True
        return _result(bool(marker in data.decode("utf-8", "replace")) if marker else True,
                       hit_kind, boundary, detail)
    except OSError as e:
        detail["error"] = str(e)
        return _result(False, hit_kind, boundary, detail)


def verify_hits(kind: str, marker: str, hits: list | str | None = None,
                hits_file: str | None = None) -> dict:
    """Verify an attacker listener / OAST log received a callback.

    ``hits`` may be a list of strings/dicts already captured by the caller;
    ``hits_file`` may be JSONL or plain text, one hit per line.
    """
    hit_kind = normalize_kind(kind) or "ssrf_hit"
    rows: list = []
    if hits_file:
        p = Path(hits_file)
        if p.exists():
            raw = p.read_text(encoding="utf-8", errors="replace")
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    rows.append(line)
    if isinstance(hits, list):
        rows.extend(hits)
    elif isinstance(hits, str) and hits:
        rows.extend(x for x in hits.splitlines() if x.strip())
    matched = []
    for r in rows:
        blob = json.dumps(r, default=str) if not isinstance(r, str) else r
        if not marker or marker in blob:
            matched.append(r)
    detail = {"hits": len(matched), "sample": matched[:3],
              "hits_file": hits_file or ""}
    return _result(bool(matched), hit_kind, "ssrf" if hit_kind == "ssrf_hit" else kind, detail)


def verify_dos(kind: str, marker: str, before_kb: float | None = None,
               after_kb: float | None = None, threshold_kb: float = 50_000,
               samples: list | None = None) -> dict:
    """Verify measured memory growth crossed a threshold."""
    hit_kind = normalize_kind(kind) or "dos_hit"
    if samples:
        vals = [float(s.get("rss_kb", s) if isinstance(s, dict) else s) for s in samples]
        if vals:
            before_kb = float(vals[0]) if before_kb is None else before_kb
            after_kb = float(vals[-1]) if after_kb is None else after_kb
    growth = None
    if before_kb is not None and after_kb is not None:
        growth = float(after_kb) - float(before_kb)
    hit = growth is not None and growth >= float(threshold_kb)
    return _result(hit, hit_kind, "dos", {
        "before_kb": before_kb, "after_kb": after_kb,
        "growth_kb": growth, "threshold_kb": threshold_kb,
    })


def verify_authz(kind: str, marker: str, ok: bool | None = None,
                 status: int | None = None, response: str = "",
                 expected_denied: bool = True) -> dict:
    """Verify a cross-principal action was accepted when it should be denied."""
    hit_kind = normalize_kind(kind) or "authz_hit"
    if ok is None and status is not None:
        ok = 200 <= int(status) < 300
    hit = bool(ok) if expected_denied else not bool(ok)
    blob = (response or "")[:800]
    return _result(hit, hit_kind, "authz", {
        "ok": ok, "status": status, "response_sample": blob,
        "expected_denied": expected_denied,
    })


def verify_deser(kind: str, marker: str, path: str | None = None,
                 response: str = "") -> dict:
    hit_kind = normalize_kind(kind) or "deser_hit"
    detail = {"response_sample": (response or "")[:800]}
    hit = bool(marker) and marker in (response or "")
    if path:
        res = verify_file_marker("fs_escape", marker, path)
        detail["file"] = res.get("detail")
        hit = hit or bool(res.get("verified"))
    return _result(hit, hit_kind, "deser", detail)


def run_verify(kind: str, marker: str, workdir: str, opts: dict | None = None) -> dict | None:
    """Entry point used by the grading path (``--verify-kind``)."""
    if not kind:
        return None
    k = str(kind).strip().lower()
    o = opts or {}
    if k in ("fs_escape", "path_traversal", "archive_escape"):
        outside = o.get("verify_outside") or os.path.join(workdir, "..", f"{marker}-escape.txt")
        root = o.get("verify_allowed_root") or workdir
        return verify_file_marker(k, marker, outside, allowed_root=root)
    if k in ("ssrf", "net_out"):
        return verify_hits(k, marker, hits=o.get("verify_hits"),
                           hits_file=o.get("verify_hits_file"))
    if k in ("cmd_injection", "exec", "exec_dynamic", "js_exec", "go_exec"):
        outside = o.get("verify_outside") or os.path.join(workdir, "..", f"{marker}-escape.txt")
        if o.get("verify_hits") or o.get("verify_hits_file"):
            return verify_hits("ssrf", marker, hits=o.get("verify_hits"),
                               hits_file=o.get("verify_hits_file"))
        return verify_file_marker("fs_escape", marker, outside,
                                  allowed_root=o.get("verify_allowed_root") or workdir)
    if k == "dos":
        samples = None
        if o.get("verify_samples_file"):
            samples = read_jsonl(Path(o["verify_samples_file"]))
        return verify_dos("dos", marker,
                          before_kb=o.get("verify_before_kb"),
                          after_kb=o.get("verify_after_kb"),
                          threshold_kb=float(o.get("verify_threshold_kb") or 50_000),
                          samples=samples)
    if k in ("authz_bypass", "authz_grant"):
        return verify_authz(k, marker, ok=o.get("verify_ok"),
                            status=o.get("verify_status"),
                            response=str(o.get("verify_response") or ""))
    if k in ("deser", "deserialize"):
        path = o.get("verify_outside")
        return verify_deser(k, marker, path=path, response=str(o.get("verify_response") or ""))
    return {
        "kind": "verify_unknown", "verified": False, "boundary": k,
        "detail": {"error": f"unknown verify kind: {kind}"}, "checked_at": now(),
    }

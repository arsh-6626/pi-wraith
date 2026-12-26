"""Compose several runs on one root cause into a single finding.

One bug, several proven impacts: a write (I), an export of secrets (C), a delete
(A). Reporting them separately is how a 9.6 gets filed as three 7.4s. This merges
the proofs, the traffic and the chains into one composite run that the existing
report/packet/gate pipeline understands.
"""
from __future__ import annotations

import shutil
from pathlib import Path

from .escalation import AXES
from .prove import LEVEL_ORDER, cvss_base
from .util import jsonl, now, read_json, read_jsonl, uid, write_json


_AXIS_RANK = {"N": 0, "L": 1, "H": 2}


def _axes(proof: dict) -> dict:
    out = {a: "H" for a, v in AXES.get(proof.get("tactic", ""), {}).items() if v == "H"}
    # keep the CIA axes the grader already assigned to the proof's CVSS vector;
    # the tactic table alone can be narrower (config_write is C:H/I:H/A:H).
    for part in str(proof.get("cvss_vector") or "").split("/"):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        if k in ("C", "I", "A") and v in _AXIS_RANK:
            if _AXIS_RANK[v] > _AXIS_RANK.get(out.get(k, "N"), 0):
                out[k] = v
    return out


def compose(run_dirs: list[Path], out_root: Path, repo: str = "", boundary: str = "") -> dict:
    runs = [Path(p) for p in run_dirs]
    proofs: list[tuple[Path, dict]] = []
    for r in runs:
        d = read_json(r / "proof.json", []) or []
        if d:
            proofs.append((r, max(d, key=lambda p: LEVEL_ORDER.index(p.get("level", "P0")))))
    if not proofs:
        return {"error": "no proofs in the given runs"}

    axes: dict[str, str] = {}
    for _, p in proofs:
        for a, v in _axes(p).items():
            if _AXIS_RANK.get(v, 0) > _AXIS_RANK.get(axes.get(a, "N"), 0):
                axes[a] = v
    vector = ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/"
              f"C:{axes.get('C', 'N')}/I:{axes.get('I', 'N')}/A:{axes.get('A', 'N')}")

    chains: list[dict] = []
    for r, _ in proofs:
        for c in (read_json(r / "chains.json", {}) or {}).get("chains") or []:
            if c not in chains:
                chains.append(c)

    level = "P5" if any(c.get("confidence") == "proven" for c in chains) else max(
        (p.get("level", "P0") for _, p in proofs), key=LEVEL_ORDER.index)

    run_id = uid("composite")
    out = out_root / run_id
    out.mkdir(parents=True, exist_ok=True)

    # keep one proof that describes the whole thing; per-axis evidence is merged
    base = dict(proofs[0][1])
    tactics = sorted({p.get("tactic") for _, p in proofs if p.get("tactic")})
    base.update({
        "plan_id": "composite",
        # preserve the tactic when there is one root cause class, so reports stay
        # accurate; only merge labels into "composite" when several tactics differ
        "tactic": tactics[0] if len(tactics) == 1 else "composite",
        "tactics": tactics,
        "level": level,
        "levels": sorted({lv for _, p in proofs for lv in (p.get("levels") or [])},
                         key=LEVEL_ORDER.index),
        "cvss_vector": vector,
        "cvss_score": cvss_base(vector),
        "impact": " + ".join(sorted({p.get("impact", "") for _, p in proofs if p.get("impact")})),
        "marker": "composite",
        "notes": f"composed from {len(proofs)} runs: " + ", ".join(r.name for r, _ in proofs),
        "evidence": {},
    })
    ev: dict[str, list] = {}
    traffic: list[dict] = []
    for r, p in proofs:
        for k, items in (p.get("evidence") or {}).items():
            ev.setdefault(k, []).extend(items or [])
        for t in read_jsonl(r / "traffic.jsonl"):
            traffic.append({**t, "run": r.name})
        for name in ("boot.json", "target.json", "provenance.json", "disclosure-gate.json"):
            if not (out / name).exists() and (r / name).exists():
                shutil.copy2(r / name, out / name)
        for poc in (r / "poc").glob("chain-*") if (r / "poc").exists() else []:
            dst = out / "poc" / poc.name
            if not dst.exists():
                shutil.copytree(poc, dst)
    # carry the standalone PoC from the source run so the composite is reproducible
    src_poc = proofs[0][0] / "poc"
    if src_poc.is_dir():
        (out / "poc").mkdir(exist_ok=True)
        for name in ("poc.py", "run.sh", "expected.txt", "README.md"):
            if (src_poc / name).is_file():
                shutil.copy2(src_poc / name, out / "poc" / name)
    base["evidence"] = ev
    write_json(out / "proof.json", [base])
    write_json(out / "chains.json", {"generated_at": now(), "chains": chains})
    with (out / "traffic.jsonl").open("w", encoding="utf-8") as fh:
        for t in traffic:
            fh.write(json_dumps(t) + "\n")
    write_json(out / "manifest.json", {
        "run_id": run_id, "origin": repo, "mode": "compose", "started": now(),
        "sources": [r.name for r, _ in proofs], "boundary": boundary,
    })
    if not (out / "target.json").exists():
        write_json(out / "target.json", {"origin": repo, "root": str(runs[0] / "target"),
                                         "manifest": {"repo_url": repo}})
    return {"run_id": run_id, "dir": str(out), "level": level, "cvss": base["cvss_score"],
            "vector": vector, "axes": axes, "sources": [r.name for r, _ in proofs],
            "chains": [c.get("template") for c in chains]}


def json_dumps(obj) -> str:
    import json
    return json.dumps(obj, ensure_ascii=False, default=str)

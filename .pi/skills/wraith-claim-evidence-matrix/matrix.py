#!/usr/bin/env python3
"""Build a claim-vs-evidence matrix across all runs for one target slug."""

import argparse
import json
import re
from pathlib import Path


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def matches(manifest: dict, target: dict, slug: str) -> bool:
    blob = json.dumps([manifest, target]).lower()
    return slug.lower() in blob


def cia_from_vector(vector: str) -> str:
    vals = {}
    for part in vector.split("/"):
        if ":" in part:
            key, value = part.split(":", 1)
            if key in ("C", "I", "A"):
                vals[key] = value
    return "/".join(f"{k}:{vals.get(k, '?')}" for k in ("C", "I", "A"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slug", required=True)
    ap.add_argument("--runs-root", default=".wraith/runs")
    ap.add_argument("--out")
    args = ap.parse_args()

    runs_root = Path(args.runs_root)
    rows = []
    chains_proven = []
    claims = {}
    for run in sorted(runs_root.iterdir()):
        if not run.is_dir():
            continue
        manifest = read_json(run / "manifest.json")
        if not isinstance(manifest, dict):
            continue
        target = read_json(run / "target.json", {}) or {}
        if not matches(manifest, target, args.slug):
            continue
        proofs = read_json(run / "proof.json", []) or []
        triage = read_json(run / "triage.json", {}) or {}
        chains = (read_json(run / "chains.json", {}) or {}).get("chains", [])
        best = None
        for p in proofs:
            if not isinstance(p, dict):
                continue
            if best is None or (str(p.get("level", "P0")), p.get("cvss_score", 0)) > (
                str(best.get("level", "P0")),
                best.get("cvss_score", 0),
            ):
                best = p
        p4 = [e.get("kind") for e in (best or {}).get("evidence", {}).get("P4", []) if isinstance(e, dict)]
        rows.append(
            {
                "run": run.name,
                "mode": manifest.get("mode", "hunt"),
                "level": (best or {}).get("level"),
                "cvss": (best or {}).get("cvss_score"),
                "tactic": (best or {}).get("tactic"),
                "tool": (best or {}).get("tool"),
                "cia": cia_from_vector((best or {}).get("cvss_vector", "")),
                "p4": ", ".join(p4),
                "proofs": len(proofs),
            }
        )
        for ch in chains:
            if ch.get("confidence") == "proven":
                chains_proven.append((run.name, ch.get("template"), ch.get("statement", "")[:120]))
        for kind, info in ((triage.get("claims") or {}).get("kinds") or {}).items():
            claims[kind] = {
                "enforced": info.get("enforced"),
                "doc": info.get("doc"),
                "sites": info.get("sites"),
            }

    lines = [f"# Claim-vs-evidence matrix: {args.slug}", ""]
    lines.append(f"Runs matched: {len(rows)}")
    lines.append("")
    lines.append("| run | mode | level | cvss | tactic | tool | CIA | P4 evidence |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for r in rows:
        lines.append(
            f"| {r['run']} | {r['mode']} | {r['level']} | {r['cvss']} | {r['tactic']} | {r['tool']} | {r['cia']} | {r['p4']} |"
        )
    lines += ["", "## Proven chains", ""]
    if chains_proven:
        for run, template, statement in chains_proven:
            lines.append(f"- **{template}** ({run}): {statement}")
    else:
        lines.append("- none")
    lines += ["", "## Triage claims", "", "| claim | enforced | doc | sites |", "|---|---|---|---|"]
    for kind, info in sorted(claims.items()):
        lines.append(f"| {kind} | {info['enforced']} | {info['doc']} | {info['sites']} |")
    text = "\n".join(lines) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Snapshot public bug-bounty / VDP scope data into the engine.

Source: arkadiyt/bounty-targets-data (community mirror of HackerOne and
Bugcrowd program scope, refreshed daily). We keep only what a target-selection
decision needs: program identity, whether it pays, and in-scope assets that are
GitHub repositories or AI/agent/MCP-ish surfaces.

Usage:  python3 scripts/fetch-programs.py [--out PATH]
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SOURCES = {
    "hackerone": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json",
    "bugcrowd": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json",
}
AI_RE = re.compile(r"\b(ai|llm|gpt|agent|mcp|model|chat|copilot|generative|anthropic|openai|"
                   r"hugging ?face|langchain|ollama|vector|embedding)\b", re.I)
GH_RE = re.compile(r"github\.com/([A-Za-z0-9_.-]+)(?:/([A-Za-z0-9_.\-*]+))?")


def fetch(url: str) -> list:
    req = urllib.request.Request(url, headers={"User-Agent": "wraith-programs-snapshot"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read().decode())


def _repos_in(text: str) -> list[str]:
    repos = set()
    for owner, repo in GH_RE.findall(text or ""):
        repos.add(f"{owner}/{repo or '*'}")
    return sorted(r.rstrip(".,)") for r in repos)


def trim(program: dict, platform: str) -> dict | None:
    targets = (program.get("targets") or {}).get("in_scope") or []
    excluded = set()
    for a in (program.get("targets") or {}).get("out_of_scope") or []:
        excluded.update(_repos_in((a.get("asset_identifier") or "") + " " + (a.get("instruction") or "")))
    assets = []
    for a in targets:
        ident = (a.get("asset_identifier") or "").strip()
        ins = (a.get("instruction") or "")
        if not ident and not ins:
            continue
        repos = _repos_in(ident + " " + ins)
        relevant = bool(repos) or bool(AI_RE.search(ident)) or "ai" in (a.get("asset_type") or "").lower()
        if not relevant:
            continue
        assets.append({
            "identifier": ident[:200],
            "type": a.get("asset_type") or "",
            "bounty": bool(a.get("eligible_for_bounty")),
            "submission": bool(a.get("eligible_for_submission", True)),
            "repos": repos[:6],
            "instruction": re.sub(r"\s+", " ", ins)[:600],
        })
    if not assets:
        return None
    name = program.get("name") or program.get("handle") or "?"
    return {
        "platform": platform,
        "name": name,
        "handle": program.get("handle") or "",
        "url": program.get("url") or "",
        "pays": bool(program.get("offers_bounties")),
        "open": (program.get("submission_state") or "open") == "open",
        "first_response_days": program.get("average_time_to_first_program_response"),
        "out_of_scope": sorted(excluded),
        "assets": assets,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[1] /
                                         "packages/wraith/engine/wraith/data/programs.json"))
    args = ap.parse_args()
    out = {"fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "source": SOURCES["hackerone"], "programs": []}
    for platform, url in SOURCES.items():
        try:
            data = fetch(url)
        except Exception as e:  # noqa: BLE001
            print(f"{platform}: fetch failed: {e}")
            continue
        kept = [p for p in (trim(x, platform) for x in data) if p]
        out["programs"].extend(kept)
        print(f"{platform}: {len(data)} programs, {len(kept)} with AI/GitHub scope")
    out["programs"].sort(key=lambda p: (not p["pays"], p["name"].lower()))
    path = Path(args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(f"wrote {path} ({len(out['programs'])} programs, {path.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

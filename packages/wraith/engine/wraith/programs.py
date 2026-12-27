"""Program registry: which in-scope OSS repos have a real disclosure route.

Target selection should prefer repos that are *explicitly in scope* for an
active HackerOne/Bugcrowd program: authorization is pre-granted, safe harbour
applies, and a finding has somewhere to go. This module answers that from a
committed snapshot (see scripts/fetch-programs.py).

The snapshot is a mirror, not the authority: always re-read the program's scope
page before testing. It is intentionally read-only and offline.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

DATA = Path(__file__).parent / "data" / "programs.json"


def _load() -> dict:
    try:
        return json.loads(DATA.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"programs": [], "fetched_at": None}


def snapshot_info() -> dict:
    d = _load()
    return {"fetched_at": d.get("fetched_at"), "programs": len(d.get("programs") or []),
            "source": d.get("source")}


def slug(value: str) -> str | None:
    m = re.search(r"github\.com[/:]([^/]+)/([^/#?]+)", value or "")
    if m:
        return f"{m.group(1)}/{m.group(2).removesuffix('.git')}".lower()
    m = re.fullmatch(r"([\w.-]+)/([\w.-]+)", (value or "").strip())
    return f"{m.group(1)}/{m.group(2)}".lower() if m else None


def _repo_in_scope(pattern: str, want: str) -> bool:
    """Exact repo, or a wildcard scope such as ``strands-agents/*`` / ``vercel-labs/**``."""
    pat = (pattern or "").lower()
    if "*" in pat or "?" in pat:
        import fnmatch
        return fnmatch.fnmatchcase(want, pat)
    return pat == want


def match_repo(value: str) -> list[dict]:
    """Programs whose in-scope assets include this repository."""
    want = slug(value)
    if not want:
        return []
    out = []
    for p in _load().get("programs") or []:
        if any(_repo_in_scope(x, want) for x in p.get("out_of_scope") or []):
            continue
        for a in p.get("assets") or []:
            for repo in a.get("repos") or []:
                if _repo_in_scope(repo, want):
                    out.append({
                        "program": p["name"], "platform": p["platform"], "url": p["url"],
                        "pays": p["pays"], "asset": a.get("identifier"),
                        "asset_type": a.get("type"), "bounty_eligible": a.get("bounty"),
                        "instruction": (a.get("instruction") or "")[:300],
                        "repo": repo,
                    })
    return out


def search(query: str) -> list[dict]:
    q = (query or "").lower()
    hits = []
    for p in _load().get("programs") or []:
        blob = " ".join([p.get("name", ""), p.get("handle", "")] +
                        [a.get("identifier", "") + " " + " ".join(a.get("repos") or [])
                         for a in p.get("assets") or []]).lower()
        if q in blob:
            hits.append({"program": p["name"], "url": p["url"], "pays": p["pays"],
                         "repos": sorted({r for a in p.get("assets") or [] for r in a.get("repos") or []})})
    return hits


def bounty_eligible(value: str) -> list[dict]:
    """Programs where the matching asset is explicitly eligible for bounty."""
    return [h for h in match_repo(value)
            if h.get("bounty_eligible") and h.get("pays")]


def shortlist(pays_only: bool = False) -> list[dict]:
    """Programs that list at least one GitHub repo in scope, with that repo."""
    rows = []
    for p in _load().get("programs") or []:
        if pays_only and not p.get("pays"):
            continue
        repos = sorted({r for a in p.get("assets") or [] for r in a.get("repos") or []})
        if not repos:
            continue
        rows.append({"program": p["name"], "platform": p["platform"], "url": p["url"],
                     "pays": p["pays"], "repos": repos})
    rows.sort(key=lambda r: (not r["pays"], r["program"].lower()))
    return rows


def render(rows: list[dict], title: str = "in-scope OSS repos") -> str:
    info = snapshot_info()
    lines = [f"snapshot: {info['fetched_at']} ({info['programs']} programs) — verify on the program page",
             "", f"{'type':<5} {'program':<34} {'repo'}", "-" * 96]
    for r in rows:
        if "repos" in r:
            for repo in r["repos"]:
                lines.append(f"{'PAY' if r['pays'] else 'VDP':<5} {r['program'][:33]:<34} {repo}")
        else:
            lines.append(f"{'PAY' if r['pays'] else 'VDP':<5} {r['program'][:33]:<34} {r.get('repo','')}")
    return "\n".join(lines)

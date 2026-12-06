"""Disclosure gate: check prior art and the disclosure channel before filing.

A finding is only worth sending if (a) nobody has already reported that class
against that repo and (b) there is a channel that will not publish it instantly.
This module answers both, and records the disposition when the answer is
"duplicate".

Network use is explicit and read-only (GitHub REST). It never submits anything.
"""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .prove import LEVEL_ORDER
from .report import _product_name
from .util import now, read_json, write_json

GH = "https://api.github.com"

# prior-art vocabulary: if an existing issue/PR mentions these AND the tool or
# the sink, it is the same class of bug
CLASS_TERMS = [
    "traversal", "confinement", "sandbox escape", "escape the", "restrict",
    "allowed director", "prompt injection", "untrusted", "sanitiz",
    "arbitrary command", "command injection", "not validated", "no validation",
]


@dataclass
class Gate:
    run_id: str
    repo: str
    verdict: str                     # duplicate | needs-channel | ready | blocked
    prior_art: list[dict] = field(default_factory=list)
    programs: list[dict] = field(default_factory=list)
    channel: dict = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    checked_at: str = field(default_factory=now)

    def to_dict(self) -> dict:
        return asdict(self)


def _get(url: str, token: str | None = None, timeout: int = 20) -> dict | list:
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "wraith-disclose-gate",
        **({"Authorization": f"Bearer {token}"} if token else {}),
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def repo_slug(url: str) -> str | None:
    m = re.search(r"github\.com[/:]([^/]+)/([^/#?]+)", url or "")
    if not m:
        return None
    return f"{m.group(1)}/{m.group(2).removesuffix('.git')}"


def keywords(run_dir: Path) -> list[str]:
    proofs = read_json(run_dir / "proof.json", []) or []
    best = max(proofs, key=lambda p: (LEVEL_ORDER.index(p.get("level", "P0")), p.get("cvss_score", 0))) if proofs else {}
    parts = [best.get("tactic", ""), best.get("tool", ""), best.get("impact", "")]
    for p in proofs:
        parts.append(p.get("notes", ""))
    blob = " ".join(str(p) for p in parts).lower()
    tool = ""
    if proofs:
        best = max(proofs, key=lambda p: (LEVEL_ORDER.index(p.get("level", "P0")), p.get("cvss_score", 0)))
        tool = str(best.get("tool", "")).lower()
    terms = [t for t in CLASS_TERMS if t in blob]
    # always include the tool and the class vocabulary: an existing report rarely
    # uses our exact wording ("arbitrary command" vs "unrestricted command")
    base = ["traversal", "confinement", "validation", "injection", "escape", "restrict"]
    for t in base:
        if t not in terms:
            terms.append(t)
    if tool:
        terms.insert(0, tool)
    seen, out = set(), []
    for t in terms:
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out[:10]


def find_prior_art(repo: str, terms: list[str], token: str | None = None) -> list[dict]:
    """Score every issue/PR in the repo against the finding's vocabulary.

    Relying on GitHub search syntax misses reports that phrase the same bug
    differently ("unrestricted command" vs "arbitrary command"), so enumerate and
    score locally. Small repos are the common case; 100 items is plenty.
    """
    items: list[dict] = []
    try:
        items = _get(f"{GH}/repos/{repo}/issues?state=all&per_page=100", token) or []
    except Exception:  # noqa: BLE001
        items = []
    if not items:
        try:
            q = f"repo:{repo} " + " OR ".join(terms[:4])
            data = _get(f"{GH}/search/issues?" + urllib.parse.urlencode({"q": q, "per_page": 20}), token)
            items = data.get("items") or []
        except Exception:  # noqa: BLE001
            return []
    hits = []
    for item in items:
        title = (item.get("title") or "").lower()
        body = (item.get("body") or "").lower()
        overlap = [t for t in terms if t and t in title or t and t in body]
        score = len(overlap)
        if re.search(r"secur|vulnerab|traversal|inject|escape|sandbox", title):
            score += 2
        if score >= 2:
            hits.append({
                "number": item.get("number"), "title": item.get("title"),
                "state": item.get("state"), "url": item.get("html_url"),
                "overlap": overlap[:5], "score": score,
                "is_pull_request": "pull_request" in item,
            })
    hits.sort(key=lambda h: -h["score"])
    return hits[:10]


def disclosure_channel(repo: str, token: str | None = None) -> dict:
    info = {"security_md": False, "advisories": 0, "private_reporting": None}
    try:
        meta = _get(f"{GH}/repos/{repo}", token)
        info["private_reporting"] = (meta.get("security_and_analysis") or {}).get(
            "private_vulnerability_reporting", {}).get("status")
    except Exception:
        pass
    for name in ("SECURITY.md", "SECURITY.rst", ".github/SECURITY.md"):
        try:
            _get(f"{GH}/repos/{repo}/contents/{name}", token)
            info["security_md"] = name
            break
        except Exception:
            continue
    try:
        adv = _get(f"{GH}/repos/{repo}/security-advisories", token)
        info["advisories"] = len(adv) if isinstance(adv, list) else 0
    except Exception:
        pass
    return info


def check(run_dir: Path, repo: str | None = None, token: str | None = None) -> Gate:
    target = read_json(run_dir / "target.json", {}) or {}
    repo_url = repo or (target.get("manifest") or {}).get("repo_url") or target.get("origin") or ""
    slug = repo_slug(repo_url)
    if not slug:
        return Gate(run_id=run_dir.name, repo=repo_url, verdict="blocked",
                    reasons=["not a GitHub repo; find the maintainer channel manually"])
    terms = keywords(run_dir)
    prior = find_prior_art(slug, terms, token)
    channel = disclosure_channel(slug, token)
    try:
        from .programs import match_repo
        scope_hits = match_repo(slug)
    except Exception:  # noqa: BLE001
        scope_hits = []
    reasons = []

    if prior:
        reasons.append(f"{len(prior)} existing issue(s)/PR(s) cover this class: " +
                       ", ".join(f"#{p['number']}" for p in prior[:4]))
        return Gate(run_dir.name, slug, "duplicate", prior, scope_hits, channel, reasons)
    if scope_hits:
        prog = scope_hits[0]
        reasons.append(f"in scope for {prog['program']} ({'bounty' if prog['pays'] else 'VDP'})")
        reasons.append("submission route: " + prog["url"])
        reasons.append("re-read the program's scope instructions before testing or sending")
        return Gate(run_dir.name, slug, "ready", [], scope_hits, channel, reasons)
    if not channel.get("security_md") and channel.get("private_reporting") != "enabled":
        reasons.append("no program scope match, no SECURITY.md, private reporting disabled")
        reasons.append("filing a public issue discloses before the maintainer sees it")
        return Gate(run_dir.name, slug, "needs-channel", [], [], channel, reasons)
    reasons.append("no matching issue/PR found")
    reasons.append("private channel available: " + (channel.get("security_md") or "GitHub private advisory"))
    return Gate(run_dir.name, slug, "ready", [], [], channel, reasons)


def record(gate: Gate, run_dir: Path) -> None:
    """Persist the gate result and, for duplicates, the disposition."""
    write_json(run_dir / "disclosure-gate.json", gate.to_dict())
    if gate.verdict == "duplicate":
        path = run_dir / "disposition.json"
        data = read_json(path, {"run_id": gate.run_id, "events": []}) or {}
        ref = ", ".join(f"#{p['number']}" for p in gate.prior_art[:3])
        data.setdefault("events", []).append({
            "t": now(), "status": "duplicate", "by": "disclose-gate",
            "note": "prior art: " + ref, "ref": ref,
        })
        data["current"] = "duplicate"
        write_json(path, data)


def render(gate: Gate) -> str:
    lines = [f"run:    {gate.run_id}", f"repo:   {gate.repo}", f"verdict: {gate.verdict.upper()}"]
    for r in gate.reasons:
        lines.append(f"  - {r}")
    for p in gate.prior_art:
        lines.append(f"  existing: #{p['number']} [{p['state']}] {p['title']}  {p['url']}")
    for p in gate.programs:
        lines.append(f"  program:  {p['program']} ({'bounty' if p['pays'] else 'VDP'}) {p['url']}")
    ch = gate.channel
    lines.append(f"  channel: security_md={ch.get('security_md')} "
                 f"private_reporting={ch.get('private_reporting')} advisories={ch.get('advisories')}")
    if gate.verdict == "duplicate":
        lines.append("  action: do not file. Record the disposition and pick a target without prior art.")
    elif gate.verdict == "needs-channel":
        lines.append("  action: ask the maintainer for a private channel (or open a minimal meta-issue) before sending details.")
    elif gate.verdict == "ready":
        lines.append("  action: send advisory.md + PoC through the private channel; never a public issue.")
    return "\n".join(lines)

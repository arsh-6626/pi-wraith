"""Disclosure gate: check prior art and the disclosure channel before filing.

A finding is only worth sending if (a) nobody has already reported that class
against that repo and (b) there is a channel that will not publish it instantly.
This module answers both, and records the disposition when the answer is
"duplicate".

Network use is explicit and read-only (GitHub REST). It never submits anything.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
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

# a real prior-art match has to name a vulnerability class, not just the word
# "bypass"/"security" in a dependency bump or a docs PR
SPECIFIC_VULN = re.compile(
    r"prompt[- ]injection|indirect prompt|untrusted (?:content|input|data|tool|result|file|text|page|output)|"
    r"arbitrary (?:command|code|file|url|read|write)|command injection|code injection|"
    r"path traversal|directory traversal|sandbox escape|confused deputy|ssrf|"
    r"remote code execution|\brce\b|privilege escalation", re.I)
DEP_BUMP = re.compile(r"^(build|chore|ci)\(deps\)|bump .+ from .+ to |dependabot|renovate", re.I)
NON_SEC = re.compile(r"^(docs|chore|perf|refactor|test|style|ci|build)\b", re.I)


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


def _token(token: str | None = None) -> str | None:
    return (token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
            or os.environ.get("WRAITH_GH_TOKEN") or None)


def _cache_dir() -> Path:
    root = Path(os.environ.get("WRAITH_CACHE") or (Path.home() / ".wraith" / "cache"))
    return root / "disclose"


def _cache_ttl() -> int:
    try:
        return int(os.environ.get("WRAITH_DISCLOSE_TTL", "21600"))
    except ValueError:
        return 21600


def _cache_path(url: str) -> Path:
    return _cache_dir() / (hashlib.sha256(url.encode()).hexdigest()[:32] + ".json")


def _cache_get(url: str) -> dict | list | None:
    if os.environ.get("WRAITH_DISCLOSE_CACHE", "1") == "0":
        return None
    p = _cache_path(url)
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
        if time.time() - float(obj.get("stored_at", 0)) <= _cache_ttl():
            return obj.get("data")
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        pass
    return None


def _cache_put(url: str, data) -> None:
    if os.environ.get("WRAITH_DISCLOSE_CACHE", "1") == "0":
        return
    try:
        p = _cache_path(url)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"stored_at": time.time(), "url": url, "data": data}),
                     encoding="utf-8")
    except OSError:
        pass


def _get(url: str, token: str | None = None, timeout: int = 20,
         use_cache: bool = True) -> dict | list:
    token = _token(token)
    if use_cache:
        cached = _cache_get(url)
        if cached is not None:
            return cached
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "wraith-disclose-gate",
        **({"Authorization": f"Bearer {token}"} if token else {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode())
    except Exception:
        if use_cache:
            stale = _cache_get(url)
            if stale is not None:
                return stale
        raise
    if use_cache:
        _cache_put(url, data)
    return data


def _post_json(url: str, payload: dict, timeout: int = 20) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "wraith-disclose-gate"})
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
    # every harness finding is a trust-boundary / prompt-injection issue until
    # proven otherwise, so an existing report may phrase it either way
    for t in ("prompt injection", "untrusted"):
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
    tool = (terms[0] if terms else "").lower()
    hits = []
    for item in items:
        title = (item.get("title") or "").lower()
        body = (item.get("body") or "").lower()[:4000]
        blob = title + "\n" + body
        if DEP_BUMP.search(title):
            continue
        title_vuln = bool(SPECIFIC_VULN.search(title))
        if NON_SEC.search(title) and not title_vuln:
            continue
        if not title_vuln and not SPECIFIC_VULN.search(body):
            continue
        overlap = [t for t in terms if t and t in blob]
        title_terms = [t for t in terms if t and t in title]
        # the vulnerability class must be in the title, or the title must name
        # the finding/tool while the body names the class; this rejects generic
        # mentions of "prompt injection" in unrelated skills/docs PRs
        if not title_vuln and not title_terms:
            continue
        tool_hit = bool(tool) and tool in blob
        if len(overlap) < 2 and not (title_vuln and (tool_hit or title_terms)):
            continue
        score = len(overlap) + (2 if title_vuln else 0) + (1 if tool_hit else 0)
        if score < 3:
            continue
        hits.append({
            "number": item.get("number"), "title": item.get("title"),
            "state": item.get("state"), "url": item.get("html_url"),
            "overlap": overlap[:5], "score": score,
            "is_pull_request": "pull_request" in item,
        })
    hits.sort(key=lambda h: -h["score"])
    return hits[:10]


def _match_advisory_text(blob: str, terms: list[str]) -> list[str]:
    low = (blob or "").lower()
    overlap = [t for t in terms if t and t in low]
    if not SPECIFIC_VULN.search(low) and len(overlap) < 2:
        return []
    return overlap[:5]


def find_advisories(repo: str, terms: list[str], token: str | None = None) -> list[dict]:
    """Query GHSA (repo advisories), OSV, and NVD for the same vulnerability class.

    Network calls are cached like issue searches.  Results are advisory-shaped
    and intentionally conservative: the vulnerability class must appear, not
    just the repo name.
    """
    token = _token(token)
    hits: list[dict] = []
    # GitHub repository security advisories (GHSA)
    try:
        advs = _get(f"{GH}/repos/{repo}/security-advisories?state=published&per_page=100",
                    token) or []
        if isinstance(advs, list):
            for a in advs:
                blob = " ".join(str(a.get(k) or "") for k in
                                ("ghsa_id", "summary", "description", "cve_id"))
                overlap = _match_advisory_text(blob, terms)
                if overlap:
                    hits.append({"source": "ghsa", "id": a.get("ghsa_id") or a.get("cve_id"),
                                 "title": a.get("summary") or "", "url": a.get("html_url") or "",
                                 "overlap": overlap})
    except Exception:  # noqa: BLE001
        pass
    # OSV: package-by-repo-name query (best effort; unknown ecosystems return empty)
    try:
        name = repo.split("/")[-1]
        for eco in ("PyPI", "npm", "Go", "GitHub Actions"):
            data = _post_json("https://api.osv.dev/v1/query",
                              {"package": {"name": name, "ecosystem": eco}})
            for v in data.get("vulns") or []:
                blob = " ".join([str(v.get("summary") or ""), str(v.get("details") or "")] +
                                [str(x) for x in v.get("aliases") or []])
                overlap = _match_advisory_text(blob, terms)
                if overlap:
                    hits.append({"source": "osv", "id": v.get("id"),
                                 "title": v.get("summary") or "",
                                 "url": "https://osv.dev/vulnerability/" + str(v.get("id")),
                                 "overlap": overlap})
            if hits:
                break
    except Exception:  # noqa: BLE001
        pass
    # NVD keyword search (only when the class terms are specific enough)
    try:
        q = " ".join([repo.split("/")[-1]] + [t for t in terms[:2]])
        url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?" +
               urllib.parse.urlencode({"keywordSearch": q, "resultsPerPage": 20}))
        data = _get(url, None)
        for v in (data.get("vulnerabilities") or []) if isinstance(data, dict) else []:
            cve = v.get("cve") or {}
            desc = " ".join(str(d.get("value") or "") for d in cve.get("descriptions") or []
                            if d.get("lang") == "en")
            overlap = _match_advisory_text(desc, terms)
            if overlap:
                hits.append({"source": "nvd", "id": cve.get("id"),
                             "title": desc[:160],
                             "url": "https://nvd.nist.gov/vuln/detail/" + str(cve.get("id")),
                             "overlap": overlap})
    except Exception:  # noqa: BLE001
        pass
    seen = set()
    out = []
    for h in hits:
        key = (h.get("source"), h.get("id"))
        if key not in seen:
            seen.add(key)
            out.append(h)
    return out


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


def check(run_dir: Path, repo: str | None = None, token: str | None = None,
          advisories: bool = False) -> Gate:
    token = _token(token)
    target = read_json(run_dir / "target.json", {}) or {}
    repo_url = repo or (target.get("manifest") or {}).get("repo_url") or target.get("origin") or ""
    slug = repo_slug(repo_url)
    if not slug:
        return Gate(run_id=run_dir.name, repo=repo_url, verdict="blocked",
                    reasons=["not a GitHub repo; find the maintainer channel manually"])
    terms = keywords(run_dir)
    prior = find_prior_art(slug, terms, token)
    if advisories:
        for h in find_advisories(slug, terms, token):
            prior.append({"number": h.get("id"), "title": h.get("title"),
                          "state": "published", "url": h.get("url"),
                          "overlap": h.get("overlap"), "source": h.get("source"),
                          "advisory": True})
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

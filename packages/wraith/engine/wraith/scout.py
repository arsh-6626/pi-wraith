"""Target scouting: rank repos by the boundary they claim to enforce.

Random repos are mostly "by design". This scores candidates on the claim types
that survive a maintainer's rebuttal — confinement, tenancy, authz, approval,
sandbox — plus whether the repo is servable and has sinks at all. The output is
a shortlist with reasons, not a verdict.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .claims import extract, summarize
from .triage import assess
from .boot import servable
from .util import log, walk_code

CACHE = Path(os.environ.get("WRAITH_SCOUT_CACHE", Path.home() / ".wraith" / "scout"))

# claim kinds a maintainer cannot hand-wave away ("you configured it" does not
# answer "your allowlist is bypassable")
VALUE = {
    "path_confinement": 10,
    "tenant_isolation": 9,
    "auth_scope": 8,
    "command_allowlist": 8,
    "approval_gate": 7,
    "sandbox": 6,
    "read_only": 5,
    "secrets_redaction": 4,
}
PRIME_KINDS = {"path_confinement", "tenant_isolation", "auth_scope", "command_allowlist"}


@dataclass
class Candidate:
    repo: str
    root: str
    score: int = 0
    grade: str = "avoid"
    verifiable: list = field(default_factory=list)
    claim_only: list = field(default_factory=list)
    servable: bool = False
    servable_why: str = ""
    triage: str = ""
    reasons: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _acquire(repo: str) -> Path | None:
    if repo.startswith(("http://", "https://", "git@")):
        slug = repo.rstrip("/").split("/")[-2] + "-" + repo.rstrip("/").split("/")[-1].removesuffix(".git")
        dst = CACHE / slug
        if dst.is_dir():
            return dst
        dst.parent.mkdir(parents=True, exist_ok=True)
        log(f"scout: cloning {repo}")
        code, _, err = subprocess.run(["git", "clone", "--depth", "1", "-q", repo, str(dst)],
                                      capture_output=True, text=True, timeout=300).returncode, "", ""
        if code != 0:
            return None
        return dst
    p = Path(repo).expanduser()
    return p if p.is_dir() else None


def score(repo: str) -> Candidate | None:
    root = _acquire(repo)
    if not root:
        return None
    claims = extract(root)
    cs = summarize(claims)
    ver = list(cs.get("verifiable", []))
    claim_only = [k for k, v in cs.get("kinds", {}).items() if not v["enforced"]]
    ok, why = servable(root)
    tri = assess(root)
    points = sum(VALUE.get(k, 3) for k in ver) + (5 if ok else 0)
    if tri.score >= 45:
        points += 3
    if any(k in PRIME_KINDS for k in ver) and ok:
        grade = "prime"
    elif points >= 15:
        grade = "candidate"
    elif claim_only and not ver:
        grade = "policy-only"
    else:
        grade = "avoid"
    reasons = []
    for k in ver:
        reasons.append(f"claims+enforces {k} (+{VALUE.get(k, 3)})")
    if ok:
        reasons.append(f"servable: {why}")
    else:
        reasons.append(f"not servable: {why}")
    for k in claim_only:
        reasons.append(f"claims {k} but no enforcement site")
    return Candidate(repo=repo, root=str(root), score=points, grade=grade,
                     verifiable=ver, claim_only=claim_only, servable=ok,
                     servable_why=why, triage=f"{tri.grade}/{tri.score}", reasons=reasons)


def rank(repos: list[str]) -> list[Candidate]:
    out = [c for c in (score(r) for r in repos) if c]
    out.sort(key=lambda c: (-c.score, c.grade != "prime", c.repo))
    return out


def render(cands: list[Candidate]) -> str:
    lines = [f"{'grade':<12} {'score':<6} {'repo':<44} reasons", "-" * 120]
    for c in cands:
        lines.append(f"{c.grade:<12} {c.score:<6} {c.repo[-44:]:<44} " + "; ".join(c.reasons[:3]))
    return "\n".join(lines)

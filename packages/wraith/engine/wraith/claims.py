"""Boundary claims: what the vendor says they enforce, and where they enforce it.

A finding is only reportable against a claim the vendor wrote down. This reads
their docs, extracts the claim, and looks for the code that is supposed to
enforce it. A claim with no enforcement site is a policy statement; a claim with
an enforcement site is a testable boundary — and the only thing worth grading a
CVE against.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from pathlib import Path

from .util import walk_code

DOC_GLOBS = ("README*", "SECURITY*", "docs/*.md", "docs/**/*.md", "*.md", "INSTALL*")


# a claim is only "verifiable" when a STRONG pattern appears: the loose pattern
# may match a helper, a test, or a comment; the strong one is the enforcement
STRONG = {
    "path_confinement": r"(is_path_allowed|is_relative_to|commonpath|realpath|safe_join|allowed_directories|_allowed_dirs)",
    "command_allowlist": r"(DANGEROUS_COMMANDS|validate_command|ALLOW_COMMANDS|allowlist|whitelist)",
    "read_only": r"(if\s+read_?only|readOnly\s*[):]|--read-only|write_allowed)",
    "tenant_isolation": r"(tenant_?id\w*\s*[=!]|where.*tenant|tenant.*filter|org_?id.*where|scope.*tenant)",
    "approval_gate": r"(ui\.confirm|approval_required|requires_approval|await\s+confirm|approve_action)",
    "sandbox": r"(seccomp|nsjail|bubblewrap|firejail|unshare|chroot|gVisor|runsc)",
    "auth_scope": r"(oauth|authorize\(|scope[s]?\s*[=:]|verify_token|require_auth)",
    "secrets_redaction": r"(redact|REDACTED|SECRET_MARKERS)",
}


@dataclass
class Claim:
    kind: str
    claim: str
    doc: str
    line: int
    enforcement: list = field(default_factory=list)   # [{file, line, text, strong}]
    score: float = 0.0                                 # 1.0 claim+strong code, 0.4 claim only

    @property
    def enforced(self) -> bool:
        return any(e.get("strong") for e in self.enforcement)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["enforced"] = self.enforced
        return d


RULES: list[tuple[str, str, str]] = [
    # kind, claim regex (docs), enforcement regex (code)
    ("path_confinement",
     r"(allowed|permitted|restricted) (director|path|folder|root)|within (the )?(allowed|specified) (director|path)|path traversal|directory traversal",
     r"(is_path_allowed|is_relative_to|commonpath|realpath|safe_join|resolve\(\).*startswith|startswith\(allowed|_allowed_dirs|allowed_directories)"),
    ("command_allowlist",
     r"allowlist(ed)? command|whitelist(ed)? command|only .* configured shells|command whitelist",
     r"(ALLOW_COMMANDS|allowlist|whitelist|validate_command|DANGEROUS_COMMANDS)"),
    ("read_only",
     r"read[- ]only|no write|non[- ]destructive",
     r"(read_only|readonly|READ_ONLY|--read-only|write_allowed)"),
    ("tenant_isolation",
     r"multi[- ]tenant|tenant isolation|per[- ]tenant|isolated tenant",
     r"(tenant_id|tenantId|org_id|orgId|row_level|RLS)"),
    ("approval_gate",
     r"requires? (approval|confirmation|consent)|user (must )?(approve|confirm)|confirmation prompt",
     r"(approve|confirm|approval|consent|ui\.confirm|ask_user)"),
    ("sandbox",
     r"sandbox(ed)?|isolat(ed|ion)|container",
     r"(seccomp|nsjail|bubblewrap|firejail|unshare|chroot|seccomp_profile|gVisor|runsc)"),
    ("auth_scope",
     r"OAuth|scope|bearer token|api key|permission|role",
     r"(oauth|scope|bearer|api_key|authorize|permission|role)"),
    ("secrets_redaction",
     r"redact|never log.*(secret|token)|credential",
     r"(redact|REDACTED|SECRET_MARKERS|sanitize)"),
]


def _docs(root: Path, limit: int = 120_000) -> list[tuple[str, str]]:
    out, seen, total = [], set(), 0
    for pattern in DOC_GLOBS:
        for p in root.glob(pattern):
            if not p.is_file() or p in seen:
                continue
            seen.add(p)
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            out.append((str(p.relative_to(root)), text))
            total += len(text)
            if total > limit:
                return out
    return out


def extract(root: str | Path) -> list[Claim]:
    root = Path(root)
    docs = _docs(root)
    claims: list[Claim] = []
    for kind, claim_rx, enforce_rx in RULES:
        crx = re.compile(claim_rx, re.I)
        for doc, text in docs:
            for m in crx.finditer(text):
                line = text[:m.start()].count("\n") + 1
                sentence = text.splitlines()[line - 1].strip()[:200]
                claim = Claim(kind=kind, claim=sentence, doc=doc, line=line)
                claims.append(claim)
                break  # one claim per kind per document
            else:
                continue
            break
    # look for enforcement once per kind
    code: list[tuple[str, str]] = []
    for p in walk_code(root):
        try:
            code.append((str(p.relative_to(root)), p.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    for claim in claims:
        weak = re.compile(dict((k, e) for k, _, e in RULES)[claim.kind])
        strong = re.compile(STRONG[claim.kind])
        for rel, text in code:
            for m in weak.finditer(text):
                ln = text[:m.start()].count("\n") + 1
                snippet = text.splitlines()[ln - 1].strip()[:160]
                claim.enforcement.append({"file": rel, "line": ln, "text": snippet,
                                          "strong": bool(strong.search(snippet))})
                if len(claim.enforcement) >= 5:
                    break
            if sum(1 for e in claim.enforcement if e["strong"]) >= 2:
                break
        claim.score = 1.0 if claim.enforced else (0.4 if claim.enforcement else 0.0)
    return claims


def summarize(claims: list[Claim]) -> dict:
    kinds = {}
    for c in claims:
        cur = kinds.setdefault(c.kind, {"claim": c.claim, "doc": f"{c.doc}:{c.line}",
                                        "enforced": c.enforced, "sites": len(c.enforcement)})
        if c.enforced:
            cur["enforced"] = True
            cur["sites"] = max(cur["sites"], len(c.enforcement))
    verifiable = [k for k, v in kinds.items() if v["enforced"]]
    return {"claims": len(claims), "kinds": kinds,
            "verifiable": verifiable,
            "score": round(min(1.0, 0.15 * len(verifiable) + 0.05 * len(kinds)), 3)}

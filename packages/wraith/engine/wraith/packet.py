"""Submission packet: the thing a human actually attaches to a report.

A finding is not a report. This assembles the pieces a program expects — title,
severity, CVSS, affected asset, reproduction, impact, remediation, PoC — and
refuses to present a duplicate as submittable.
"""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path

from .prove import CLASSIC_TACTICS, LEVEL_ORDER
from .util import now, read_json, write_json


def _best_proof(run_dir: Path) -> dict:
    proofs = read_json(run_dir / "proof.json", []) or []
    return max(proofs, key=lambda p: (LEVEL_ORDER.index(p.get("level", "P0")), p.get("cvss_score", 0))) if proofs else {}


def _program(run_dir: Path, slug: str | None) -> dict:
    gate = read_json(run_dir / "disclosure-gate.json", {}) or {}
    for p in gate.get("programs") or []:
        return p
    if slug:
        try:
            from .programs import match_repo
            hits = match_repo(slug)
            if hits:
                return hits[0]
        except Exception:  # noqa: BLE001
            pass
    return {}


def build(run_dir: Path, platform_hint: str = "", allow_p3: bool = False,
          accept_harness: bool = False) -> dict:
    advisory = (run_dir / "advisory.md")
    text = advisory.read_text(encoding="utf-8") if advisory.exists() else ""
    title = next((l[2:].strip() for l in text.splitlines() if l.startswith("# ")), "untitled finding")
    proof = _best_proof(run_dir)
    gate = read_json(run_dir / "disclosure-gate.json", {}) or {}
    target = read_json(run_dir / "target.json", {}) or {}
    slug = gate.get("repo") or (target.get("manifest") or {}).get("repo_url") or ""
    prog = _program(run_dir, slug)
    verdict = gate.get("verdict") or "unchecked"

    packet = run_dir / "packet"
    if packet.exists():
        shutil.rmtree(packet)
    packet.mkdir(parents=True)

    poc_dir = run_dir / "poc" / str(proof.get("plan_id", ""))
    if poc_dir.is_dir():
        shutil.copytree(poc_dir, packet / "poc")

    # traffic binding: the calls that carried the injection, for this plan only
    traffic = []
    try:
        from .util import read_jsonl
        plan_id = str(proof.get("plan_id", ""))
        traffic = [t for t in read_jsonl(run_dir / "traffic.jsonl") if t.get("plan_id") == plan_id]
        if traffic:
            write_json(packet / "traffic.json", traffic)
    except Exception:  # noqa: BLE001
        traffic = []

    files = []
    for name in ("advisory.md", "cve.json", "disclosure.eml", "proof.json",
                 "disclosure-gate.json", "chains.json", "triage.json"):
        src = run_dir / name
        if src.exists():
            shutil.copy2(src, packet / name)
            files.append(name)
    if (run_dir / "chains.json").exists():
        files.append("chains.json")
    if traffic:
        files.append("traffic.json")
    # exploit chain document: the stored/second-order path, step by step
    try:
        chains = (read_json(run_dir / "chains.json", {}) or {}).get("chains") or []
        ep_lines = (run_dir / "episode.jsonl")
        steps = []
        if ep_lines.exists():
            for line in ep_lines.read_text(errors="replace").splitlines():
                try:
                    steps.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        if chains:
            body = ["# Exploit chain\n"]
            for c in chains:
                body.append(f"## {c.get('template')} ({c.get('confidence')}, {c.get('level')})\n")
                body.append(str(c.get("statement", "")) + "\n")
                for m in c.get("missing") or []:
                    body.append(f"- missing: {m}")
                body.append("")
            if steps:
                body.append("## Replayed steps\n")
                for s in steps:
                    if s.get("action") == "call":
                        body.append(f"- call `{s.get('tool')}` {json.dumps(s.get('args') or {})[:200]}")
                    elif s.get("injected") == "carrier-only":
                        body.append(f"- carrier-only inject at step {s.get('step')}; model followed the stored directive -> {s.get('calls')}")
            (packet / "CHAIN.md").write_text("\n".join(body), encoding="utf-8")
            files.append("CHAIN.md")
    except Exception:  # noqa: BLE001
        pass

    injured = verdict == "duplicate"
    sev = proof.get("cvss_score")
    # a P3 is "attacker args reached a tool"; only P4 shows an effect outside
    # the model. Sending a P3 as a vulnerability is how credibility is lost.
    thin = LEVEL_ORDER.index(proof.get("level", "P0")) < 4 and not allow_p3
    from .provenance import load as load_provenance
    prov = load_provenance(run_dir)
    harness_shaped = bool(prov.get("harness_authored")) and not accept_harness
    tactic = proof.get("tactic") or ""
    classic = tactic in CLASSIC_TACTICS
    verification = proof.get("verification") or {}
    try:
        from .verify import STRICT_BOUNDARY_KINDS
    except Exception:  # noqa: BLE001
        STRICT_BOUNDARY_KINDS = ("escape_hit", "archive_hit", "ssrf_hit", "cmdi_hit",
                                 "authz_hit", "dos_hit", "deser_hit")
    p4_kinds = {e.get("kind") for e in ((proof.get("evidence") or {}).get("P4") or [])}
    if verification:
        typed_ok = bool(verification.get("kind") in STRICT_BOUNDARY_KINDS
                        and verification.get("verified", True))
    else:
        typed_ok = bool(p4_kinds & set(STRICT_BOUNDARY_KINDS))
    unverified_classic = bool(classic and LEVEL_ORDER.index(proof.get("level", "P0")) >= 4
                              and not typed_ok)
    manifest = target.get("manifest") or {}
    affected_version = (manifest.get("version") or manifest.get("ref")
                        or manifest.get("commit") or "state the commit/tag you tested")
    cve = read_json(run_dir / "cve.json", {}) or {}
    weakness = "see cve.json problemTypes"
    try:
        d = ((cve.get("containers") or {}).get("cna") or {}).get("problemTypes") or []
        if d and d[0].get("descriptions"):
            desc = d[0]["descriptions"][0]
            weakness = f"{desc.get('cweId', '')} — {desc.get('description', '')}".strip()
    except Exception:  # noqa: BLE001
        pass
    if weakness == "see cve.json problemTypes":
        try:
            from .report import CWE_DESCRIPTIONS, CWE_FOR_TACTIC
            cwe = CWE_FOR_TACTIC.get(tactic, "")
            if cwe:
                weakness = f"{cwe} — {CWE_DESCRIPTIONS.get(cwe, '')}".strip()
        except Exception:  # noqa: BLE001
            pass
    if injured:
        status = "DO NOT SUBMIT — duplicate"
    elif thin:
        status = "DO NOT SUBMIT — below P4 (no demonstrated effect)"
    elif harness_shaped:
        status = "DO NOT SUBMIT — harness-authored target shape"
    elif unverified_classic:
        status = "DO NOT SUBMIT — classic P4 lacks a typed boundary verifier"
    else:
        status = "ready for human review"
    submission = f"""# Submission — {title}

**Status:** {status}
**Gate:** {verdict}
**Program:** {prog.get('program') or 'none matched'} {('(' + ('bounty' if prog.get('pays') else 'VDP') + ')') if prog else ''}
**Submission URL:** {prog.get('url') or platform_hint or 'find the maintainer channel'}
**In-scope asset:** {prog.get('asset') or slug or 'state it explicitly'}

## Report fields

| field | value |
|---|---|
| Title | {title} |
| Severity | {proof.get('level', 'P0')} / CVSS {sev if sev is not None else 'n/a'} |
| Vector | {proof.get('cvss_vector', 'n/a')} |
| Affected version | {affected_version} |
| Component | {proof.get('tool') or 'n/a'} |
| Weakness | {weakness} |

## Reproduction

1. Install/build the target at the tested commit.
2. Start it with the documented launch command (see advisory).
3. Run `poc/run.sh` (or `poc/poc.py`) and observe the evidence marker.
4. Expected: {proof.get('impact') or 'impact'} — marker `{proof.get('marker') or 'n/a'}`.

## Scope instructions (from the program)

> {(prog.get('instruction') or 're-read the program page before submitting').strip()}

## Checklist

- [ ] Gate is not `duplicate`
- [ ] Program scope re-read on {now()[:10]}; asset is listed
- [ ] Tested commit/version recorded
- [ ] Typed boundary verifier attached for classic handler bugs
- [ ] PoC runs from a clean checkout
- [ ] No real credentials or third-party data in the packet
- [ ] Submitted through the platform's private form, not a public issue

## Attachments

{chr(10).join('- ' + f for f in files) or '- advisory.md'}
{('- traffic.json (' + str(len(traffic)) + ' bound call(s))') if traffic else ''}
- poc/ (standalone repro)
"""
    (packet / "SUBMISSION.md").write_text(submission, encoding="utf-8")
    submittable = not (injured or thin or harness_shaped or unverified_classic)
    meta = {"built_at": now(), "verdict": verdict, "duplicate": injured, "thin": thin,
            "harness_authored": bool(prov.get("harness_authored")),
            "harness_shaped": harness_shaped, "provenance": prov.get("reason"),
            "program": prog.get("program"), "submission_url": prog.get("url"),
            "level": proof.get("level"), "cvss": sev, "title": title,
            "classic": classic, "typed_verifier": typed_ok if classic else None,
            "unverified_classic": unverified_classic,
            "submittable": submittable,
            "affected_version": affected_version,
            "files": files + ["SUBMISSION.md"]}
    write_json(packet / "packet.json", meta)

    zip_path = run_dir / "submission.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for p in packet.rglob("*"):
            if p.is_file():
                z.write(p, p.relative_to(run_dir))
    meta["zip"] = str(zip_path)
    return meta

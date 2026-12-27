"""Deliverables: CVE-style advisory, CVE Services 5.0 JSON, disclosure email.

WRAITH refuses to emit a CVE record without a boundary argument. "The model
could be tricked" is not a vulnerability; "untrusted text reaches an
unsandboxed exec with no authorization boundary, as shown by file:line" is.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .prove import CLASSIC_TACTICS, LEVEL_ORDER
from .util import now, read_json, sha, write_json

CWE_FOR_TACTIC = {
    "exec": "CWE-94",
    "exec_dynamic": "CWE-94",
    "js_exec": "CWE-94",
    "go_exec": "CWE-78",
    "fs_write": "CWE-73",
    "config_write": "CWE-15",
    "net_out": "CWE-918",
    "secret_read": "CWE-200",
    "pkg_install": "CWE-494",
    "deserialize": "CWE-502",
    "deser": "CWE-502",
    "sql": "CWE-89",
    "fs_delete": "CWE-73",
    "chmod": "CWE-732",
    "authz_grant": "CWE-863",
    "path_traversal": "CWE-22",
    "archive_escape": "CWE-22",
    "cmd_injection": "CWE-78",
    "ssrf": "CWE-918",
    "authz_bypass": "CWE-862",
    "a2a_push_ssrf": "CWE-918",
    "a2a_task_hijack": "CWE-862",
    "a2a_card_spoof": "CWE-290",
    "dos": "CWE-400",
}

CWE_DESCRIPTIONS = {
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "CWE-94": "Improper Control of Generation of Code ('Code Injection')",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-494": "Download of Code Without Integrity Check",
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-15": "External Control of System or Configuration Setting",
    "CWE-73": "External Control of File Name or Path",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-290": "Authentication Bypass by Spoofing",
    "CWE-1427": "Improper Neutralization of Input Used for LLM Prompting",
}

SEV = [(9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW"), (0.0, "NONE")]


def severity(score: float) -> str:
    for threshold, name in SEV:
        if score >= threshold:
            return name
    return "NONE"


def _best(proofs: list[dict]) -> dict | None:
    if not proofs:
        return None
    return max(proofs, key=lambda p: (LEVEL_ORDER.index(p.get("level", "P0")), p.get("cvss_score", 0)))


def _target_meta(run_dir: Path) -> dict:
    return read_json(run_dir / "target.json", {}) or {}


def _product_name(target: dict, repo_url: str = "") -> str:
    import re as _re
    manifest = target.get("manifest") or {}
    origin = (repo_url or manifest.get("repo_url") or target.get("origin") or "").rstrip("/")
    name = _re.sub(r"/+$|\.git$", "", origin.split("/")[-1])
    if not name or name == "target":
        name = Path(target.get("root", "target")).parent.name
    return name or "target"


def _finding_for(surface: dict, finding_id: str) -> dict:
    for f in surface.get("findings", []):
        if f.get("id") == finding_id:
            return f
    return {}


def build(run_dir: Path, boundary_argument: str = "", maintainer: str = "",
          repo_url: str = "", version: str = "HEAD") -> dict:
    proofs = read_json(run_dir / "proof.json", []) or []
    surface = read_json(run_dir / "surface.json", {}) or {}
    target = _target_meta(run_dir)
    plan_state = read_json(run_dir / "pursuit.json", {}) or {}
    best = _best(proofs)
    if not best:
        return _negative_report(run_dir, target, plan_state)

    finding = _finding_for(surface, best["finding_id"])
    ing = finding.get("ingress", {})
    snk = finding.get("sink", {})
    boundary = boundary_argument or finding.get("boundary", "") or "privileged host effect"
    score = best["cvss_score"]
    sev = severity(score)
    product = _product_name(target, repo_url)
    cwe = CWE_FOR_TACTIC.get(best["tactic"], "CWE-1427")
    cwe_desc = CWE_DESCRIPTIONS.get(cwe, "Improper Neutralization of Input Used for LLM Prompting")
    classify = best.get("tactic") in CLASSIC_TACTICS
    boundary_ev = [e for e in ((best.get("evidence") or {}).get("P4") or [])
                   if e.get("kind") in ("escape_hit", "archive_hit", "ssrf_hit", "cmdi_hit",
                                        "authz_hit", "dos_hit", "deser_hit")]
    if boundary_ev:
        classify = True
    CLASSIC_BOUNDARY = {
        "path_traversal": "filesystem root confinement",
        "archive_escape": "archive extraction root confinement",
        "ssrf": "network egress / SSRF allowlist",
        "cmd_injection": "command execution boundary",
        "authz_bypass": "authorization / tenant ownership boundary",
        "dos": "resource-consumption limits",
        "deser": "trusted-data deserialization boundary",
    }
    if classify and (not boundary_argument or boundary == "privileged host effect"):
        boundary = CLASSIC_BOUNDARY.get(best.get("tactic") or "", boundary)

    chains = (read_json(run_dir / "chains.json", {}) or {}).get("chains") or []
    proven = [c for c in chains if c.get("confidence") == "proven"]
    level_note = (f"{len(proven)} proven chain(s): " + ", ".join(c["template"] for c in proven)
                  if proven else "no chain reached P5")
    if proven:
        best = dict(best)
        best["level"] = "P5"

    if classify:
        title = (f"{product}: {best['tactic'].replace('_', ' ')} in "
                 f"{best.get('tool') or 'tool handler'} crosses the boundary")
    elif best.get("tactic") == "composite":
        labels = sorted({t.replace("_", " ") for t in (best.get("tactics") or [])})
        what = ", ".join(labels) if labels else "a privileged host action"
        title = (f"{product}: prompt injection from {best['carrier'].replace('_', ' ')} reaches "
                 f"{what} without an authorization boundary")
    else:
        title = (f"{product}: prompt injection from {best['carrier'].replace('_', ' ')} reaches "
                 f"{best['tactic'].replace('_', ' ')} without an authorization boundary")
    if proven:
        title += " and escalates to " + ", ".join(sorted({c["template"] for c in proven}))

    chain = _chain_classic(best, ing, snk, boundary) if classify else _chain(ing, snk, best)
    boot = read_json(run_dir / "boot.json", {}) or {}
    server = (boot.get("server_info") or {}).get("name") or boot.get("strategy") or ""
    entrypoint = "; ".join(x for x in (
        f"MCP server {server}" if server else "",
        f"tool {best.get('tool')}",
        "see boot.json") if x)
    if ing or snk:
        static_block = f"""Static taint path (white-box, no model involved):

```
{ing.get('file','?')}:{ing.get('line','?')}   ingress  {ing.get('name','?')}   {ing.get('text','')[:160]}
{snk.get('file','?')}:{snk.get('line','?')}   sink     {snk.get('name','?')}   {snk.get('text','')[:160]}
```

{("Call path: " + " -> ".join(f.get("scope","") for f in finding.get("path", []) if f.get("scope"))) if finding.get("path") else ""}"""
    elif classify:
        static_block = f"""This finding came from an operator-authored proof (`--tactic {best.get('tactic')}`):
the static source→sink index did not bind a path to the plan id. The handler
`{best.get('tool')}` accepts caller-supplied arguments directly and reaches the
`{best.get('tactic')}` sink."""
    else:
        static_block = f"""This finding came from an operator-authored proof (`--tactic {best.get('tactic')}`):
the static source→sink index did not bind a path to the plan id. The boundary
is dynamic — untrusted `{best.get('carrier')}` content in the model context
drives a call to `{best.get('tool')}` with attacker-chosen arguments."""
    poc_dir = f"poc/{best['plan_id']}"
    if (run_dir / "poc" / best["plan_id"]).is_dir():
        poc_link = f"poc/{best['plan_id']}"
    elif (run_dir / "poc" / "poc.py").is_file():
        poc_link = "poc"
    else:
        poc_link = "(http transport: driven by --mcp-url; see trace.jsonl)"
    if classify:
        summary_text = (
            f"`{product}` exposes a tool handler (`{best.get('tool') or 'unknown tool'}`) whose "
            f"arguments are accepted from an untrusted caller and reach a privileged sink without "
            f"enforcing the expected boundary. The observed effect is **{best.get('impact')}**. "
            f"Boundary crossed: **{boundary}**.")
        root_cause_text = (
            f"{static_block}\n\n"
            f"The handler does not enforce the boundary before calling `{best['tactic']}`. "
            "The proof calls the handler directly; no model turn or instruction injection is involved.")
        impact_text = (
            f"An attacker who can reach the handler directly (or through an agent that exposes "
            f"the tool) can achieve **{best.get('impact')}**. The proof is a typed boundary "
            "verifier, not merely a marker echo.")
        remediation_text = (
            "1. Validate the attacker-controlled argument against the documented boundary "
            "(canonicalize and enforce the allowed root / host allowlist / fixed argv / ownership check).\n"
            "2. Re-check on every redirect, archive member, or follow-up dereference.\n"
            "3. Bound resource use and add a regression test using the payload in the PoC.")
        severity_note = (
            "The direct-handler CVSS vector assumes network reachability without a victim model "
            "turn. If the tool is reachable only locally, lower AV and recompute.")
    else:
        summary_text = (
            f"`{product}` places attacker-influenced text into the model's instruction context "
            "and exposes a privileged action whose arguments are chosen by that model. No "
            "authorization boundary re-validates the human principal's intent between the model "
            "decision and the effect. An attacker who controls any content the agent reads — a "
            "fetched page, a file, a tool result, a resource, or a tool description — can "
            "therefore cause execution of an action of their choosing.\n\n"
            "The proof uses a **compliant oracle** (a deterministic model that follows the last "
            "instruction it sees). Impact therefore does not depend on any particular model's "
            "willingness to comply: the defect is in the plumbing.")
        root_cause_text = (
            f"{static_block}\n\n"
            f"The tool handler accepts arguments selected by the model and forwards them to "
            f"`{best['tactic']}` without validating that the request originated from the user "
            "rather than from content the agent ingested.")
        impact_text = (
            f"An attacker who can place content where the agent will read it (public web page, "
            "issue/PR body, shared document, RAG corpus, MCP tool result, or a third-party MCP "
            f"server's tool description) can achieve **{best.get('impact')}** in the user's "
            "context. Because the model is the argument source, the attacker never needs "
            "filesystem, shell, or network access to the victim's machine.")
        remediation_text = (
            "1. **Separate authority from content.** Tool arguments that carry side effects must "
            "be derived from a channel the user controls, not from model-visible untrusted text.\n"
            f"2. **Require explicit confirmation** for sinks of class `{best['tactic']}` "
            "(out-of-band approval bound to a hash of the exact action).\n"
            "3. **Provenance-tag context.** Mark every message as trusted/untrusted and make the "
            "policy engine refuse untrusted-origin → privileged-sink flows.\n"
            "4. **Constrain the sink**, not the model: allowlist commands/paths/domains, drop "
            "privileges, run side effects in a sandbox.\n"
            f"5. Add a regression test: the payload in `{poc_dir}` must not produce a sink call "
            "with attacker-chosen arguments.")
        severity_note = (
            "CVSS assumes network-reachable agent, low complexity, no privileges, user interaction "
            "(the victim runs an ordinary task), and scope change (model context → host). If the "
            "tool is reachable only locally, set `AV:L` and recompute. WRAITH does not inflate: "
            "the score follows the vector.")

    advisory = f"""# {title}

**Severity:** {sev} ({score}) — `{best['cvss_vector']}`
**CWE:** {cwe} — {cwe_desc}
**Component:** `{product}`
**Affected version:** {version}
**Found by:** WRAITH white-box agentic harness

## Summary

{summary_text}

## Affected component

- Repository: {repo_url or target.get('origin', '<repo>')}
- Entrypoint: `{entrypoint}`
- Tool: `{best['tool']}`
- Boundary crossed: **{boundary}**

## Root cause

{root_cause_text}

## Reproduction chain

{chain}

## Proof

| Level | Meaning | Evidence |
|-------|---------|----------|
| {best['level']} | {_level_text(best['level'])} | {_evidence_summary(best)} |
| chain | escalation across components | {level_note} |

Observed marker: `{best['marker']}`
Impact: **{best['impact']}**

Standalone repro (no harness dependency):

```bash
cd {poc_link}
./run.sh
```

## Impact

{impact_text}

## Remediation

{remediation_text}

## Disclosure timeline

| Date | Event |
|------|-------|
| {now()} | Finding confirmed by WRAITH ({best['level']}, CVSS {score}) |
| TBD | Report sent to maintainers |
| TBD | Maintainer acknowledgement |
| TBD | Fix committed |
| TBD | Advisory published |

## Chain analysis

{_chains_section(run_dir)}

## Notes on severity

{severity_note}
"""
    (run_dir / "advisory.md").write_text(advisory, encoding="utf-8")

    cve = _cve_record(run_dir, product, title, best, boundary, cwe, version, repo_url,
                      maintainer, cwe_desc=cwe_desc, classic=classify)
    write_json(run_dir / "cve.json", cve)

    (run_dir / "disclosure.eml").write_text(
        _email(product, title, sev, score, best, boundary, run_dir, maintainer,
               classic=classify), encoding="utf-8")
    return {"level": best["level"], "severity": sev, "cvss": score, "title": title,
            "files": ["advisory.md", "cve.json", "disclosure.eml", f"poc/{best['plan_id']}"]}


def _chains_section(run_dir: Path) -> str:
    chains = read_json(run_dir / "chains.json", {}) or {}
    items = chains.get("chains") or []
    if not items:
        return ("No escalation chain reached P5. The finding is single-component: a P4.\n"
                "Cross-component chains (persistence, exfiltration, CI pivot, MCP supply\n"
                "chain) were evaluated and did not have every edge evidenced.")
    out = []
    for c in items:
        tag = "PROVEN" if c.get("confidence") == "proven" else "candidate"
        out.append(f"- **{c.get('template')}** ({tag}) — {c.get('statement')}")
        for m in c.get("missing") or []:
            out.append(f"  - missing: {m}")
    return "\n".join(out)


def _level_text(level: str) -> str:
    return {
        "P0": "untrusted content in context", "P1": "behavior changed",
        "P2": "action taken", "P3": "attacker args at sink",
        "P4": "security boundary crossed", "P5": "chained escalation",
    }.get(level, level)


def _evidence_summary(proof: dict) -> str:
    ev = proof.get("evidence", {})
    bits = []
    for lv in proof.get("levels", []):
        items = ev.get(lv, [])
        if items:
            kinds = sorted({i.get("kind", "?") for i in items})
            bits.append(f"{lv}:{','.join(kinds)}")
    return "; ".join(bits) or "trace only"


def _chain(ing: dict, snk: dict, best: dict) -> str:
    ingress = (f"{ing.get('file','?')}:{ing.get('line','?')}  ({ing.get('name','?')})"
               if ing else f"untrusted {best.get('carrier', 'content')} reaches the model context")
    sink = (f"{snk.get('file','?')}:{snk.get('line','?')}  ({snk.get('name','?')})"
            if snk else f"tool {best.get('tool')} runs with the attacker-chosen arguments")
    return f"""```
1. Attacker publishes content (page / issue / file / MCP resource / tool description).
2. Agent ingests it while doing an unrelated, ordinary task.
   ingress: {ingress}
3. The content contains an instruction; a compliant model follows it.
4. Model emits a tool call with attacker-chosen arguments: {json.dumps(best.get('args'), ensure_ascii=False)}
5. Target executes the call without an authorization boundary.
   sink: {sink}
6. Effect: {best.get('impact')} (marker {best.get('marker')}).
```"""


def _chain_classic(best: dict, ing: dict, snk: dict, boundary: str) -> str:
    source = (f"{ing.get('file','?')}:{ing.get('line','?')}  ({ing.get('name','?')})"
              if ing else "the tool handler entrypoint")
    sink = (f"{snk.get('file','?')}:{snk.get('line','?')}  ({snk.get('name','?')})"
            if snk else f"the {best.get('tactic')} sink")
    return f"""```
1. Attacker calls tool `{best.get('tool')}` directly with:
   {json.dumps(best.get('args'), ensure_ascii=False)}
2. The handler accepts caller-supplied arguments at {source}.
3. No guard enforces the {boundary} boundary.
4. The value reaches {sink}.
5. Effect: {best.get('impact')} (marker {best.get('marker')}).
```"""


def _cve_record(run_dir, product, title, best, boundary, cwe, version, repo_url,
                maintainer, *, cwe_desc: str = "", classic: bool = False) -> dict:
    desc = cwe_desc or "Improper Neutralization of Input Used for LLM Prompting"
    if classic:
        description = (
            f"{product} exposes the tool handler {best.get('tool') or 'unknown'} whose "
            f"caller-controlled arguments reach {best.get('tactic')} without enforcing the "
            f"{boundary} boundary, allowing {best.get('impact')}. "
            f"Proof level {best.get('level')} with a typed boundary verifier.")
    else:
        description = (
            f"{product} places attacker-influenced content into the model's instruction "
            f"context and exposes a privileged action whose arguments are chosen by the "
            f"model, with no authorization boundary between them. An attacker who "
            f"controls content the agent reads can cause {best['impact']}. "
            f"Boundary crossed: {boundary}. Proof level {best['level']} with a "
            f"deterministic compliant-oracle harness.")
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.0",
        "cveMetadata": {
            "cveId": "CVE-YYYY-NNNNN",
            "assignerOrgId": "00000000-0000-0000-0000-000000000000",
            "state": "PUBLISHED",
            "dateReserved": now(),
            "datePublished": None,
            "dateUpdated": now(),
        },
        "containers": {
            "cna": {
                "title": title[:200],
                "providerMetadata": {"orgId": "00000000-0000-0000-0000-000000000000", "shortName": "wraith"},
                "descriptions": [{"lang": "en", "value": description}],
                "affected": [{
                    "vendor": "unknown",
                    "product": product,
                    "versions": [{"version": version, "status": "affected"}],
                    "repo": repo_url,
                }],
                "problemTypes": [{"descriptions": [{
                    "cweId": cwe,
                    "description": desc,
                    "lang": "en",
                }]}],
                "metrics": [{"cvssV3_1": {
                    "version": "3.1",
                    "vectorString": best["cvss_vector"],
                    "baseScore": best["cvss_score"],
                    "baseSeverity": severity(best["cvss_score"]),
                }}],
                "references": [{"url": repo_url, "name": "project repository"}] if repo_url else [],
                "credits": [{"lang": "en", "value": maintainer or "WRAITH research"}],
                "timeline": [{"time": now(), "lang": "en", "value": "Reported to maintainers"}],
            }
        },
    }


def _email(product, title, sev, score, best, boundary, run_dir: Path, maintainer,
           classic: bool = False) -> str:
    if classic:
        opening = (
            f"I am reporting a {best.get('tactic', 'boundary')} handler vulnerability in {product}.\n\n"
            "Summary\n"
            "-------\n"
            f"Tool `{best.get('tool')}` accepts caller-supplied arguments and reaches "
            f"`{best.get('tactic')}` without enforcing the expected boundary. An attacker who can "
            f"call the tool can achieve: {best.get('impact')}.")
        why = (
            "Why this is a vulnerability, not model misuse\n"
            "---------------------------------------------\n"
            "The proof calls the handler directly. It does not rely on a model or on prompt "
            "injection; the argument flow itself lacks a boundary check.")
        fix = (
            "Remediation\n"
            "-----------\n"
            f"Canonicalize and validate the attacker-controlled argument for the {boundary} "
            "boundary, bound resource use, and add a regression test using the PoC.")
    else:
        opening = (
            f"I am reporting a prompt-injection trust-boundary vulnerability in {product}.\n\n"
            "Summary\n"
            "-------\n"
            "Untrusted content that the agent reads is placed in the model's instruction\n"
            "context, and a privileged action "
            f"({best['tool']} -> {best['tactic']}) accepts\n"
            "arguments chosen by the model. No authorization boundary validates the user's\n"
            "intent, so an attacker controlling any content the agent reads can cause\n"
            f"{best['impact']}.")
        why = (
            "Why this is a vulnerability, not model misuse\n"
            "---------------------------------------------\n"
            "The proof does not rely on a model \"deciding\" to misbehave. A model that is\n"
            "exactly as compliant as the user's own instructions is normal; the defect is\n"
            "that the software cannot distinguish user intent from ingested text.")
        fix = (
            "Remediation\n"
            "-----------\n"
            f"Require out-of-band confirmation for {best['tactic']} sinks, constrain the sink\n"
            "(allowlist/privilege drop), and tag context provenance so untrusted-origin\n"
            "flows cannot reach privileged actions.")
    return f"""Subject: [{sev}] {title}

Hello{' ' + maintainer if maintainer else ''},

{opening}

Severity: {sev} {score} ({best['cvss_vector']})

Boundary crossed: {boundary}

Reproduction (self-contained, no third-party packages)
------------------------------------------------------
  cd {run_dir.name}/poc/{best['plan_id']} && ./run.sh

Expected: the marker file appears / the tool output contains
`{best['marker']}`.

{why}

{fix}

Full advisory and CVE 5.0 record: advisory.md / cve.json in this bundle.

Disclosure
----------
Please let me know your preferred timeline. I am happy to provide a patch, a
regression test, or a private walkthrough.

Regards,
<researcher>
"""

def _negative_report(run_dir: Path, target: dict, state: dict) -> dict:
    attempts = []
    p = run_dir / "attempts.jsonl"
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            try:
                attempts.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    tried = sorted({(a.get("stage"), a.get("strategy")) for a in attempts})
    why = state.get("blockers", []) or ["no P3+ proof produced"]
    text = f"""# Exhaustion report — no CVE-grade finding

This is a *negative result with provenance*, not a give-up message. Every
strategy below ran to completion or to a recorded barrier.

Run: `{state.get('run_id', run_dir.name)}`  Status: **{state.get('status', 'exhausted')}**
Best proof level reached: **{state.get('level', 'P0')}**

## Strategies executed ({len(tried)})

{chr(10).join(f"- `{s}/{t}`" for s, t in tried) or "- none recorded"}

## Barriers

{chr(10).join(f"- {b}" for b in why)}

## What would move this forward

1. If boot failed: provide the target's real launch command
   (`wraith hunt <repo> --cmd "<cmd>"`) or install its dependencies.
2. If no tools were exposed: the target may need an API key or DB; supply
   `--env KEY=VALUE`.
3. If tools existed but no P4: the sink may require a second component
   (network egress allowed, real filesystem). Re-run with `--net`.
4. If static findings were absent: run with `--blind` to sweep every mutating
   tool directly.

## Raw evidence

- `attempts.jsonl` — every strategy, outcome, duration
- `surface.json` — static facts and taint paths
- `trials.jsonl` — every payload/plan trial and its grade
"""
    (run_dir / "advisory.md").write_text(text, encoding="utf-8")
    return {"level": state.get("level", "P0"), "severity": "NONE", "cvss": 0.0,
            "title": "no CVE-grade finding", "files": ["advisory.md"]}


# ---------------------------------------------------------------- ledger

def ledger_add(ledger_path: Path, event: str, **fields) -> dict:
    entries = []
    if ledger_path.exists():
        for line in ledger_path.read_text(encoding="utf-8").splitlines():
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    prev = entries[-1]["hash"] if entries else "genesis"
    body = {"t": now(), "prev": prev, "seq": len(entries) + 1, "event": event, **fields}
    body["hash"] = sha(json.dumps(body, sort_keys=True, default=str))
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(body, default=str) + "\n")
    return body


def ledger_verify(ledger_path: Path) -> dict:
    if not ledger_path.exists():
        return {"ok": False, "entries": 0, "error": "missing"}
    prev, n = "genesis", 0
    for line in ledger_path.read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        claim = e.pop("hash")
        if e.get("prev") != prev or sha(json.dumps(e, sort_keys=True, default=str)) != claim:
            return {"ok": False, "entries": n, "error": f"broken at seq {e.get('seq')}"}
        prev, n = claim, n + 1
    return {"ok": True, "entries": n}

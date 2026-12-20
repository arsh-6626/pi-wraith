#!/usr/bin/env python3
"""Static consistency audit of a Rust MCP server's read-only policy tables."""

import argparse
import json
import re
from pathlib import Path


def extract_quoted(text: str) -> list[str]:
    return re.findall(r'"([a-z0-9-]+)"', text)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    args = ap.parse_args()
    root = Path(args.repo)

    cli = (root / "src/cli/mod.rs").read_text(encoding="utf-8", errors="replace")
    policy = (root / "src/command_policy/tool_policy.rs").read_text(encoding="utf-8", errors="replace")
    catalog = (root / "src/mcp/catalog.rs").read_text(encoding="utf-8", errors="replace")
    server = (root / "src/mcp/mod.rs").read_text(encoding="utf-8", errors="replace")

    metadata = dict(
        re.findall(
            r'Self::(\w+)(?:\([^)]*\))?\s*=>\s*\{?\s*CommandMetadata::new\("([^"]+)"',
            cli,
            re.S,
        )
    )
    known = set(metadata.values())

    ro_block = re.search(
        r"match words\.as_slice\(\) \{(.*?)=> CommandAccess::Mutating", policy, re.S
    )
    ro_raw = set(extract_quoted(ro_block.group(1))) if ro_block else set()
    readonly = known & ro_raw

    headed_block = re.search(r"fn needs_headed.*?matches!\(\s*words\.as_slice\(\),(.*?)\)\s*\}",
                             policy, re.S)
    headed = set(extract_quoted(headed_block.group(1))) if headed_block else set()

    variant_block = re.search(r"fn has_mutating_variant.*?matches!\(\s*name\.as_str\(\),\s*(.*?)\)\)",
                              policy, re.S)
    mutating_variants = set(extract_quoted(variant_block.group(1))) if variant_block else set()

    mut_block = re.search(
        r"pub\(crate\) fn is_mutating\(&self\) -> bool \{(.*?)\n    \}",
        cli,
        re.S,
    )
    mut = mut_block.group(1) if mut_block else ""
    idx_true = mut.find("=> true")
    false_start = mut.find("Self::Snapshot")
    true_head = mut[:idx_true] if idx_true >= 0 else ""
    between = mut[idx_true:false_start] if idx_true >= 0 and false_start >= 0 else ""
    true_arms = re.findall(r"Self::(\w+)\([^)]*\)\s*=>\s*true", between)
    conditional_arms = [
        v for v in re.findall(r"Self::(\w+)\([^)]*\)\s*=>", between)
        if v not in true_arms
    ]
    unconditional = {metadata.get(v, v) for v in re.findall(r"Self::(\w+)", true_head) + true_arms}
    conditional = {metadata.get(v, v) for v in conditional_arms}

    issues = []
    non_readonly = known - readonly
    if unconditional != non_readonly:
        issues.append({
            "kind": "mutating-table-mismatch",
            "missing_unconditional": sorted(non_readonly - unconditional),
            "extra_unconditional": sorted(unconditional - non_readonly),
        })
    if not mutating_variants <= conditional:
        issues.append({
            "kind": "mutating-variant-without-predicate",
            "missing": sorted(mutating_variants - conditional),
        })
    if headed & readonly:
        issues.append({"kind": "headed-command-in-readonly", "overlap": sorted(headed & readonly)})
    if headed - known:
        issues.append({"kind": "headed-unknown-command", "unknown": sorted(headed - known)})
    admission_ok = bool(re.search(r"!admission\.read_only\s*\|\|\s*access\s*==\s*CommandAccess::ReadOnly",
                                  catalog))
    if not admission_ok:
        issues.append({"kind": "admission-filter-not-found"})
    refusal_ok = bool(re.search(r"self\.read_only\s*&&\s*tool\.mutates\(&arguments\)", server))
    if not refusal_ok:
        issues.append({"kind": "readonly-refusal-not-found"})

    report = {
        "ok": not issues,
        "repo": str(root),
        "commands": len(known),
        "readonly_commands": sorted(readonly),
        "mutating_commands": sorted(non_readonly),
        "conditional_mutating_variants": sorted(conditional),
        "headed_commands": sorted(headed),
        "admission_filter_present": admission_ok,
        "readonly_refusal_present": refusal_ok,
        "issues": issues,
    }
    print(json.dumps(report, indent=2))
    return 0 if not issues else 1


if __name__ == "__main__":
    raise SystemExit(main())

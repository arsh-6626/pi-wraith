#!/usr/bin/env python3
"""Diff a client SDK source tree against an MCP wrapper server.

Reports the SDK's public methods with their HTTP routes and request-body
fields, which methods a wrapper tool delegates to, and what is left unexposed.
Usage:
  surface.py --sdk-src <dir> --wrapper <server.mjs>
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

SKIP_NAMES = ("test", "test-utils", "spec")


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"(?m)^\s*//.*$", "", text)
    return text


def block_after(lines: list[str], start: int) -> tuple[str, int]:
    """Return the brace-balanced function body starting at line index start.

    Overloaded signatures put braces inside the parameter list, so the body
    only opens on a line that closes the parameter parens and has a brace.
    """
    depth = 0
    parens = 0
    seen = False
    out: list[str] = []
    for i in range(start, len(lines)):
        line = lines[i]
        out.append(line)
        parens += line.count("(") - line.count(")")
        opens = "{" in line and parens <= 0
        if opens:
            seen = True
        if seen:
            depth += line.count("{") - line.count("}")
            if depth <= 0:
                return "\n".join(out), i
    return "\n".join(out), len(lines) - 1


def sdk_methods(sdk_src: Path) -> list[dict]:
    methods: list[dict] = []
    for path in sorted(sdk_src.rglob("*.ts")):
        if any(s in str(path) for s in SKIP_NAMES) or path.name.endswith(".d.ts"):
            continue
        src = strip_comments(path.read_text(encoding="utf-8"))
        lines = src.splitlines()
        cls = None
        i = 0
        while i < len(lines):
            line = lines[i]
            m = re.match(r"\s*(?:export\s+)?class\s+(\w+)", line)
            if m:
                cls = m.group(1)
                i += 1
                continue
            m = re.match(r"^\s{2}(?:(?:public|private|protected)\s+)?(?:async\s+)?(\*?)\s*(\w+)\s*\(", line)
            if cls and m and not line.strip().startswith(("constructor", "if", "for", "while", "return", "switch", "catch", "new ")):
                private = "private " in line
                name = m.group(2)
                if name in ("if", "for", "while", "switch", "catch", "function"):
                    i += 1
                    continue
                body, end = block_after(lines, i)
                route = ""
                rm = re.search(r"path:\s*[`\"']([^`\"']+)[`\"']", body)
                if rm:
                    route = "/v1/" + rm.group(1).lstrip("/")
                    mm = re.search(r"method:\s*[\"'](\w+)[\"']", body)
                    if mm:
                        route = mm.group(1).upper() + " " + route
                else:
                    um = re.search(r"new URL\(\s*[`\"']([^`\"']*?)(/v1/[^`\"']*)[`\"']", body)
                    if um:
                        accept = "application/x-ndjson" if "x-ndjson" in body else ""
                        route = "STREAM POST " + um.group(2) + (f" (Accept: {accept})" if accept else "")
                fields = set()
                for fm in re.finditer(r"(?:args|params|body)(?:\?)?\.(\w+)", body):
                    fields.add(fm.group(1))
                for bm in re.finditer(r"(?m)^\s*(\w+)\s*:", body):
                    key = bm.group(1)
                    if key not in ("path", "method", "query", "headers", "body", "filter", "sorts"):
                        continue
                    fields.add(key)
                if not private and not name.startswith("_") and name != "super":
                    methods.append(
                        {
                            "class": cls,
                            "name": name,
                            "route": route or "",
                            "fields": sorted(fields),
                            "file": str(path.name),
                        }
                    )
                i = end + 1
                continue
            i += 1
    # Collapse overloads and duplicate receivers: keep the richest entry.
    best: dict[tuple[str, str], dict] = {}
    for m in methods:
        key = (m["class"], m["name"])
        cur = best.get(key)
        if cur is None or (len(m["route"]), len(m["fields"])) > (len(cur["route"]), len(cur["fields"])):
            best[key] = m
    return list(best.values())


def body_fields(sdk_src: Path) -> dict[str, list[str]]:
    """Collect generic camelCase request-body fields named in builder helpers."""
    out: dict[str, list[str]] = {}
    for path in sorted(sdk_src.rglob("*.ts")):
        if any(s in str(path) for s in SKIP_NAMES):
            continue
        src = strip_comments(path.read_text(encoding="utf-8"))
        for m in re.finditer(r"function\s+(build\w+RequestBody)\s*\(", src):
            body, _ = block_after(src.splitlines(), src[: m.start()].count("\n"))
            keys = sorted({k for k in re.findall(r"args\.(\w+)", body)})
            out[f"{path.name}:{m.group(1)}"] = keys
    return out


def wrapper_surface(wrapper: Path) -> tuple[dict[str, list[str]], str]:
    raw = wrapper.read_text(encoding="utf-8")
    text = strip_comments(raw)
    tools: dict[str, list[str]] = {}
    # Each tool object starts at `name: "<tool>"`; its `run:` block ends at the
    # next `    },` at the object depth, which in our single-file wrappers is
    # the closing of the tool entry.
    starts = [(m.start(), m.group(1)) for m in re.finditer(r"\n\s{4}name:\s*[\"']([\w.-]+)[\"']", text)]
    trailer = text.find("\nconst byName")
    if trailer < 0:
        trailer = len(text)
    for idx, (pos, name) in enumerate(starts):
        end = starts[idx + 1][0] if idx + 1 < len(starts) else trailer
        blob = text[pos:end]
        calls = re.findall(r"\.(\w+)\s*\(", blob)
        run_at = blob.find("run:")
        run_blob = blob[run_at:] if run_at >= 0 else ""
        run_calls = sorted(set(re.findall(r"\.(\w+)\s*\(", run_blob)))
        tools[name] = run_calls or sorted(set(calls))
    return tools, text


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk-src", required=True)
    ap.add_argument("--wrapper", required=True)
    args = ap.parse_args()

    sdk_src = Path(args.sdk_src)
    wrapper = Path(args.wrapper)
    methods = sdk_methods(sdk_src)
    tools, wrapper_text = wrapper_surface(wrapper)

    exposed_by_method: dict[tuple[str, str], list[str]] = {}
    for tname, calls in tools.items():
        for c in calls:
            for m in methods:
                if m["name"] == c:
                    exposed_by_method.setdefault((m["class"], m["name"]), []).append(tname)

    print(f"SDK public methods: {len(methods)}  wrapper tools: {len(tools)}")
    print("\nEXPOSED")
    for (cls, mname), tnames in sorted(exposed_by_method.items()):
        route = next(m["route"] for m in methods if m["class"] == cls and m["name"] == mname)
        print(f"  {cls}.{mname:<16} {route:<45} <- {', '.join(sorted(set(tnames)))}")
    print("\nUNEXPOSED")
    for m in methods:
        if (m["class"], m["name"]) not in exposed_by_method:
            print(f"  {m['class']}.{m['name']:<16} {m['route']:<45} fields={','.join(m['fields'])}")
    print("\nBODY BUILDERS")
    for label, keys in body_fields(sdk_src).items():
        print(f"  {label}: {', '.join(keys)}")
        missing = []
        for k in keys:
            snake = re.sub(r"(?<!^)(?=[A-Z])", "_", k).lower()
            if k not in wrapper_text and snake not in wrapper_text:
                missing.append(k)
        if missing:
            print(f"    not sent by wrapper: {', '.join(missing)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

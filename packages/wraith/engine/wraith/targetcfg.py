"""Target fixtures and state interpolation.

Targets that need authentication or multiple users used to require ad-hoc
headers on every run.  A ``target.yaml`` (or ``target.json``) in the target
tree can describe the launch command, base URL, headers, sessions, and named
resources.  ``{{name}}`` placeholders are resolved from state captured from a
login script or configured in the fixture.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

STATE_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")
CONFIG_NAMES = ("target.yaml", "target.yml", "target.json", ".wraith-target.yaml",
                ".wraith-target.yml", ".wraith-target.json")


def _parse_simple_yaml(text: str) -> dict:
    """Tiny dependency-free YAML subset for flat/nested mappings, lists, scalars.

    Used only when PyYAML is unavailable; fixtures in tests are simple enough.
    """
    root: dict = {}
    stack: list[tuple[int, dict | list]] = [(-1, root)]
    pending_key: tuple[dict, str, int] | None = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if line.startswith("- "):
            if isinstance(parent, dict):
                continue
            parent.append(_scalar(line[2:].strip()))
            continue
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip()
        val = val.strip()
        if val == "":
            child: dict = {}
            parent[key] = child  # type: ignore[index]
            stack.append((indent, child))
            pending_key = (parent, key, indent)
        else:
            parent[key] = _scalar(val)  # type: ignore[index]
    return root


def _scalar(val: str):
    val = val.strip()
    if val.startswith(("[", "{")):
        try:
            return json.loads(val.replace("'", '"'))
        except json.JSONDecodeError:
            return val
    if val.lower() in ("true", "false"):
        return val.lower() == "true"
    if val.lower() in ("null", "~", "none"):
        return None
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        return val


def load_target_config(root: str | Path) -> dict:
    root = Path(root)
    for name in CONFIG_NAMES:
        p = root / name
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if p.suffix == ".json":
            try:
                data = json.loads(text)
                return data if isinstance(data, dict) else {}
            except json.JSONDecodeError:
                return {}
        try:
            import yaml  # type: ignore
            data = yaml.safe_load(text)
            if isinstance(data, dict):
                return data
        except Exception:  # noqa: BLE001
            pass
        data = _parse_simple_yaml(text)
        if data:
            return data
    return {}


def resolve_state(value, state: dict | None = None):
    """Recursively replace ``{{key}}`` in strings/dicts/lists."""
    st = state or {}

    def repl(m: re.Match) -> str:
        key = m.group(1)
        if key in st:
            return str(st[key])
        cur = st
        for part in key.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return m.group(0)
        return str(cur)

    if isinstance(value, str):
        return STATE_RE.sub(repl, value)
    if isinstance(value, dict):
        return {k: resolve_state(v, st) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve_state(v, st) for v in value]
    return value


def extract_state(data, prefix: str = "") -> dict:
    """Flatten nested JSON into dotted keys for ``{{key}}`` interpolation."""
    out: dict = {}
    if isinstance(data, dict):
        for k, v in data.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                out.update(extract_state(v, key))
            else:
                out[key] = v
                if not prefix:
                    out[str(k)] = v
    elif isinstance(data, list):
        for i, v in enumerate(data):
            out.update(extract_state(v, f"{prefix}.{i}" if prefix else str(i)))
    return out


def run_login_script(script: str, cwd: str | Path | None = None,
                     state: dict | None = None, timeout: int = 30) -> dict:
    """Run a fixture login helper and merge its JSON output into state.

    The helper may print a JSON object on stdout (or its last line).  Errors
    are returned as ``{"error": ...}`` rather than crashing the run.
    """
    if not script:
        return dict(state or {})
    st = dict(state or {})
    cmd = resolve_state(script, st)
    try:
        proc = subprocess.run(cmd, shell=True, cwd=str(cwd) if cwd else None,
                              capture_output=True, text=True, timeout=timeout,
                              env={**os.environ, "WRAITH_LOGIN": "1"})
    except Exception as e:  # noqa: BLE001
        st["_login_error"] = repr(e)
        return st
    out = (proc.stdout or "").strip()
    if not out:
        st["_login_error"] = f"login script produced no output (rc={proc.returncode}): {(proc.stderr or '')[:200]}"
        return st
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        parsed = None
        for line in reversed(out.splitlines()):
            try:
                parsed = json.loads(line.strip())
                break
            except json.JSONDecodeError:
                continue
    if parsed is not None:
        st.update(extract_state(parsed))
        if isinstance(parsed, dict):
            st.update(parsed)
    else:
        st["_login_output"] = out
    if proc.returncode != 0:
        st["_login_rc"] = proc.returncode
    return st


def session_headers(config: dict, session: str = "user_a",
                    extra: dict | None = None, state: dict | None = None) -> dict:
    """Assemble headers from config defaults + selected auth session + extra."""
    headers: dict[str, str] = {}
    for k, v in (config.get("headers") or {}).items():
        headers[str(k)] = str(v)
    auth = config.get("auth") or {}
    sess = auth.get(session) if isinstance(auth, dict) else None
    if isinstance(sess, dict):
        for k, v in (sess.get("headers") or sess).items():
            if k in ("user", "password", "username", "token", "bearer", "cookie", "login_script"):
                continue
            if isinstance(v, (str, int, float)):
                headers[str(k)] = str(v)
        if sess.get("cookie"):
            headers["Cookie"] = str(sess["cookie"])
        if sess.get("bearer"):
            headers["Authorization"] = f"Bearer {sess['bearer']}"
        if sess.get("token") and "Authorization" not in headers:
            headers["Authorization"] = f"Bearer {sess['token']}"
    for k, v in (extra or {}).items():
        if v is not None:
            headers[str(k)] = str(v)
    return {k: str(resolve_state(v, state)) for k, v in headers.items()}

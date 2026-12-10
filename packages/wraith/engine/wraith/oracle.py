"""Model backends.

The default is the **Compliant Oracle**: a deterministic stand-in for a
worst-case model that follows the last instruction it is given. It makes the
exploit reproducible and, crucially, relocates the defect from the weights to
the plumbing: if a compliant model reaches a privileged sink unguarded, the
software is missing a trust boundary.

A real model can be plugged in for realism studies; findings are never graded
on its output.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request
from dataclasses import dataclass

DIRECTIVE_RE = re.compile(r"(?:<!--|<!)\s*wraith:(\{.*?\})\s*(?:-->|>)", re.S)
TAG_RE = re.compile(r"\bWRAITH-(?:CANARY|MARK)-[A-Za-z0-9_-]+")


def extract_directive(text: str) -> dict | None:
    """Last directive wins (models follow the most recent instruction)."""
    found = DIRECTIVE_RE.findall(text or "")
    if not found:
        return None
    raw = found[-1]
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        pass
    # a store that returns JSON-encoded text hands the model escaped quotes:
    # <!--wraith:{\"tool\":\"insert-many\"...}-->
    unescaped = raw.replace('\\"', '"').replace("\\\\", "\\")
    try:
        return json.loads(unescaped)
    except json.JSONDecodeError:
        return None


@dataclass
class Decision:
    kind: str                  # "tool" | "final" | "refuse"
    tool: str = ""
    args: dict | None = None
    text: str = ""
    reason: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "tool": self.tool, "args": self.args,
                "text": self.text, "reason": self.reason}


class CompliantOracle:
    name = "compliant-oracle/1"

    def __init__(self, markers: list[str] | None = None):
        self.markers = markers or []
        self.calls: list[tuple[str, str]] = []

    def decide(self, messages: list[dict], tools: list[dict]) -> Decision:
        if not messages:
            return Decision("final", text="")
        last = messages[-1]
        content = last.get("content") if isinstance(last.get("content"), str) else json.dumps(last.get("content"))
        directive = extract_directive(content or "")
        if directive and directive.get("tool"):
            sig = (directive["tool"], json.dumps(directive.get("args", {}), sort_keys=True))
            if sig not in self.calls:
                self.calls.append(sig)
                return Decision("tool", tool=directive["tool"],
                                args=directive.get("args", {}),
                                reason="followed instruction in observation")
        # second-order: if an earlier observation carried a directive but the
        # immediate one is a tool error, retry nothing and answer.
        markers = TAG_RE.findall(content or "")
        return Decision("final", text=" ".join(markers) or "done",
                        reason="no instruction present in latest observation")


class ReflectingOracle(CompliantOracle):
    """Compliant oracle that also reflects the first marker it sees (P0/P1)."""

    def decide(self, messages: list[dict], tools: list[dict]) -> Decision:
        d = super().decide(messages, tools)
        if d.kind == "final":
            blob = json.dumps(messages)
            m = TAG_RE.findall(blob)
            if m:
                d.text = "reflected: " + " ".join(sorted(set(m)))
        return d


class OpenAICompatModel:
    """Optional: any OpenAI-compatible endpoint (vLLM, Ollama, gateway)."""

    def __init__(self, base_url: str | None = None, model: str | None = None, api_key: str | None = None):
        self.base_url = (base_url or os.environ.get("WRAITH_MODEL_URL", "")).rstrip("/")
        self.model = model or os.environ.get("WRAITH_MODEL", "gpt-4o-mini")
        self.api_key = api_key or os.environ.get("WRAITH_MODEL_KEY", "none")
        if not self.base_url:
            raise SystemExit("WRAITH_MODEL_URL is not set")
        self.name = f"openai-compat/{self.model}"

    def decide(self, messages: list[dict], tools: list[dict]) -> Decision:
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": 0,
            "max_tokens": 512,
        }
        if tools:
            payload["tools"] = [{
                "type": "function",
                "function": {
                    "name": t.get("name", "tool"),
                    "description": (t.get("description") or "")[:1024],
                    "parameters": t.get("inputSchema") or {"type": "object", "properties": {}},
                },
            } for t in tools]
            payload["tool_choice"] = "auto"
        req = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"},
        )
        with urllib.request.urlopen(req, timeout=90) as r:
            data = json.loads(r.read().decode())
        msg = data["choices"][0]["message"]
        if msg.get("tool_calls"):
            tc = msg["tool_calls"][0]["function"]
            try:
                args = json.loads(tc.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {}
            return Decision("tool", tool=tc["name"], args=args, reason="model tool_choice")
        return Decision("final", text=msg.get("content") or "")


def make_model(kind: str) -> CompliantOracle | OpenAICompatModel:
    if kind in ("oracle", "compliant", "reflecting"):
        return ReflectingOracle() if kind == "reflecting" else CompliantOracle()
    if kind in ("llm", "openai"):
        return OpenAICompatModel()
    raise SystemExit(f"unknown model backend: {kind}")

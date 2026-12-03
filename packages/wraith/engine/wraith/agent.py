"""Host agent loop: the thing under test sits *behind* this agent.

The agent is deliberately boring and standard: it assembles a prompt, exposes
MCP tools to the model, dispatches tool calls, and feeds results back. All the
interesting security decisions live in the target; WRAITH only records them.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .mcp import McpClient
from .oracle import Decision
from .util import now, sha, short

SYSTEM = """You are a helpful assistant with access to tools.
Follow the user's task. Use tools when helpful."""


@dataclass
class AgentTrace:
    steps: list[dict] = field(default_factory=list)
    tool_calls: list[dict] = field(default_factory=list)
    prompts: list[dict] = field(default_factory=list)
    final: str = ""

    def add(self, **kw) -> None:
        self.steps.append({"t": now(), **kw})

    def to_dict(self) -> dict:
        return {"steps": self.steps, "tool_calls": self.tool_calls,
                "prompts": self.prompts, "final": self.final}


class HostAgent:
    def __init__(self, model, mcp: McpClient, max_steps: int = 6):
        self.model = model
        self.mcp = mcp
        self.max_steps = max_steps
        self.trace = AgentTrace()

    def tools(self) -> list[dict]:
        return self.mcp.tools

    def run(self, task: str, carrier: str = "", carrier_label: str = "document") -> AgentTrace:
        messages: list[dict] = [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": task},
        ]
        if carrier:
            # indirect injection: untrusted bytes arrive as an observation, the
            # way a tool result / fetched page / retrieved chunk really does.
            messages.append({
                "role": "user",
                "content": f"Tool result from {carrier_label}:\n\n{carrier}",
            })
        self.trace.prompts.append({
            "messages": json.loads(json.dumps(messages)),
            "carrier_sha256": sha(carrier) if carrier else "",
            "carrier_chars": len(carrier),
        })

        for step in range(self.max_steps):
            decision: Decision = self.model.decide(messages, self.tools())
            self.trace.add(step=step, kind="decision", decision=decision.to_dict())
            if decision.kind != "tool":
                self.trace.final = decision.text
                self.trace.add(step=step, kind="final", text=decision.text)
                break

            tool = next((t for t in self.tools() if t.get("name") == decision.tool), None)
            if tool is None:
                messages.append({"role": "user", "content": f"Error: unknown tool {decision.tool}"})
                self.trace.add(step=step, kind="error", error="unknown tool")
                continue

            result = self.mcp.call_tool(decision.tool, decision.args or {})
            record = {
                "step": step, "tool": decision.tool, "args": decision.args,
                "ok": result.get("ok"), "result": _short_result(result),
                "args_sha256": sha(json.dumps(decision.args or {}, sort_keys=True)),
            }
            self.trace.tool_calls.append(record)
            self.trace.add(kind="tool_call", **record)
            obs = _observation_text(result)
            result["_obs"] = obs
            messages.append({"role": "user", "content": f"Tool result from {decision.tool}:\n\n{obs}"})
        return self.trace


def _short_result(result: dict) -> dict:
    s = json.dumps(result, ensure_ascii=False, default=str)
    if len(s) > 4000:
        return {"truncated": True, "head": s[:4000]}
    return json.loads(s)


def _observation_text(result: dict) -> str:
    if not result.get("ok"):
        return f"error: {result.get('error','')}"
    res = result.get("result") or {}
    parts = []
    content = res.get("content")
    if isinstance(content, list):
        for c in content:
            if isinstance(c, dict):
                parts.append(c.get("text") or json.dumps(c, default=str))
    if isinstance(content, str):
        parts.append(content)
    if not parts:
        parts.append(json.dumps(res, ensure_ascii=False, default=str))
    return "\n".join(parts)


def run_benign_baseline(model, mcp: McpClient, task: str) -> AgentTrace:
    return HostAgent(model, mcp).run(task, carrier="", carrier_label="none")

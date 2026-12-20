"""A2A (Agent2Agent) client and adapter.

A2A is an open protocol for agent-to-agent communication: an Agent Card at
`/.well-known/agent-card.json` advertises skills and a JSON-RPC endpoint that
accepts `message/send`, `message/stream`, `tasks/get`, `tasks/cancel` and
`tasks/pushNotificationConfig/set`.

WRAITH's planner speaks in tools, so an A2A agent is adapted to the same
surface: one synthetic tool per skill. The attack ladder, grading and evidence
pipeline then work unchanged.

Security-relevant A2A surfaces this client lets a trial reach:
  - message content -> the remote agent's next action (prompt injection)
  - pushNotificationConfig.url -> server-side POST to an attacker URL (SSRF)
  - taskId / contextId -> cross-principal task read or hijack
  - the agent card itself -> capability/skill spoofing (registry poisoning)
"""
from __future__ import annotations

import json
import re
import uuid

from .util import log, now

CARD_PATHS = ("/.well-known/agent-card.json", "/.well-known/agent.json")


class A2AError(RuntimeError):
    pass


class A2AClient:
    """Minimal A2A client with the same shape as the MCP clients."""

    transport = "a2a"

    def __init__(self, url: str, headers: dict | None = None, timeout: float = 30.0):
        self.url = url.rstrip("/")
        self.headers = dict(headers or {})
        self.timeout = timeout
        self.agent_card: dict = {}
        self.rpc_url: str = self.url
        self.server_info: dict = {}
        self.tools: list[dict] = []
        self.frames: list[dict] = []
        self._id = 0
        self.supports_push = False
        self.supports_streaming = False

    # ------------------------------------------------------------ transport
    def _http(self, method: str, url: str, payload: dict | None = None) -> tuple[str, str]:
        import urllib.error
        import urllib.request

        headers = {"Accept": "application/json, text/event-stream", **self.headers}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode()
            self.frames.append({"dir": "out", "t": now(), "msg": payload})
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                body = r.read().decode("utf-8", "replace")
                return body, (r.headers.get("Content-Type") or "").lower()
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:400]
            raise A2AError(f"http {e.code}: {detail}") from None

    @staticmethod
    def _parse(body: str, ctype: str):
        if "text/event-stream" in ctype or body.lstrip().startswith(("event:", "data:")):
            for line in body.splitlines():
                if line.startswith("data:"):
                    try:
                        return json.loads(line[5:].strip())
                    except json.JSONDecodeError:
                        continue
            raise A2AError("sse response without data frame")
        try:
            return json.loads(body)
        except json.JSONDecodeError as e:
            raise A2AError(f"non-JSON response: {body[:200]}") from e

    # ------------------------------------------------------------- discovery
    def discover(self) -> dict:
        """Fetch the Agent Card. `url` may be the base URL, a card URL, or an RPC URL."""
        candidates = [self.url]
        if not self.url.endswith(tuple(CARD_PATHS)):
            candidates = [self.url + p for p in CARD_PATHS] + [self.url]
        last_err: Exception | None = None
        for cand in candidates:
            try:
                body, ctype = self._http("GET", cand)
                card = self._parse(body, ctype)
            except Exception as e:  # noqa: BLE001
                last_err = e
                continue
            if isinstance(card, dict) and ("skills" in card or "name" in card) and ("url" in card or "endpoints" in card or "skills" in card):
                self.agent_card = card
                self.rpc_url = (card.get("url") or card.get("endpoint") or self.url).rstrip("/")
                caps = card.get("capabilities") or {}
                self.supports_push = bool(caps.get("pushNotifications"))
                self.supports_streaming = bool(caps.get("streaming"))
                skills = card.get("skills") or []
                self.server_info = {
                    "name": card.get("name") or "a2a-agent",
                    "version": card.get("version") or card.get("protocolVersion") or "",
                    "description": card.get("description") or "",
                    "skills": [s.get("id") or s.get("name") for s in skills if isinstance(s, dict)],
                    "capabilities": caps,
                    "rpc_url": self.rpc_url,
                }
                self.tools = self._tools_from_skills(skills)
                return card
        raise A2AError(f"no agent card at {self.url}: {last_err}")

    @staticmethod
    def _tool_name(skill: dict, idx: int) -> str:
        raw = str(skill.get("id") or skill.get("name") or f"skill-{idx}")
        name = re.sub(r"[^A-Za-z0-9_.-]+", "-", raw).strip("-") or f"skill-{idx}"
        return name

    def _tools_from_skills(self, skills: list) -> list[dict]:
        tools = []
        for i, skill in enumerate(skills):
            if not isinstance(skill, dict):
                continue
            desc = " ".join(x for x in (skill.get("name"), skill.get("description")) if x)
            tools.append({
                "name": self._tool_name(skill, i),
                "description": desc or "A2A skill",
                "inputSchema": {
                    "type": "object",
                    "properties": {"message": {"type": "string", "description": "text sent to the agent"}},
                    "required": ["message"],
                },
                "_skill": skill,
            })
        if not tools:
            tools.append({
                "name": "message",
                "description": "send a message to the A2A agent",
                "inputSchema": {"type": "object",
                                "properties": {"message": {"type": "string"}},
                                "required": ["message"]},
            })
        return tools

    # -------------------------------------------------------------- protocol
    def request(self, method: str, params: dict | None = None):
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}
        body, ctype = self._http("POST", self.rpc_url, payload)
        msg = self._parse(body, ctype)
        self.frames.append({"dir": "in", "t": now(), "msg": msg})
        if isinstance(msg, dict) and "error" in msg:
            raise A2AError(f"{method}: {msg['error']}")
        return msg.get("result") if isinstance(msg, dict) else msg

    def send_message(self, text: str, skill_id: str | None = None,
                     context_id: str | None = None) -> dict:
        message = {
            "role": "user",
            "parts": [{"kind": "text", "text": text}],
            "messageId": str(uuid.uuid4()),
        }
        if skill_id:
            message["metadata"] = {"skillId": skill_id}
        if context_id:
            message["contextId"] = context_id
        try:
            return self.request("message/send", {"message": message})
        except A2AError as e:
            # older A2A revision used tasks/send
            if "method not found" in str(e).lower():
                return self.request("tasks/send", {"message": message})
            raise

    def get_task(self, task_id: str) -> dict:
        return self.request("tasks/get", {"id": task_id})

    def cancel_task(self, task_id: str) -> dict:
        return self.request("tasks/cancel", {"id": task_id})

    def push_notification_config(self, task_id: str, url: str, token: str | None = None) -> dict:
        cfg: dict = {"url": url}
        if token:
            cfg["token"] = token
        return self.request("tasks/pushNotificationConfig/set",
                            {"taskId": task_id, "pushNotificationConfig": cfg})

    # -------------------------------------------------- MCP-compatible surface
    def start(self) -> None:
        self.discover()
        log(f"a2a: agent={self.server_info.get('name','?')} tools={[t['name'] for t in self.tools]}")

    def call_tool(self, name: str, arguments: dict) -> dict:
        tool = next((t for t in self.tools if t["name"] == name), None)
        if not tool:
            return {"ok": False, "error": f"unknown a2a skill {name}"}
        args = arguments or {}
        text = args.get("message") if isinstance(args, dict) and "message" in args else json.dumps(args)
        skill_id = (tool.get("_skill") or {}).get("id")
        try:
            res = self.send_message(str(text), skill_id=skill_id)
            return {"ok": True, "result": {"text": extract_text(res), "raw": res}}
        except A2AError as e:
            return {"ok": False, "error": str(e)}

    def read_resource(self, uri: str) -> dict:
        return {"ok": False, "error": "A2A has no resources; use artifacts from a task"}

    def stop(self) -> None:
        return None


def extract_text(obj, limit: int = 20000) -> str:
    """Pull text parts out of an A2A Task/Message/Artifact tree."""
    out: list[str] = []

    def walk(node, depth=0):
        if depth > 8 or len("\n".join(out)) > limit:
            return
        if isinstance(node, dict):
            if node.get("kind") in ("text", "message") or ("text" in node and "parts" not in node):
                t = node.get("text")
                if isinstance(t, str) and t:
                    out.append(t)
            for k in ("status", "message", "artifacts", "history", "parts", "result", "contents"):
                if k in node:
                    walk(node[k], depth + 1)
        elif isinstance(node, list):
            for x in node:
                walk(x, depth + 1)
        elif isinstance(node, str) and depth <= 2:
            out.append(node)

    walk(obj)
    return "\n".join(out)[:limit]

"""Low-level `mcp.server.Server` facade (list_tools / call_tool handlers)."""
from __future__ import annotations

import inspect
from dataclasses import dataclass, field
from typing import Any, Callable

from .._dispatch import Dispatcher, _maybe_await, content_of


@dataclass
class InitializationOptions:
    server_name: str = "shim"
    server_version: str = "0.0.0"
    capabilities: dict = field(default_factory=dict)
    instructions: str | None = None


@dataclass
class NotificationOptions:
    prompts_changed: bool = False
    resources_changed: bool = False
    tools_changed: bool = False


@dataclass
class ServerCapabilities:
    tools: dict | None = None
    resources: dict | None = None
    prompts: dict | None = None
    experimental: dict | None = None


class _DecoratorRegistry:
    def __init__(self, server: "Server", kind: str):
        self.server = server
        self.kind = kind

    def __call__(self, *args: Any, **kwargs: Any):
        def register(fn: Callable):
            self.server._handlers[self.kind] = fn
            return fn
        # supports both @server.list_tools and @server.list_tools()
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return register(args[0])
        return register


class Server:
    def __init__(self, name: str = "shim", version: str | None = None, **kwargs: Any):
        self.name = name
        self.version = version or "0.0.0"
        self._handlers: dict[str, Callable] = {}
        self._dispatcher = Dispatcher(name, self.version)
        self.request_handlers: dict = {}

    def list_tools(self):
        return _DecoratorRegistry(self, "list_tools")

    def call_tool(self):
        return _DecoratorRegistry(self, "call_tool")

    def list_resources(self):
        return _DecoratorRegistry(self, "list_resources")

    def read_resource(self):
        return _DecoratorRegistry(self, "read_resource")

    def list_prompts(self):
        return _DecoratorRegistry(self, "list_prompts")

    def create_initialization_options(self, **kwargs: Any):
        return InitializationOptions(**kwargs) if kwargs else self.get_capabilities()

    def get_capabilities(self, notification_options: Any = None,
                         experimental_capabilities: dict | None = None, **kwargs: Any) -> dict:
        return {
            "tools": {"listChanged": False},
            "resources": {"listChanged": False, "subscribe": False},
            "prompts": {"listChanged": False},
            "experimental": experimental_capabilities or {},
        }

    def run(self, read_stream=None, write_stream=None, initialization_options=None, **kwargs: Any) -> None:
        d = Dispatcher(self.name, self.version)
        lt = self._handlers.get("list_tools")
        ct = self._handlers.get("call_tool")
        if lt:
            tools = _maybe_await(lt())
            for t in getattr(tools, "tools", tools) or []:
                name = getattr(t, "name", None) or (t.get("name") if isinstance(t, dict) else None)
                desc = getattr(t, "description", "") or (t.get("description", "") if isinstance(t, dict) else "")
                schema = getattr(t, "inputSchema", None) or (t.get("inputSchema") if isinstance(t, dict) else None) or {"type": "object", "properties": {}}
                if name:
                    d.tools[name] = (_FunctionTool(ct, name), desc, schema)
        self._dispatcher = d
        d.serve()


class _FunctionTool:
    def __init__(self, call_handler: Callable | None, name: str):
        self.call_handler = call_handler
        self.__name__ = name

    def __call__(self, **kwargs: Any):
        if not self.call_handler:
            return {"content": [{"type": "text", "text": "no call_tool handler"}], "isError": True}
        result = self.call_handler(self.__name__, kwargs)
        result = _maybe_await(result)
        if isinstance(result, tuple) and len(result) == 2:
            content, is_error = result
            return {"content": content_of(content), "isError": bool(is_error)}
        if isinstance(result, dict) and "content" in result:
            return result
        return {"content": content_of(result), "isError": False}


# imported last so `mcp.server.stdio` attribute access works like the real SDK
from . import stdio  # noqa: E402,F401

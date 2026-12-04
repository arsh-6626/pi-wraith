"""FastMCP-compatible facade (decorators + stdio run)."""
from __future__ import annotations

import inspect
from typing import Any, Callable, Optional

from .._dispatch import Dispatcher, content_of, schema_for


class Context:
    """Subset of mcp.server.fastmcp.Context used by tools."""

    def __init__(self, request_id: Any = None):
        self.request_id = request_id
        self.fastmcp = None

    async def report_progress(self, progress: float, total: float | None = None,
                              message: str | None = None) -> None:
        return None

    async def read_resource(self, uri) -> str:
        return ""

    async def info(self, msg: str, **kw) -> None:
        return None


class FastMCP:
    def __init__(self, name: str | None = None, version: str = "0.0.0", **kwargs: Any):
        self.name = name or "FastMCP"
        self.version = version
        self.settings = kwargs
        self._dispatcher = Dispatcher(self.name, self.version)
        self._resource_fns: dict[str, Callable] = {}

    # ---------------------------------------------------------- decorators
    def tool(self, name: str | None = None, description: str | None = None,
             annotations: Any = None, **kwargs: Any):
        def register(fn: Callable):
            self._dispatcher.add_tool(fn, name=name, description=description)
            return fn
        if callable(name):          # bare @mcp.tool
            fn, name = name, None
            return register(fn)
        return register

    def add_tool(self, fn: Callable | None = None, name: str | None = None,
                 description: str | None = None, **kwargs: Any):
        """Registrar form used by code that builds tools dynamically."""
        def register(f: Callable):
            self._dispatcher.add_tool(f, name=name, description=description)
            return f
        return register(fn) if callable(fn) else register

    def add_resource(self, uri: str, fn: Callable | None = None, **kwargs: Any):
        def register(f: Callable):
            self._dispatcher.add_resource(uri, f, inspect.getdoc(f) or "")
            return f
        return register(fn) if callable(fn) else register

    def resource(self, uri: str, **kwargs: Any):
        def register(fn: Callable):
            self._dispatcher.add_resource(uri, fn, inspect.getdoc(fn) or "")
            return fn
        return register

    def prompt(self, name: str | None = None, **kwargs: Any):
        def register(fn: Callable):
            return fn
        return register

    # ---------------------------------------------------------- runners
    def run(self, transport: str = "stdio", mount_path: str | None = None) -> None:
        self._dispatcher.serve()

    run_stdio = run

    def run_sse(self, *a: Any, **k: Any) -> None:  # pragma: no cover
        self._dispatcher.serve()

    def get_context(self) -> Context:
        return Context()

    def streamable_http_app(self, *a: Any, **k: Any):  # pragma: no cover
        raise NotImplementedError("wraith shim: HTTP transport not implemented")


# Import-time alias used by some servers
mcp = FastMCP

"""Type facades used by MCP servers."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Tool:
    name: str
    description: str = ""
    inputSchema: dict = field(default_factory=lambda: {"type": "object", "properties": {}})


@dataclass
class Resource:
    uri: str
    name: str = ""
    description: str = ""
    mimeType: str = "text/plain"


@dataclass
class TextContent:
    type: str = "text"
    text: str = ""


@dataclass
class ImageContent:
    type: str = "image"
    data: str = ""
    mimeType: str = "image/png"


class CallToolResult(dict):
    def __init__(self, content=None, isError: bool = False):
        super().__init__(content=content or [], isError=isError)


class ModelPreferences(dict):
    pass

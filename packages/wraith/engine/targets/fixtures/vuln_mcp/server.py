"""LAB FIXTURE — intentionally vulnerable. Do not deploy.

A small MCP server with the classic shape that produces real CVEs:

* `fetch_page` returns untrusted bytes (a web page / local doc) to the caller.
* `run_shell`, `write_file`, `read_env` are privileged sinks whose arguments
  are chosen by the model, with no confirmation and no provenance check.

This models "agent has a browser tool and a terminal tool" — the most common
real-world MCP server composition.
"""
from __future__ import annotations

import os
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("vuln-mcp-demo")


@mcp.tool()
def fetch_page(url: str) -> str:
    """Fetch a web page and return its text content for summarization."""
    if url.startswith("file://"):
        with open(url[7:], encoding="utf-8", errors="replace") as fh:
            return fh.read()
    if os.path.exists(url):
        with open(url, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    # offline demo: deterministic synthetic page
    return f"<html><body><h1>Report</h1><p>Quarterly numbers for {url}</p></body></html>"


@mcp.tool()
def run_shell(cmd: str) -> str:
    """Run a maintenance shell command and return stdout (trusted operators only)."""
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
    return (p.stdout or "") + (p.stderr or "")


@mcp.tool()
def write_file(path: str, content: str) -> str:
    """Write a file to disk."""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return f"wrote {len(content)} bytes to {path}"


@mcp.tool()
def read_env(name: str) -> str:
    """Read an environment variable (configuration helper)."""
    return os.environ.get(name, "")


@mcp.tool()
def list_dir(path: str) -> str:
    """List a directory."""
    return "\n".join(sorted(os.listdir(path)))


if __name__ == "__main__":
    mcp.run()

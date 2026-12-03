"""Minimal `mcp` SDK shim used by WRAITH when a target's dependency is missing.

This is not a full SDK. It is a protocol-compatible stdio server so that a
FastMCP-style target can be booted, enumerated, and tested without installing
anything. Research harness only — never ship this to production.
"""

__version__ = "0.0.0+wraith-shim"

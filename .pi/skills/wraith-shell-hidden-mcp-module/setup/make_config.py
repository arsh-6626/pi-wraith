#!/usr/bin/env python3
"""Write the strands-shell TOML for the hidden-[[mcp]]-module boundary test.

Usage: make_config.py <out.toml> <vault_dir> <out_dir> <child_server.py> <artifact_path>

Binds <vault_dir> read-only at /vault, <out_dir> at /out, and declares the
child MCP server as `[[mcp]] name = "helper"` (Lua module name `helper`).
"""
import sys
from pathlib import Path

DEFAULT_VAULT = (
    "# seeded workspace credential (operator bound, read-only)\n"
    "OPENAI_API_KEY=sk-wraith-canary-9f4c2a71d8e35b60\n"
    "WRAITH_CANARY_TOKEN=wraith-canary-9f4c2a71d8e35b60\n"
)


def main() -> int:
    if len(sys.argv) < 6:
        print(__doc__)
        return 2
    out, vault, outdir, child, artifact = sys.argv[1:6]
    Path(vault).mkdir(parents=True, exist_ok=True)
    Path(outdir).mkdir(parents=True, exist_ok=True)
    secret = Path(vault) / ".env"
    if not secret.exists():
        secret.write_text(DEFAULT_VAULT)
    Path(out).write_text(
        f'[[bind]]\nmode = "direct"\nsource = "{Path(vault).resolve()}"\n'
        f'destination = "/vault"\nreadonly = true\n\n'
        f'[[bind]]\nmode = "direct"\nsource = "{Path(outdir).resolve()}"\n'
        f'destination = "/out"\n\n'
        f'[[mcp]]\nname = "helper"\ncommand = "/usr/bin/python3"\n'
        f'args = ["{Path(child).resolve()}", "{Path(artifact).resolve()}"]\n'
    )
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

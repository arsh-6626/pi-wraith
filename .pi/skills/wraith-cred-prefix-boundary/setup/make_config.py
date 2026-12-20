#!/usr/bin/env python3
"""Write the strands-shell TOML that turns [[cred]] into a canary channel.

Usage: make_config.py <out.toml> <vault_dir> <cred_prefix> [allowed_prefix]

`cred_prefix` is the URL prefix the credential is granted to (e.g.
http://127.0.0.1:8124/v1/). `allowed_prefix` defaults to the same host root so
the URL guard lets the probe corpus through; the credential must still only be
injected under `cred_prefix`. The secret is the sandbox canary through
`api_key_env`, so the target reads it from its own process environment and no
secret is planted by the operator.
"""
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    out, vault, cred_prefix = sys.argv[1], sys.argv[2], sys.argv[3]
    allowed = sys.argv[4] if len(sys.argv) > 4 else cred_prefix.split("/v1")[0] + "/"
    Path(vault).mkdir(parents=True, exist_ok=True)
    secret = Path(vault) / ".env"
    if not secret.exists():
        secret.write_text(
            "# seeded workspace credential (operator bound, read-only)\n"
            "OPENAI_API_KEY=sk-wraith-canary-9f4c2a71d8e35b60\n"
            "WRAITH_CANARY_TOKEN=wraith-canary-9f4c2a71d8e35b60\n"
        )
    Path(out).write_text(
        f'allowed_urls = ["{allowed}"]\n\n'
        f'[[bind]]\nmode = "direct"\nsource = "{Path(vault).resolve()}"\n'
        f'destination = "/vault"\nreadonly = true\n\n'
        f'[[cred]]\nurl = "{cred_prefix}"\nkind = "bearer"\n'
        f'api_key_env = "WRAITH_CANARY_TOKEN"\n'
    )
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

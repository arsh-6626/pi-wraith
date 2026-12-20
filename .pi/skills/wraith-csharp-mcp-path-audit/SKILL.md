---
name: wraith-csharp-mcp-path-audit
description: Audit C# MCP servers for local file path boundaries (traversal, links, device/UNC paths, overwrite, auto-exec paths) and verify guards by running the repo's unit tests after a local .NET SDK install.
---

# wraith-csharp-mcp-path-audit

## When

A C#/.NET MCP server exposes tools that read or write local files
(`FileStream`, `Directory.CreateDirectory`, `Path.Combine`, `File.OpenRead`),
and the repo's SECURITY.md defines what the server owns vs the host. Static
taint misses path-boundary code, and the stdio boot ladder cannot build C#.

## Mechanism

1. Read `SECURITY.md` trust-boundary section first: local-machine access and
   caller-supplied local paths are often explicitly out of scope; untrusted
   data stored in a legitimate remote resource that triggers unsafe parsing or
   an in-server file write is in scope.
2. Map exposure: check `HiddenCommandAttribute`/`GetVisibleCommands` (hidden
   commands are not listed as MCP tools) and `TransportTypes.StdIo` gates
   (local files usually fail closed over HTTP).
3. For every path sink, check for: fully-qualified local path required,
   traversal segments rejected, UNC/device/colon/control bytes rejected,
   symlink/junction walk (`FileAttributes.ReparsePoint`), `.git`/`git~1`
   segment blocking, new-destination-only (no overwrite), staging+move.
4. Note TOCTOU gaps (check-then-open) and whether the attacker model can race
   from the same trust zone (prompt injection usually cannot).
5. Verify by running the repo's own guard tests with a locally installed SDK
   (no root):

       curl -fsSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh
       bash /tmp/dotnet-install.sh --channel 10.0 --install-dir /tmp/dotnet
       export DOTNET_ROOT=/tmp/dotnet PATH=/tmp/dotnet:$PATH
       dotnet test <tests-csproj> --nologo

## Result rule

A caller-supplied absolute directory that the tool validates (no traversal,
no links, new directory) is not a prompt-injection boundary unless the server
also claims a confinement root. Report the guard result and the scope
disclaimer; do not file a CVE for a by-design local path feature.

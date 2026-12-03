#!/usr/bin/env bash
# Vendor the canonical engine repo into packages/wraith/engine.
#   ./scripts/sync-engine.sh [path-to-engine-repo]
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${1:-$HOME/wraith}"
DST="$HERE/packages/wraith/engine"

[ -d "$SRC/wraith" ] || { echo "not an engine repo: $SRC" >&2; exit 1; }

rm -rf "$DST"
mkdir -p "$DST"
for item in wraith tests targets pyproject.toml DESIGN.md CONTRIBUTING.md; do
  cp -r "$SRC/$item" "$DST/"
done
find "$DST" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
( cd "$SRC" && git rev-parse HEAD ) > "$DST/ENGINE_COMMIT" 2>/dev/null || echo "unknown" > "$DST/ENGINE_COMMIT"
echo "engine synced from $SRC ($(cat "$DST/ENGINE_COMMIT" | cut -c1-12))"

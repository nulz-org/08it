#!/usr/bin/env bash
# On-demand cached decompilation and listings through read-only headless Ghidra.
# Usage: tools/ghidra/decompile.sh [-i IMAGE_ID] [-l] [-f] [-o OUTDIR] <addr>...
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
exec uv run --quiet python -m tools.ghidra.decompile "$@"

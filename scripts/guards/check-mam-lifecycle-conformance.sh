#!/usr/bin/env bash
# Cross-shell MAM golden-corpus gate for the Electron TypeScript pure
# lifecycle module and composition wiring.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

case "${1:-}" in
  "") exec node "$ROOT/scripts/guards/mam-lifecycle-conformance.mjs" --check ;;
  --self-test) exec node "$ROOT/scripts/guards/mam-lifecycle-conformance.mjs" --self-test ;;
  *) echo "usage: $0 [--self-test]" >&2; exit 2 ;;
esac

#!/usr/bin/env bash
# Run the conformance and Rust integration test date guard.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$SCRIPT_DIR/check-conformance-future-dates.py" "$@"

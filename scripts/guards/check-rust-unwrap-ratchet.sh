#!/usr/bin/env bash
# Exact-occurrence multiset ratchet for non-test .unwrap(), .expect(), and panic!()
# across server/{bins,crates}/**/*.rs (#711).
#
# Usage:
#   bash scripts/guards/check-rust-unwrap-ratchet.sh [--root <dir>] [--baseline <path>] [--update-baseline]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec python3 "$ROOT/scripts/guards/check-rust-unwrap-ratchet.py" "$@"

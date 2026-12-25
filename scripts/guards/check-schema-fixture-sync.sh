#!/usr/bin/env bash
# Zero-DB guard for schema fixture registry sync, V003 pinned entitlement
# routine digests, V012+ $preflight$ vs reload-reducers collisions, and single
# root CONTEXT.md glossary.
# Usage: bash scripts/guards/check-schema-fixture-sync.sh [--self-test] [--root PATH]
set -euo pipefail
# shellcheck disable=SC1091
source "$(dirname "$0")/../_base.sh"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

resolve_python() {
  local cand
  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
        PYTHON_CMD=("$cand")
        return 0
      fi
    fi
  done
  if command -v py >/dev/null 2>&1; then
    if py -3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
      PYTHON_CMD=(py -3)
      return 0
    fi
  fi
  echo "schema-fixture-sync FAIL: python 3.9+ is required (checked python3, python, py -3)" >&2
  return 1
}

resolve_python

if [ "${1:-}" = "--self-test" ]; then
  if [ "$#" -ne 1 ]; then
    echo "usage: check-schema-fixture-sync.sh [--self-test | [--root PATH]]" >&2
    exit 2
  fi
  "${PYTHON_CMD[@]}" -B -I "$SCRIPT_DIR/check-schema-fixture-sync.py" --root "$ROOT" --self-test
  exit
fi

has_root=0
for arg in "$@"; do
  if [ "$arg" = "--root" ] || [[ "$arg" == --root=* ]]; then
    has_root=1
    break
  fi
done

if [ "$has_root" -eq 1 ]; then
  "${PYTHON_CMD[@]}" -B -I "$SCRIPT_DIR/check-schema-fixture-sync.py" "$@"
else
  "${PYTHON_CMD[@]}" -B -I "$SCRIPT_DIR/check-schema-fixture-sync.py" --root "$ROOT" "$@"
fi

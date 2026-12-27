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
  local -a cand
  local -a candidates=("python3" "python" "py -3")
  local entry
  for entry in "${candidates[@]}"; do
    read -r -a cand <<<"$entry"
    if command -v "${cand[0]}" >/dev/null 2>&1; then
      if "${cand[@]}" -B -I -c \
        'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' \
        >/dev/null 2>&1; then
        PYTHON_CMD=("${cand[@]}")
        return 0
      fi
    fi
  done
  echo "schema-fixture-sync FAIL: python 3.9+ is required" \
    "(checked python3, python, py -3)" >&2
  return 1
}

resolve_python

self_test=0
custom_root=""
has_root=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --self-test)
      self_test=1
      shift
      ;;
    --root)
      if [ "$#" -lt 2 ]; then
        echo "usage: check-schema-fixture-sync.sh [--self-test] [--root PATH]" >&2
        exit 2
      fi
      custom_root="$2"
      has_root=1
      shift 2
      ;;
    --root=*)
      custom_root="${1#--root=}"
      has_root=1
      shift
      ;;
    -h | --help)
      echo "usage: check-schema-fixture-sync.sh [--self-test] [--root PATH]"
      exit 0
      ;;
    *)
      echo "usage: check-schema-fixture-sync.sh [--self-test] [--root PATH]" >&2
      exit 2
      ;;
  esac
done

args=(--root "$ROOT")
if [ "$has_root" -eq 1 ]; then
  args=(--root "$custom_root")
fi
if [ "$self_test" -eq 1 ]; then
  args+=(--self-test)
fi

exec "${PYTHON_CMD[@]}" -B -I "$SCRIPT_DIR/check-schema-fixture-sync.py" "${args[@]}"

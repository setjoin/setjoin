#!/usr/bin/env bash
# BZ079 is reserved for Conditional Access notifications.
source "$(dirname "$0")/../_base.sh"

REDUCER_DIR="${REDUCER_DIR:-$ROOT/sql/reducers}"
[ -d "$REDUCER_DIR" ] || { echo "Missing reducer directory: $REDUCER_DIR" >&2; exit 1; }
mapfile -t files < <(grep -rlE --include='*.sql' "ERRCODE[[:space:]]*=[[:space:]]*'BZ079'" "$REDUCER_DIR" || true)
if [ "${#files[@]}" -gt 1 ]; then
  echo "BZ079 (CA-Foundation) is raised in more than one reducer file:" >&2
  printf '  %s\n' "${files[@]}" >&2
  exit 1
fi
echo "CA-Foundation error code allocation: OK"

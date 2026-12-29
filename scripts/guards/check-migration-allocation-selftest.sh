#!/usr/bin/env bash
set -euo pipefail

GUARD="$(dirname "$0")/check-migration-allocation.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

REDUCER_DIR="$tmp" bash "$GUARD"
printf "%s\n" "RAISE EXCEPTION 'first' USING ERRCODE = 'BZ079';" > "$tmp/first.sql"
REDUCER_DIR="$tmp" bash "$GUARD"
printf "%s\n" "other_ERRCODE = 'BZ079';" >"$tmp/second.sql"
REDUCER_DIR="$tmp" bash "$GUARD"
for assignment in "ERRCODE=" "errcode :="; do
  printf "%s\n" "RAISE EXCEPTION 'second' USING ${assignment}'BZ079';" >"$tmp/second.sql"
  status=0
  output="$(REDUCER_DIR="$tmp" bash "$GUARD" 2>&1)" || status=$?
  if [[ "$status" != 1 || "$output" != *'BZ079'* || "$output" != *'first.sql'* || "$output" != *'second.sql'* ]]; then
    echo "CA-Foundation error code allocation self-test: duplicate BZ079 was not reported: $output" >&2
    exit 1
  fi
done
(
  grep() { return 2; }
  export -f grep
  status=0
  output="$(REDUCER_DIR="$tmp" bash "$GUARD" 2>&1)" || status=$?
  if [[ "$status" != 1 || "$output" != *'BZ079 reducer scan failed (grep exit 2)'* ]]; then
    echo "CA-Foundation error code allocation self-test: missed scan error: $output" >&2
    exit 1
  fi
)
echo "CA-Foundation error code allocation self-test: PASS"

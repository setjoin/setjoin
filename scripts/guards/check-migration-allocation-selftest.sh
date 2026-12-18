#!/usr/bin/env bash
set -euo pipefail

GUARD="$(dirname "$0")/check-migration-allocation.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

REDUCER_DIR="$tmp" bash "$GUARD"
printf "%s\n" "RAISE EXCEPTION 'first' USING ERRCODE = 'BZ079';" > "$tmp/first.sql"
REDUCER_DIR="$tmp" bash "$GUARD"
printf "%s\n" "RAISE EXCEPTION 'second' USING ERRCODE='BZ079';" > "$tmp/second.sql"
if output="$(REDUCER_DIR="$tmp" bash "$GUARD" 2>&1)" || [[ "$output" != *'BZ079'* || "$output" != *'second.sql'* ]]; then
  echo "CA-Foundation error code allocation self-test: duplicate BZ079 was not reported: $output" >&2
  exit 1
fi
echo "CA-Foundation error code allocation self-test: PASS"

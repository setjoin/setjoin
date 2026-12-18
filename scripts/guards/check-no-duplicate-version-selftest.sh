#!/usr/bin/env bash
set -euo pipefail

GUARD="$(dirname "$0")/check-no-duplicate-version.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

: > "$tmp/V001__baseline.sql"
MIGRATION_DIRS="$tmp" bash "$GUARD"
: > "$tmp/V002__patch.sql"
MIGRATION_DIRS="$tmp" bash "$GUARD"

expect_duplicate() {
  local filename="$1" output
  : > "$tmp/$filename"
  if output="$(MIGRATION_DIRS="$tmp" bash "$GUARD" 2>&1)" ||
    [[ "$output" != *'DUPLICATE'* || "$output" != *"$filename"* || "$output" != *'V002__patch.sql'* ]]; then
    echo "Duplicate migration version self-test: duplicate $filename was not reported: $output" >&2
    exit 1
  fi
  rm "$tmp/$filename"
}

expect_duplicate V002__other.sql
expect_duplicate V0002__parallel.sql
echo "Duplicate migration version self-test: PASS"

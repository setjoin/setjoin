#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  baseline="$tmp/baseline.json"
  printf '%s\n' '{"unindexed_fk_count":1,"unindexed_fks":[]}' >"$baseline"
  if output="$(python3 "$ROOT/scripts/guards/check-sql-fk-partition-hygiene.py" --check-baseline-only --baseline "$baseline" 2>&1)" ||
    [[ "$output" != *'INVALID_BASELINE:'*'!= len(unindexed_fks)'* ]]; then
    echo "check-sql-fk-baseline-json self-test: expected count mismatch: $output" >&2
    exit 1
  fi
  printf '%s\n' '{"unindexed_fk_count":0,"unindexed_fks":[]}' >"$baseline"
  python3 "$ROOT/scripts/guards/check-sql-fk-partition-hygiene.py" --check-baseline-only --baseline "$baseline"
  echo "check-sql-fk-baseline-json self-test: PASS"
  exit 0
fi

python3 "$ROOT/scripts/guards/check-sql-fk-partition-hygiene.py" --check-baseline-only

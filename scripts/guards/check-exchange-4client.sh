#!/usr/bin/env bash
# Offline Exchange evidence checks for the existing run-guards.sh lane.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

run_fixtures() {
  local runner="$1"
  "$runner" "$ROOT/scripts/qualify/exchange_4client_evidence.py" --self-test || return 1
  "$runner" "$ROOT/scripts/qualify/exchange_4client_scorecard.py" --self-test || return 1
  "$runner" "$ROOT/scripts/qualify/exchange_feature_matrix_check.py" --self-test || return 1
  "$runner" "$ROOT/scripts/qualify/exchange_revocation_gate.py" --self-test
}

if [[ $# -eq 0 ]]; then
  run_fixtures python3
elif [[ $# -eq 1 && "$1" == --self-test ]]; then
  # Keep the expected checks independent of run_fixtures. Count the clean
  # calls, then inject each failure to catch missing or ignored checks.
  expected=(exchange_4client_evidence exchange_4client_scorecard exchange_feature_matrix_check exchange_revocation_gate)
  calls=0
  reject_one() {
    [[ $# -eq 2 && "$2" == --self-test ]] || return 1
    calls=$((calls + 1))
    [[ "$1" != "$ROOT/scripts/qualify/$failing.py" ]]
  }
  failing=none
  run_fixtures reject_one
  if [[ $calls -ne ${#expected[@]} ]]; then
    echo "Expected ${#expected[@]} Exchange self-tests, got $calls" >&2
    exit 1
  fi
  for failing in "${expected[@]}"; do
    if run_fixtures reject_one; then
      echo "Exchange guard accepted a failed $failing self-test" >&2
      exit 1
    fi
  done
  echo "check-exchange-4client self-test: PASS"
else
  echo "usage: $0 [--self-test]" >&2
  exit 2
fi

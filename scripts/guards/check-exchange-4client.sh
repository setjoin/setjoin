#!/usr/bin/env bash
# Offline Exchange evidence checks for the existing run-guards.sh lane.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

run_fixtures() {
  local runner="$1"
  "$runner" "$ROOT/scripts/qualify/exchange_4client_evidence.py" --self-test || return 1
  "$runner" "$ROOT/scripts/qualify/exchange_4client_scorecard.py" --self-test || return 1
  "$runner" "$ROOT/scripts/qualify/exchange_revocation_gate.py" --self-test
}

if [[ $# -eq 0 ]]; then
  run_fixtures python3
elif [[ $# -eq 1 && "$1" == --self-test ]]; then
  # Prove that dropping a command or ignoring its failure breaks the guard.
  reject_one() {
    [[ "$1" != "$ROOT/scripts/qualify/$failing.py" || "$2" != --self-test ]]
  }
  failing=none
  run_fixtures reject_one
  for failing in exchange_4client_evidence exchange_4client_scorecard exchange_revocation_gate; do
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

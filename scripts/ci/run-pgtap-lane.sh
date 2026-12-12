#!/usr/bin/env bash
# Run every pgTAP suite for the server-rust lane. Suites listed in the known-red file (reviewed, each with an
# issue reference) still RUN and only warn; every other suite must pass through run-pgtap-evidence.sh, and a
# listed suite that now passes fails the lane (ratchet: delete its line). Mirrors run-guards.sh --known-red.
#
# Usage: run-pgtap-lane.sh KNOWN_RED_FILE PG_PROVE_CONNECTION_ARGS...   (e.g. -h 127.0.0.1 -p 5432 -U postgres -d db)
source "$(dirname "$0")/../_base.sh"
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: run-pgtap-lane.sh KNOWN_RED_FILE PG_PROVE_ARGS..." >&2
  exit 2
fi
known_red_file="$1"
shift

red=()
while IFS= read -r line; do
  line="${line%%#*}"
  line="${line//[[:space:]]/}"
  [[ -z "$line" ]] && continue
  [[ "$line" =~ ^sql/tests/[^/]+\.pg$ && -f "$ROOT/$line" ]] || {
    echo "pgtap-known-red: unknown suite $line (expected a file in sql/tests; delete the stale entry)" >&2
    exit 2
  }
  red+=("$line")
done <"$ROOT/$known_red_file"

is_red() {
  local s
  for s in "${red[@]+"${red[@]}"}"; do [[ "$s" == "$1" ]] && return 0; done
  return 1
}

cd "$ROOT"
suites=()
for suite in sql/tests/*.pg; do
  [[ -f "$suite" ]] || { echo "pgtap: missing suite $suite" >&2; exit 2; }
  is_red "$suite" || suites+=("$suite")
done
if [[ ${#suites[@]} -eq 0 ]]; then
  echo "pgtap: no required suites in sql/tests" >&2
  exit 2
fi
bash scripts/ci/run-pgtap-evidence.sh test-results/pgtap/sql.tap --ext .pg "$@" "${suites[@]}"

stale=()
warned=()
for suite in "${red[@]+"${red[@]}"}"; do
  echo "──[ known-red pgTAP suite: $suite ]──"
  if pg_prove --ext .pg "$@" "$suite"; then
    stale+=("$suite")
  else
    warned+=("$suite")
  fi
done

if [[ ${#warned[@]} -gt 0 ]]; then
  echo "  KNOWN RED pgTAP (tolerated via $known_red_file): ${warned[*]}"
  echo "::warning::known-red pgTAP suites: ${warned[*]} (see $known_red_file)"
fi
if [[ ${#stale[@]} -gt 0 ]]; then
  echo "  STALE known-red pgTAP (now PASS): ${stale[*]} — remove from $known_red_file" >&2
  exit 1
fi

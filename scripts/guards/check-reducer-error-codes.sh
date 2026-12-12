#!/usr/bin/env bash
# Guard reducer error-code registry/classifier coverage and the audited
# BZ234/BZ241 message budgets. Reducers only: migrations and pgTAP fixtures are
# deliberately excluded.
set -euo pipefail

ROOT="${ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
REDUCERS="${REDUCERS:-$ROOT/sql/reducers}"
AUTH_REDUCERS="${AUTH_REDUCERS:-$ROOT/sql/auth/reducers}"
REGISTRY="${REGISTRY:-$ROOT/docs/reducer-error-codes.md}"
CONTRACT="${CONTRACT:-$ROOT/server/crates/domains/jmap/src/http/family/reducer_error.rs}"

collect_reducer_files() {
  REDUCER_FILES=()
  local f primary=0
  if [ -d "$REDUCERS" ]; then
    for f in "$REDUCERS"/*.sql; do
      [ -f "$f" ] && {
        REDUCER_FILES+=("$f")
        primary=$((primary + 1))
      }
    done
  fi
  if [ "$primary" -eq 0 ]; then
    echo "reducer error-code guard: no .sql reducer files found under $REDUCERS" >&2
    return 1
  fi
  if { [ "$REDUCERS" = "$ROOT/sql/reducers" ] || [ -n "${AUTH_REDUCERS:-}" ]; } && [ -d "$AUTH_REDUCERS" ]; then
    for f in "$AUTH_REDUCERS"/*.sql; do
      [ -f "$f" ] && REDUCER_FILES+=("$f")
    done
  fi
}

raised_codes() {
  collect_reducer_files || return 1
  perl -0ne 'while (/ERRCODE\s*=\s*\x27(BZ\d{3})\x27/g) { print "$1\n" }' "${REDUCER_FILES[@]}" | sort -u
}

registered_codes() {
  grep -oE 'BZ[0-9]{3}' "$REGISTRY" | sort -u
}

# Internal-invariant BZ codes that deliberately project to 500 (Class::Unknown
# in server/crates/domains/jmap/src/http/family/reducer_error.rs, formerly
# intentional500 in shared/reducererr/reducererr.go). Listed explicitly here
# so "deliberately 500" stays distinct from "forgot to classify".
INTENTIONAL_500=(
  BZ010 BZ012 BZ013 BZ014 BZ016 BZ017 BZ018
  BZ034 BZ035 BZ067 BZ073 BZ079 BZ083
)

classified_codes() {
  {
    grep -oE '\("BZ[0-9]{3}"' "$CONTRACT" | tr -d '("'
    printf '%s\n' "${INTENTIONAL_500[@]}"
  } | sort -u
}

missing_from() {
  comm -23 <(raised_codes) <("$1")
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  REDUCERS="$tmp/reducers"
  AUTH_REDUCERS=""
  REGISTRY="$tmp/registry.md"
  CONTRACT="$tmp/reducer_error.rs"
  mkdir -p "$REDUCERS"
  printf "RAISE EXCEPTION 'x' USING ERRCODE = 'BZ234';\nRAISE EXCEPTION 'y' USING ERRCODE='BZ999';\n" >"$REDUCERS/x.sql"
  printf '| **BZ234** | registered |\n' >"$REGISTRY"
  printf 'const CODE_CLASS: &[(&str, Class)] = &[("BZ234", Conflict)];\n' >"$CONTRACT"
  [[ "$(missing_from registered_codes)" == "BZ999" ]]
  [[ "$(missing_from classified_codes)" == "BZ999" ]]
  mkdir -p "$tmp/empty-reducers"
  if REDUCERS="$tmp/empty-reducers" AUTH_REDUCERS="" REGISTRY="$REGISTRY" CONTRACT="$CONTRACT" bash "$0" >/dev/null 2>&1; then
    echo "reducer error-code guard self-test FAILED: empty primary reducers dir was accepted" >&2
    exit 1
  fi
  echo "reducer error-code guard self-test passed"
  exit 0
fi

fail=0
collect_reducer_files
missing_registry="$(missing_from registered_codes)"
if [[ -n "$missing_registry" ]]; then
  echo "Reducer codes missing from docs/reducer-error-codes.md:" >&2
  printf '%s\n' "$missing_registry" >&2
  fail=1
fi
missing_classifier="$(missing_from classified_codes)"
if [[ -n "$missing_classifier" ]]; then
  echo "Reducer codes missing from the reducererr wire contract/classifier:" >&2
  printf '%s\n' "$missing_classifier" >&2
  fail=1
fi

message_count() {
  local code="$1"
  collect_reducer_files
  [ "${#REDUCER_FILES[@]}" -gt 0 ] || {
    echo 0
    return 0
  }
  perl -ne '
    if (/RAISE EXCEPTION\s+(.+)/) {$message=$1}
    if (/ERRCODE\s*=\s*\x27'"$code"'\x27/) {print "$message\n"}
    if (eof) {close ARGV; $.=0}
  ' "${REDUCER_FILES[@]}" | sort -u | wc -l | tr -d ' '
}

check_budget() {
  local code="$1" allowance="$2" actual
  actual="$(message_count "$code")"
  if ((actual > allowance)); then
    echo "$code has $actual distinct reducer messages; audited allowance is $allowance." >&2
    fail=1
  fi
}

# BZ234 retains state/preflight/no-oracle conflicts. Its 29th audited message
# rejects an unsupported source-to-source identity pair before any state changes.
# BZ241 is the deliberately narrow malformed-argument class.
# Raising either budget requires a fresh audit.
check_budget BZ234 29
check_budget BZ241 15

if ((fail != 0)); then
  exit 1
fi
echo "reducer error-code registry, classifier, and message budgets: OK"

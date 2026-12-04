#!/usr/bin/env bash
# check-bz-codes.sh — every reducer BZ error code must be registered in
# docs/reducer-error-codes.md. Catches the drift where a new
# `RAISE EXCEPTION ... USING ERRCODE='BZxxx'` ships without a registry entry.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DOC="${BZ_DOC:-$ROOT/docs/reducer-error-codes.md}"
REDUCERS_DIR="${BZ_REDUCERS_DIR:-$ROOT/sql/reducers}"
AUTH_REDUCERS_DIR="${BZ_AUTH_REDUCERS_DIR:-$ROOT/sql/auth/reducers}"

run_check() {
  local doc_file="$1" rdir="$2" adir="$3"
  local files=() f used doc missing
  for f in "$rdir"/*.sql; do
    [ -f "$f" ] && files+=("$f")
  done
  if [ -n "$adir" ] && [ -d "$adir" ]; then
    for f in "$adir"/*.sql; do
      [ -f "$f" ] && files+=("$f")
    done
  fi
  if [ "${#files[@]}" -eq 0 ]; then
    echo "==> BZ error-code guard: no reducer .sql files found under $rdir" >&2
    return 1
  fi

  used=$(mktemp)
  doc=$(mktemp)
  trap 'rm -f "$used" "$doc"' RETURN

  # Codes actually raised in reducers.
  grep -hoE "ERRCODE[[:space:]]*=[[:space:]]*'BZ[0-9]+'" "${files[@]}" |
    grep -oE 'BZ[0-9]+' | sort -u >"$used"

  # Codes documented anywhere in the registry — a `**BZxxx**` table row OR a
  # `### BZxxx {#BZxxx}` heading+table (both forms are used).
  grep -oE 'BZ[0-9]+' "$doc_file" | sort -u >"$doc"

  missing=$(comm -23 "$used" "$doc")
  if [ -n "$missing" ]; then
    echo "==> BZ error-code guard: reducer codes missing from $doc_file:" >&2
    echo "$missing" | sed 's/^/    /' >&2
    echo "    Add a table row for each: | **BZxxx** | \`type\` | description | \`file.sql\` | \`hint\` |" >&2
    return 1
  fi
  echo "bz-codes guard: clean ($(wc -l <"$used" | tr -d ' ') reducer codes, all documented)."
}

if [ "${1:-}" = "--self-test" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  mkdir -p "$tmp/reducers"
  cat >"$tmp/reducers/x.sql" <<'SQL'
CREATE OR REPLACE FUNCTION f_test() RETURNS void AS $$
BEGIN
  RAISE EXCEPTION 'documented' USING ERRCODE = 'BZ001';
  RAISE EXCEPTION 'undocumented' USING ERRCODE = 'BZ999';
END;
$$ LANGUAGE plpgsql;
SQL
  printf '| **BZ001** | `test` | documented |\n' >"$tmp/doc.md"
  out=""
  rc=0
  out="$(run_check "$tmp/doc.md" "$tmp/reducers" "" 2>&1)" || rc=$?
  if [ "$rc" -eq 0 ] || ! grep -qF 'BZ999' <<<"$out"; then
    echo "check-bz-codes self-test FAILED: undocumented BZ999 was not caught (rc=$rc):" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  printf '| **BZ999** | `test` | documented |\n' >>"$tmp/doc.md"
  if ! run_check "$tmp/doc.md" "$tmp/reducers" "" >/dev/null 2>&1; then
    echo "check-bz-codes self-test FAILED: documented fixture was rejected" >&2
    exit 1
  fi
  echo "check-bz-codes self-test: PASS (undocumented BZ999 caught; documented fixture passes)"
  exit 0
fi

run_check "$DOC" "$REDUCERS_DIR" "$AUTH_REDUCERS_DIR"

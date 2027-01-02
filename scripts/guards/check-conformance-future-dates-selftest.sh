#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# check-conformance-future-dates-selftest.sh — negative + boundary self-test
# for check-conformance-future-dates.sh (#335).
# ──────────────────────────────────────────────────────────────────────────
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-conformance-future-dates.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/conf/suite"
ALLOW="$TMP/allowlist.txt"
: >"$ALLOW"
SCAN_ARGS=(--root "$TMP/conf")

fail=0
pass() { echo "    ok   $1"; }
bad() {
  echo "    FAIL $1"
  fail=1
}

run_guard() {
  local today="${1:-2026-11-29}"
  bash "$GUARD" "${SCAN_ARGS[@]}" --allowlist "$ALLOW" --today "$today" >"$TMP/out" 2>&1
  return $?
}

expect_pass() {
  local name="$1" today="${2:-2026-11-29}"
  if run_guard "$today"; then
    pass "$name"
  else
    bad "$name — expected PASS"
    sed 's/^/        /' "$TMP/out"
  fi
}

expect_fail() {
  local name="$1" needle="$2" today="${3:-2026-11-29}" status=0
  run_guard "$today" || status=$?
  if [[ "$status" != 1 ]]; then
    bad "$name — expected exit 1, got $status"
  elif grep -qF -- "$needle" "$TMP/out"; then
    pass "$name"
  else
    bad "$name — failed without expected message '$needle'"
    sed 's/^/        /' "$TMP/out"
  fi
}

echo "==> check-conformance-future-dates self-test"

# 1. Safe far-future dates (>10y) + markdown exclusions pass.
cat >"$TMP/conf/suite/safe.json" <<'JSON'
{"iso":"2100-01-01T00:00:00Z","ical":"DTSTART:21000102T100000Z\r\nDUE;VALUE=DATE:21000103","rfc":"01 Jan 2100 00:00:00 +0000"}
JSON
cat >"$TMP/conf/suite/README.md" <<'MD'
2031-01-01
MD
cat >"$TMP/conf/suite/divergences.json" <<'JSON'
[{"sha256":"20310101","date":"2031-01-01"}]
JSON
expect_fail "all JSON fixtures use the same date rules" "suite/divergences.json"
rm -f "$TMP/conf/suite/divergences.json"
expect_pass "safe 2100 dates and markdown pass"
expect_fail "2100 enters the inclusive horizon in 2090" "suite/safe.json: 2100-01-01" "2090-01-01"

# 2. Positive detection: ISO-8601, iCal basic/DATE, RFC 2822 within 10y horizon.
cat >"$TMP/conf/suite/bad-iso.json" <<'JSON'
{"expiresAt":"2031-01-01T00:00:00Z"}
JSON
expect_fail "detect ISO-8601 date" "suite/bad-iso.json"
rm -f "$TMP/conf/suite/bad-iso.json"

cat >"$TMP/conf/suite/bad-ical.json" <<'JSON'
{"ics":"BEGIN:VEVENT\r\nDTSTART:20310102T100000Z\r\nEND:VEVENT"}
JSON
expect_fail "detect iCal basic timestamp" "suite/bad-ical.json"
rm -f "$TMP/conf/suite/bad-ical.json"

cat >"$TMP/conf/suite/bad-ical-date.json" <<'JSON'
{"ics":"BEGIN:VTODO\r\nDUE;VALUE=DATE:20310103\r\nEND:VTODO"}
JSON
expect_fail "detect iCal DATE property" "suite/bad-ical-date.json"
rm -f "$TMP/conf/suite/bad-ical-date.json"

cat >"$TMP/conf/suite/bad-rfc2822.json" <<'JSON'
{"hdr":"Date: 01 Jan 2031 00:00:00 +0000"}
JSON
expect_fail "detect RFC 2822 date" "suite/bad-rfc2822.json"
rm -f "$TMP/conf/suite/bad-rfc2822.json"

printf '%s\n' '{"ics":"BEGIN:VTODO\r\ndUe;VALUE=DATE:20310103\r\nEND:VTODO"}' >"$TMP/conf/suite/case.json"
expect_fail "mixed-case iCal property after escaped newline" "suite/case.json: 20310103"
printf '%s\n' '{"stamp":"20310102t100000z"}' >"$TMP/conf/suite/case.json"
expect_fail "lowercase iCal timestamp" "suite/case.json: 20310102t100000"
printf '%s\n' '{"hdr":"Date: 01 jAn 2031 00:00:00 +0000"}' >"$TMP/conf/suite/case.json"
expect_fail "mixed-case RFC 2822 month" "suite/case.json: 01 jAn 2031"
printf '%s\n' '{"label":"overdue:20310103","ics":"X-DUE:20310103"}' >"$TMP/conf/suite/case.json"
expect_pass "property name suffixes are not iCal DATE properties"
rm -f "$TMP/conf/suite/case.json"

# 3. Allowlisted file passes; stale allowlist entry fails.
cat >"$TMP/conf/suite/allow-me.json" <<'JSON'
{"at":"2030-05-01T00:00:00Z"}
JSON
printf 'suite/allow-me.json\n' >"$ALLOW"
expect_pass "allowlisted file passes"

cat >"$TMP/conf/suite/allow-me.json" <<'JSON'
{"created":"2026-12-11","at":"2026-12-31T00:00:00Z"}
JSON
expect_fail "unpinned past date leaves a stale entry" "stale allowlist entry" "2027-01-01"
printf 'suite/allow-me.json @ 2026-12-31\n' >"$ALLOW"
expect_pass "pinned date can age out" "2027-01-01"
cat >"$TMP/conf/suite/allow-me.json" <<'JSON'
{"created":"2026-12-11","at":"2100-01-01T00:00:00Z"}
JSON
expect_fail "unrelated past date cannot keep an updated fixture allowlisted" "stale allowlist entry" "2027-01-01"
cat >"$TMP/conf/suite/allow-me.json" <<'JSON'
{"at":"2026-12-31T00:00:00Z","other":"2030-01-01"}
JSON
expect_pass "pinned date and another near-future date pass" "2027-01-01"
cat >"$TMP/conf/suite/allow-me.json" <<'JSON'
{"other":"2030-01-01"}
JSON
expect_fail "another near-future date cannot replace the pin" "stale allowlist entry (missing file or pinned date 2026-12-31)" "2027-01-01"
rm -f "$TMP/conf/suite/allow-me.json"
expect_fail "deleted fixture leaves a stale entry" "stale allowlist entry" "2027-01-01"
: >"$ALLOW"

# 4. Duplicate and unsorted allowlist entries fail.
cat >"$TMP/conf/suite/a.json" <<'JSON'
{"at":"2030-01-01"}
JSON
cat >"$TMP/conf/suite/b.json" <<'JSON'
{"at":"2030-01-01"}
JSON
printf 'suite/b.json\nsuite/a.json\n' >"$ALLOW"
expect_fail "unsorted allowlist fails" "sorted lexicographically"
printf 'suite/a.json\nsuite/a.json @ 2030-01-01\nsuite/b.json\n' >"$ALLOW"
expect_fail "duplicate allowlist entry fails" "duplicate allowlist entry"
printf 'suite/a.json @ 2030-02-29\nsuite/b.json\n' >"$ALLOW"
expect_fail "invalid allowlist date pin fails" "invalid date pin"
rm -f "$TMP/conf/suite/a.json" "$TMP/conf/suite/b.json"
: >"$ALLOW"

# 5. The exact calendar horizon includes both endpoints.
cat >"$TMP/conf/suite/boundary.json" <<'JSON'
{"at":"2036-11-29T00:00:00Z"}
JSON
expect_fail "date on horizon upper bound fails" "suite/boundary.json"
cat >"$TMP/conf/suite/boundary.json" <<'JSON'
{"at":"2036-11-30T00:00:00Z"}
JSON
expect_pass "date one day beyond horizon passes"
cat >"$TMP/conf/suite/boundary.json" <<'JSON'
{"at":"2026-11-29T00:00:00Z"}
JSON
expect_fail "same-year date on today fails" "suite/boundary.json"
cat >"$TMP/conf/suite/boundary.json" <<'JSON'
{"at":"2026-12-01T00:00:00Z"}
JSON
expect_fail "same-year date two days ahead fails" "suite/boundary.json"
cat >"$TMP/conf/suite/boundary.json" <<'JSON'
{"at":"2026-11-27T00:00:00Z","ics":"DTSTART:20310230T000000Z\r\nDUE;VALUE=DATE:20310431","hdr":"Date: 30 Feb 2031 00:00:00 +0000","invalid":"2031-02-29"}
JSON
expect_pass "same-year date two days ago and invalid dates pass"

# 6. Default discovery includes Rust integration fixtures with repo-relative keys.
mkdir -p "$TMP/server/tests/conformance" "$TMP/server/bins/example/tests" "$TMP/server/crates/example/tests"
SCAN_ARGS=(--repo-root "$TMP")
for kind in bins crates; do
  fixture="server/$kind/example/tests/calendar.rs"
  cat >"$TMP/$fixture" <<'RS'
const START: &str = "2026-12-01T10:00:00Z";
RS
  expect_fail "detect Rust $kind integration fixture" "$fixture"
  printf '%s\n' "$fixture" >"$ALLOW"
  expect_pass "allowlisted Rust $kind integration fixture passes"
  rm -f "$TMP/$fixture"
  : >"$ALLOW"
done

exit "$fail"

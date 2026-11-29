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

fail=0
pass() { echo "    ok   $1"; }
bad() {
  echo "    FAIL $1"
  fail=1
}

run_guard() {
  local today="${1:-2026-11-29}"
  bash "$GUARD" --root "$TMP/conf" --allowlist "$ALLOW" --today "$today" >"$TMP/out" 2>&1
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
  local name="$1" needle="$2" today="${3:-2026-11-29}"
  if run_guard "$today"; then
    bad "$name — expected FAIL ($needle)"
  elif grep -qF "$needle" "$TMP/out"; then
    pass "$name"
  else
    bad "$name — failed without expected message '$needle'"
    sed 's/^/        /' "$TMP/out"
  fi
}

echo "==> check-conformance-future-dates self-test"

# 1. Safe far-future dates (>10y) + markdown/divergences exclusions pass.
cat >"$TMP/conf/suite/safe.json" <<'JSON'
{"iso":"2100-01-01T00:00:00Z","ical":"DTSTART:21000102T100000Z\r\nDUE;VALUE=DATE:21000103","rfc":"01 Jan 2100 00:00:00 +0000"}
JSON
cat >"$TMP/conf/suite/README.md" <<'MD'
2031-01-01
MD
cat >"$TMP/conf/suite/divergences.json" <<'JSON'
[{"sha256":"20310101","date":"2031-01-01"}]
JSON
expect_pass "safe 2100 dates + skipped md/divergences pass"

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

# 3. Allowlisted file passes; stale allowlist entry fails.
cat >"$TMP/conf/suite/allow-me.json" <<'JSON'
{"at":"2030-05-01T00:00:00Z"}
JSON
printf 'suite/allow-me.json\n' >"$ALLOW"
expect_pass "allowlisted file passes"

rm -f "$TMP/conf/suite/allow-me.json"
expect_fail "stale allowlist entry fails" "stale allowlist entry"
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
printf 'suite/a.json\nsuite/a.json\nsuite/b.json\n' >"$ALLOW"
expect_fail "duplicate allowlist entry fails" "duplicate allowlist entry"
rm -f "$TMP/conf/suite/a.json" "$TMP/conf/suite/b.json"
: >"$ALLOW"

# 5. --today horizon boundary (N=10): 2036 fails on 2026-11-29, passes on 2025-12-31;
# current year (2026) passes on 2026-11-29.
cat >"$TMP/conf/suite/boundary.json" <<'JSON'
{"at":"2036-06-01T00:00:00Z"}
JSON
expect_fail "horizon upper bound 2036 fails on 2026-11-29" "suite/boundary.json" "2026-11-29"
expect_pass "horizon upper bound 2036 passes on 2025-12-31" "2025-12-31"
cat >"$TMP/conf/suite/boundary.json" <<'JSON'
{"now":"2026-12-31T00:00:00Z"}
JSON
expect_pass "current year 2026 passes on 2026-11-29" "2026-11-29"

exit "$fail"

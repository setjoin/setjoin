#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# check-identity-predicate-selftest.sh — negative+positive self-test for the
# identity-predicate definition guard (scripts/guards/check-identity-predicate.sh).
#
# A guard that never fires is theater; a guard that ALWAYS fires (a blind string
# compare) is noise. This proves BOTH ends:
#   · REAL tree (the two identical twins)         → guard PASSES.
#   · injected REAL divergence (4th OR branch,   → guard FIRES (exit 1).
#     case-fold, alias join or owner comparison)
#   · COSMETIC-only difference (rename the        → guard still PASSES
#     mailboxes alias; the reducer-only null-       (proves the normalization is
#     guard present/absent)                         real, not a string compare).
#
# It drives the guard against TEMP copies of the twins via the guard's
# REDUCER_FILE / CONNECTOR_FILE overrides, so the real repo files are untouched.
#
# Usage: scripts/guards/check-identity-predicate-selftest.sh   (exit 0 = all cases pass).
# Wired into scripts/test.sh ahead of the real guard run.
# ──────────────────────────────────────────────────────────────────────────
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-identity-predicate.sh"
REAL_REDUCER="$ROOT/sql/reducers/resolve_identity.sql"
REAL_CONNECTOR="$ROOT/server/crates/domains/identity/src/sql.rs"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail=0
pass() { echo "    ok   $1"; }
bad()  { echo "    FAIL $1"; fail=1; }

# run_guard <reducer> <connector> → writes $TMP/out, returns guard exit code.
run_guard() {
  REDUCER_FILE="$1" CONNECTOR_FILE="$2" bash "$GUARD" > "$TMP/out" 2>&1
}

# Require a predicate mismatch that still shows the planted comparison.
expect_drift() {
  local status=0
  run_guard "$1" "$2" || status=$?
  if [ "$status" -eq 1 ] && grep -Fq "identity-predicate DRIFT" "$TMP/out" && grep -Fq "$3" "$TMP/out"; then
    pass "$4 — caught (DRIFT)"
  else
    bad "$4 — expected DRIFT containing '$3' (exit $status)"
    sed 's/^/        /' "$TMP/out"
  fi
}

echo "==> identity-predicate guard self-test"

# ── Positive: the real, identical twins must PASS. ──────────────────────────
if run_guard "$REAL_REDUCER" "$REAL_CONNECTOR"; then
  pass "real (identical) twins pass"
else
  bad "real twins should pass"; sed 's/^/        /' "$TMP/out"
fi

# Require exactly one substitution per fixture so stale patterns fail at setup,
# including the positive cases where an unchanged copy would silently pass.

# ── Negative 1: a 4th OR branch in the reducer twin → DRIFT. ─────────────────
perl -0777 -pe '
  s/(OR lower\(u\.ad_upn\) = lower\(p_address\)\n)/$1      OR lower(u.phone) = lower(p_address)\n/g == 1
    or die "N1: expected one reducer UPN branch\n";
' "$REAL_REDUCER" > "$TMP/reducer_4or.sql"
expect_drift "$TMP/reducer_4or.sql" "$REAL_CONNECTOR" "lower(u.phone)" "N1: 4th OR branch (reducer)"

# ── Negative 2: a changed case-fold in the connector twin → DRIFT. ──────────
perl -0777 -pe '
  s/WHERE\s+u\.enabled\s+AND\s+\(\s*\Klower\(u\.email\)\s*=\s*lower\(\$1\)/upper(u.email) = upper(\$1)/g == 1
    or die "N2: expected one connector identity email comparison\n";
' "$REAL_CONNECTOR" > "$TMP/connector_fold.rs"
expect_drift "$REAL_REDUCER" "$TMP/connector_fold.rs" "upper(u.email)" "N2: changed case-fold (connector)"

# ── Negative 3: a changed join target → DRIFT. ──────────────────────────────
perl -0777 -pe '
  s/JOIN\s+public\.mailboxes\s+(\w+)\s+ON\s+\1\.id\s*=\s*\Ka\.mailbox_id\b/a.owner_mailbox_id/g == 1
    or die "N3: expected one reducer alias join\n";
' "$REAL_REDUCER" > "$TMP/reducer_join.sql"
expect_drift "$TMP/reducer_join.sql" "$REAL_CONNECTOR" "MB.id = a.owner_mailbox_id" "N3: changed alias-join column (reducer)"

# ── Positive (cosmetic only): rename the mailboxes alias in the connector. ──
rename_mailboxes_alias() {
  NEW_ALIAS="$1" perl -0777 -pe '
    my $alias = $ENV{NEW_ALIAS};
    s/JOIN\s+public\.mailboxes\s+mb\s+ON\s+mb\.id\s*=\s*a\.mailbox_id\s+WHERE\s+mb\.user_id\s*=\s*u\.id\b/JOIN public.mailboxes $alias ON $alias.id=a.mailbox_id WHERE $alias.user_id=u.id/g == 1
      or die "Expected one connector alias join to rename to $alias\n";
  ' "$REAL_CONNECTOR"
}
rename_mailboxes_alias xb > "$TMP/connector_alias.rs"
if run_guard "$REAL_REDUCER" "$TMP/connector_alias.rs"; then
  pass "P1: cosmetic mailboxes-alias rename (mb→xb) — still passes (normalized away)"
else
  bad "P1: cosmetic alias rename should pass (normalization failed to absorb it)"; sed 's/^/        /' "$TMP/out"
fi

# ── Negative 4: keep the cosmetic rename but break the owner comparison. ─────
perl -0777 -pe '
  s/WHERE xb\.user_id=\Ku\.id\b/xb.id/g == 1
    or die "N4: expected one renamed owner comparison\n";
' "$TMP/connector_alias.rs" > "$TMP/connector_owner.rs"
expect_drift "$REAL_REDUCER" "$TMP/connector_owner.rs" "MB.user_id = MB.id" "N4: changed owner comparison (connector)"

# ── Positive (cosmetic only): the reducer keeps its IS NOT NULL null-guard, ──
# the connector does not. The real twins already differ this way and pass; to
# prove the null-guard normalization is load-bearing, ADD a redundant second
# null-guard to the reducer (still semantically the reducer-only guard) — the
# normalization drops it, so the twins still agree → PASS.
perl -0777 -pe '
  s/(AND p_address IS NOT NULL\n)/$1    AND p_address IS NOT NULL\n/g == 1
    or die "P2: expected one reducer address null guard\n";
' "$REAL_REDUCER" > "$TMP/reducer_nullguard.sql"
if run_guard "$TMP/reducer_nullguard.sql" "$REAL_CONNECTOR"; then
  pass "P2: extra reducer-only IS NOT NULL guard — still passes (normalized away)"
else
  bad "P2: extra null-guard should pass (normalization failed to absorb it)"; sed 's/^/        /' "$TMP/out"
fi

# Only the qualifier in id.id is an alias. The column and u.id must survive.
rename_mailboxes_alias id > "$TMP/connector_alias_id.rs"
if run_guard "$REAL_REDUCER" "$TMP/connector_alias_id.rs"; then
  pass "P3: alias matching a column name preserves both id columns"
else
  bad "P3: alias normalization changed a column name"; sed 's/^/        /' "$TMP/out"
fi

if [ "$fail" -ne 0 ]; then
  echo "==> identity-predicate guard self-test FAILED — the guard mis-classified a case."
  exit 1
fi
echo "    identity-predicate guard self-test: all cases (positive + negative) behave."

#!/usr/bin/env bash
# guard-requires: db
# Self-test for scripts/guards/check-sql-fk-partition-hygiene.sh (#715).
# Auto-discovered by scripts/run-guards.sh (runs before the guard).
#
# Clones a disposable DB from mailserver_test and proves all planted defects
# fail red while clean state passes:
#   1. Clean state against config/sql-unindexed-fk-baseline.json -> PASS
#   2. Stale baseline (bogus entry + fixed legacy FK) -> FAIL (STALE_UNINDEXED_FK_BASELINE)
#   3. New unindexed FK + non-covering index shapes (partial, INCLUDE, split cols) -> FAIL (NEW_UNINDEXED_FK)
#   4. Valid covering index shapes (leading prefix, permuted leading cols, partitioned parent FK) -> PASS
#   5. Row inserted into a DEFAULT partition -> FAIL (DEFAULT_PARTITION_LEAKAGE)
set -euo pipefail

# shellcheck disable=SC1091
source "$(dirname "$0")/../_base.sh"

GUARD="$ROOT/scripts/guards/check-sql-fk-partition-hygiene.sh"
BASELINE="$ROOT/config/sql-unindexed-fk-baseline.json"

BASE_DSN="${TEST_DB_DSN:-${DB_DSN:-}}"
if [[ -z "$BASE_DSN" ]]; then
  PG_HOST="${PG_HOST:-${DB_HOST:-127.0.0.1}}"
  PG_PORT="${PG_PORT:-${DB_PORT:-5432}}"
  PG_USER="${PG_USER:-${DB_USER:-postgres}}"
  PG_PASS="${PG_PASS:-${PGPASSWORD:-setjoin_local_dev}}"
  TEMPLATE_DB="${DB_NAME:-mailserver_test}"
  BASE_DSN="postgres://${PG_USER}:${PG_PASS}@${PG_HOST}:${PG_PORT}/${TEMPLATE_DB}?sslmode=disable"
fi

SELFTEST_DB="mailserver_fk_hygiene_selftest_$$"

read -r ADMIN_DSN TEMPLATE_DB SELFTEST_DSN < <(
  python3 - "$BASE_DSN" "$SELFTEST_DB" <<'PY'
import sys
from urllib.parse import urlsplit, urlunsplit

base_dsn, selftest_db = sys.argv[1], sys.argv[2]
parts = urlsplit(base_dsn)
template_db = parts.path.lstrip("/") or "mailserver_test"
admin_dsn = urlunsplit((parts.scheme, parts.netloc, "/postgres", parts.query, parts.fragment))
selftest_dsn = urlunsplit((parts.scheme, parts.netloc, f"/{selftest_db}", parts.query, parts.fragment))
print(admin_dsn, template_db, selftest_dsn)
PY
)

WORK="$(mktemp -d)"
CREATED_DB=0
cleanup() {
  rm -rf "$WORK"
  if [[ "$CREATED_DB" -eq 1 ]]; then
    psql "$ADMIN_DSN" -X -q -v db_name="$SELFTEST_DB" >/dev/null 2>&1 <<'SQL' || true
DROP DATABASE IF EXISTS :"db_name" WITH (FORCE);
SQL
  fi
}
trap cleanup EXIT

echo "==> check-sql-fk-partition-hygiene selftest (cloning $TEMPLATE_DB -> $SELFTEST_DB)"

python3 "$ROOT/scripts/guards/test-sql-fk-partition-hygiene.py"

if ! psql "$ADMIN_DSN" -X -q -v ON_ERROR_STOP=1 -c "SELECT 1;" >/dev/null 2>&1; then
  echo "✗ selftest: PostgreSQL unreachable via ADMIN_DSN" >&2
  exit 1
fi

psql "$ADMIN_DSN" -X -q -v ON_ERROR_STOP=1 -v db_name="$SELFTEST_DB" -v tmpl_db="$TEMPLATE_DB" <<'SQL'
SET client_min_messages = warning;
DROP DATABASE IF EXISTS :"db_name" WITH (FORCE);
CREATE DATABASE :"db_name" TEMPLATE :"tmpl_db";
SQL
CREATED_DB=1

assert_pass() {
  local label="$1"
  local baseline_path="${2:-$BASELINE}"
  local out rc=0
  out="$(TEST_DB_DSN="$SELFTEST_DSN" SQL_FK_BASELINE="$baseline_path" bash "$GUARD" 2>&1)" || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    echo "✗ selftest [$label]: expected exit 0, got $rc" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  echo "  ✓ pass: $label"
}

assert_fail_marker() {
  local label="$1"
  local marker1="$2"
  local marker2="$3"
  local baseline_path="${4:-$BASELINE}"
  local out rc=0
  out="$(TEST_DB_DSN="$SELFTEST_DSN" SQL_FK_BASELINE="$baseline_path" bash "$GUARD" 2>&1)" || rc=$?
  if [[ "$rc" -eq 0 ]]; then
    echo "✗ selftest [$label]: expected non-zero exit, got 0" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  if ! grep -qF "$marker1" <<<"$out"; then
    echo "✗ selftest [$label]: missing expected marker '$marker1'" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  if [[ -n "$marker2" ]] && ! grep -qF "$marker2" <<<"$out"; then
    echo "✗ selftest [$label]: missing expected marker '$marker2'" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  echo "  ✓ rejected: $label ($marker1${marker2:+ / $marker2})"
}

# 1. Clean baseline against untouched clone
assert_pass "1. clean cloned schema passes"

# 2a. Stale baseline (extra bogus entry not present in DB)
python3 - "$BASELINE" "$WORK/bogus_baseline.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
entries = list(data["unindexed_fks"])
entries.append("zzz_selftest_bogus.zzz_selftest_bogus_fkey (user_id) -> users")
entries.sort()
data["unindexed_fks"] = entries
data["unindexed_fk_count"] = len(entries)
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
PY
assert_fail_marker \
  "2a. stale baseline (bogus entry)" \
  "STALE_UNINDEXED_FK_BASELINE" \
  "zzz_selftest_bogus.zzz_selftest_bogus_fkey (user_id) -> users" \
  "$WORK/bogus_baseline.json"

# 2b. Stale baseline (legacy unindexed FK fixed by adding covering index without shrinking baseline)
psql "$SELFTEST_DSN" -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE INDEX selftest_aliases_domain_idx ON public.aliases (domain_id);
SQL
assert_fail_marker \
  "2b. stale baseline (legacy FK indexed)" \
  "STALE_UNINDEXED_FK_BASELINE" \
  "aliases.aliases_domain_id_fkey (domain_id) -> domains"
psql "$SELFTEST_DSN" -X -q -v ON_ERROR_STOP=1 <<'SQL'
DROP INDEX public.selftest_aliases_domain_idx;
SQL

# 3. Planted new unindexed FK + non-covering index edge cases
psql "$SELFTEST_DSN" -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE TABLE public.fk_selftest_parent (
  id bigint PRIMARY KEY,
  a bigint NOT NULL,
  b bigint NOT NULL,
  UNIQUE (a, b)
);
CREATE TABLE public.fk_selftest_child (
  id bigint PRIMARY KEY,
  parent_id bigint NOT NULL,
  a bigint NOT NULL,
  b bigint NOT NULL,
  other bigint NOT NULL,
  CONSTRAINT fk_selftest_child_parent_fk FOREIGN KEY (parent_id) REFERENCES public.fk_selftest_parent (id)
);
SQL
assert_fail_marker \
  "3a. new unindexed FK fails" \
  "NEW_UNINDEXED_FK" \
  "fk_selftest_child.fk_selftest_child_parent_fk (parent_id) -> fk_selftest_parent"

# Partial index must NOT satisfy the FK check
psql "$SELFTEST_DSN" -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE INDEX fk_selftest_partial_idx ON public.fk_selftest_child (parent_id) WHERE other > 0;
SQL
assert_fail_marker \
  "3b. partial index does not cover FK" \
  "NEW_UNINDEXED_FK" \
  "fk_selftest_child.fk_selftest_child_parent_fk (parent_id) -> fk_selftest_parent"

# INCLUDE-only index must NOT satisfy the FK check
psql "$SELFTEST_DSN" -X -q -v ON_ERROR_STOP=1 <<'SQL'
DROP INDEX public.fk_selftest_partial_idx;
CREATE INDEX fk_selftest_include_idx ON public.fk_selftest_child (other) INCLUDE (parent_id);
SQL
assert_fail_marker \
  "3c. INCLUDE-only index does not cover FK" \
  "NEW_UNINDEXED_FK" \
  "fk_selftest_child.fk_selftest_child_parent_fk (parent_id) -> fk_selftest_parent"

# Valid non-partial leading btree index covers it
psql "$SELFTEST_DSN" -X -q -v ON_ERROR_STOP=1 <<'SQL'
DROP INDEX public.fk_selftest_include_idx;
CREATE INDEX fk_selftest_parent_ok_idx ON public.fk_selftest_child (parent_id, other);
ALTER TABLE public.fk_selftest_child
  ADD CONSTRAINT fk_selftest_ab_fk FOREIGN KEY (a, b) REFERENCES public.fk_selftest_parent (a, b);
CREATE INDEX fk_selftest_ab_split_idx ON public.fk_selftest_child (a, other, b);
SQL
assert_fail_marker \
  "3d. split composite index (a, other, b) does not cover FK (a, b)" \
  "NEW_UNINDEXED_FK" \
  "fk_selftest_child.fk_selftest_ab_fk (a, b) -> fk_selftest_parent"

# 4. Leading prefix permutation (b, a, other) covers FK (a, b), and partitioned parent FK is not double-counted
psql "$SELFTEST_DSN" -X -q -v ON_ERROR_STOP=1 <<'SQL'
DROP INDEX public.fk_selftest_ab_split_idx;
CREATE INDEX fk_selftest_ab_ok_idx ON public.fk_selftest_child (b, a, other);
CREATE TABLE public.fk_selftest_part (
  id bigint NOT NULL,
  occurred_at timestamptz NOT NULL,
  parent_id bigint NOT NULL,
  CONSTRAINT fk_selftest_part_parent_fk FOREIGN KEY (parent_id) REFERENCES public.fk_selftest_parent (id)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX fk_selftest_part_parent_idx ON public.fk_selftest_part (parent_id);
CREATE TABLE public.fk_selftest_part_2026_12 PARTITION OF public.fk_selftest_part
  FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
CREATE TABLE public.fk_selftest_part_default PARTITION OF public.fk_selftest_part DEFAULT;
SQL
assert_pass "4. valid covering prefix + permuted composite + empty DEFAULT partition passes"

# 5. Row inserted into a DEFAULT partition fails loudly
psql "$SELFTEST_DSN" -X -q -v ON_ERROR_STOP=1 <<'SQL'
INSERT INTO public.fk_selftest_parent (id, a, b) VALUES (1, 10, 20);
INSERT INTO public.fk_selftest_part (id, occurred_at, parent_id)
  VALUES (1, '2099-01-01 00:00:00+00', 1);
SQL
assert_fail_marker \
  "5. row routed to DEFAULT partition fails" \
  "DEFAULT_PARTITION_LEAKAGE" \
  "fk_selftest_part_default"

# Cleanup test tables inside disposable DB and confirm clean pass returns
psql "$SELFTEST_DSN" -X -q -v ON_ERROR_STOP=1 <<'SQL'
DROP TABLE public.fk_selftest_part;
DROP TABLE public.fk_selftest_child;
DROP TABLE public.fk_selftest_parent;
SQL
assert_pass "6. restored clean state passes"

echo "✓ check-sql-fk-partition-hygiene-selftest: PASS"

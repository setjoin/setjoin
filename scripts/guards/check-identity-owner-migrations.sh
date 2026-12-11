#!/usr/bin/env bash
# guard-requires: db
# Proves owner-run backfill ordering, worker ownership transfers, and FORCE RLS
# behavior under the migration roles. V320+ must use the safe DDL patterns.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DB_HOST="${DB_HOST:-127.0.0.1}"
DB_PORT="${DB_PORT:-5432}"
DB_USER="${DB_USER:-mail}"
DB_NAME="${DB_NAME:-mailserver_test}"

check_static() {
  python3 - "$1" <<'PY'
import re
import sys
from pathlib import Path

migrations = Path(sys.argv[1])
sql_tokens = re.compile(
    r"(?P<comment>--[^\n]*|/\*.*?\*/)|(?P<string>'(?:''|[^'])*')|\"(?:\"\"|[^\"])*\"",
    re.DOTALL,
)


def sql_code(sql, *, mask_strings=False):
    return sql_tokens.sub(
        lambda token: " " if token["comment"] or (mask_strings and token["string"]) else token[0],
        sql,
    )


errors = []
for file, force_table, backfill_table in (
    ("V156__identity_source_link_substrate.sql", "user_identity_links", "identity_link_events"),
    ("V157__identity_authority_shadow.sql", "identity_attribute_authority", "identity_attribute_authority"),
):
    sql = sql_code((migrations / file).read_text(encoding="utf-8"), mask_strings=True)
    force = re.search(rf"\bALTER\s+TABLE\s+public\.{force_table}\s+FORCE\s+ROW\s+LEVEL\s+SECURITY\b", sql, re.IGNORECASE)
    backfills = list(re.finditer(rf"\bINSERT\s+INTO\s+public\.{backfill_table}\b", sql, re.IGNORECASE))
    if not force or not backfills or force.start() < backfills[-1].start():
        errors.append(f"identity owner migration ordering invalid: {file}")

for path in sorted(migrations.glob("V*.sql")):
    version = re.match(r"V(\d+)__", path.name)
    if not version or int(version[1]) < 320:
        continue
    sql = path.read_text(encoding="utf-8")
    uncommented = sql_code(sql)
    if re.search(r'\bapply_worker_ownership"?\s*\(', uncommented, re.IGNORECASE):
        errors.append(
            f"{path.name}: apply_worker_ownership() can fail under setjoin_owner on PG15+. "
            "Use transaction-local GRANT CREATE ON SCHEMA -> ALTER FUNCTION ... OWNER TO setjoin_worker "
            "-> REVOKE CREATE ON SCHEMA."
        )
    if re.search(r'\bADD\s+(?:CONSTRAINT\s+(?:"(?:""|[^"])*"|[^\s;]+)\s+)?FOREIGN\s+KEY\b', uncommented, re.IGNORECASE):
        if not re.search(r'\brow_security_active"?\s*\(', sql_code(sql, mask_strings=True), re.IGNORECASE):
            errors.append(
                f"{path.name}: ADD CONSTRAINT ... FOREIGN KEY requires a row_security_active() guard. "
                "PG17 can run FK SPI validation under FORCE RLS as NOBYPASSRLS setjoin_owner. "
                "Use SET LOCAL ROLE setjoin_worker and verify NOT pg_catalog.row_security_active(...)."
            )

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
PY
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  v156="$tmp/V156__identity_source_link_substrate.sql"
  v320="$tmp/V320__probe.sql"
  force='ALTER TABLE public.user_identity_links FORCE ROW LEVEL SECURITY;'
  backfill='INSERT INTO public.identity_link_events VALUES (1);'
  printf '%s\n' "$force" "$backfill" >"$v156"
  printf '%s\n' 'INSERT INTO public.identity_attribute_authority VALUES (1);' \
    'ALTER TABLE public.identity_attribute_authority FORCE ROW LEVEL SECURITY;' \
    >"$tmp/V157__identity_authority_shadow.sql"

  expect_static_failure() {
    local output
    if output="$(check_static "$tmp" 2>&1)" || [[ "$output" != *"$1"* ]]; then
      echo "identity owner migration guard self-test: expected $1: $output" >&2
      exit 1
    fi
  }

  expect_static_failure 'ordering invalid: V156'
  printf '%s\n' "$backfill" "$force" >"$v156"
  printf '%s\n' "SELECT public.apply_worker_ownership('sample()'::regprocedure);" >"$v320"
  expect_static_failure 'V320__probe.sql: apply_worker_ownership()'

  cat >"$v320" <<'SQL'
-- SELECT public.apply_worker_ownership('sample()'::regprocedure);
-- SELECT pg_catalog.row_security_active('child');
ALTER TABLE child
  ADD CONSTRAINT "child parent FK"
  FOREIGN KEY (parent_id) REFERENCES parent(id);
SQL
  expect_static_failure 'V320__probe.sql: ADD CONSTRAINT ... FOREIGN KEY'
  cat >"$v320" <<'SQL'
BEGIN;
-- SELECT public.apply_worker_ownership('sample()'::regprocedure);
SET LOCAL ROLE setjoin_worker;
DO $$
BEGIN
  IF NOT pg_catalog.row_security_active('child') THEN
    ALTER TABLE child ADD CONSTRAINT child_fk FOREIGN KEY (parent_id) REFERENCES parent(id);
  ELSE
    RAISE EXCEPTION 'FK validation requires inactive RLS';
  END IF;
END
$$;
COMMIT;
SQL
  check_static "$tmp"
  echo "identity owner migration guard self-test: PASS"
  exit 0
fi

check_static "$ROOT/sql/dbschema"

psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" \
  -v ON_ERROR_STOP=1 -q <<'SQL'
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'setjoin_owner' AND NOT rolbypassrls AND NOT rolsuper) THEN
    RAISE EXCEPTION 'setjoin_owner must remain NOSUPERUSER NOBYPASSRLS';
  END IF;
  -- PG16 split SET membership from MEMBER. In PG15, MEMBER permits SET ROLE.
  IF NOT pg_has_role('setjoin_owner', 'setjoin_worker',
      CASE WHEN current_setting('server_version_num')::int >= 160000 THEN 'SET' ELSE 'MEMBER' END) THEN
    RAISE EXCEPTION 'setjoin_owner cannot transfer reducer ownership to setjoin_worker';
  END IF;
END
$guard$;

BEGIN;
CREATE SCHEMA identity_owner_guard AUTHORIZATION setjoin_owner;
SET ROLE setjoin_owner;
CREATE FUNCTION identity_owner_guard.worker_probe() RETURNS integer
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS 'SELECT 1';
GRANT CREATE ON SCHEMA identity_owner_guard TO setjoin_worker;
ALTER FUNCTION identity_owner_guard.worker_probe() OWNER TO setjoin_worker;
REVOKE CREATE ON SCHEMA identity_owner_guard FROM setjoin_worker;
DO $guard$
BEGIN
  IF (SELECT proowner FROM pg_proc WHERE oid = 'identity_owner_guard.worker_probe()'::regprocedure)
      IS DISTINCT FROM 'setjoin_worker'::regrole::oid THEN
    RAISE EXCEPTION 'worker_probe ownership transfer did not assign setjoin_worker';
  END IF;
  IF has_schema_privilege('setjoin_worker', 'identity_owner_guard', 'CREATE') THEN
    RAISE EXCEPTION 'setjoin_worker retained CREATE after ownership transfer';
  END IF;
END
$guard$;

CREATE TABLE identity_owner_guard.backfill_probe(id bigint PRIMARY KEY);
INSERT INTO identity_owner_guard.backfill_probe VALUES (1);
ALTER TABLE identity_owner_guard.backfill_probe ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_owner_guard.backfill_probe FORCE ROW LEVEL SECURITY;
DO $guard$
BEGIN
  IF NOT pg_catalog.row_security_active('identity_owner_guard.backfill_probe') THEN
    RAISE EXCEPTION 'FORCE RLS unexpectedly inactive as setjoin_owner';
  END IF;
  BEGIN
    INSERT INTO identity_owner_guard.backfill_probe VALUES (2);
    RAISE EXCEPTION 'FORCE RLS unexpectedly allowed policy-less owner INSERT';
  EXCEPTION
    WHEN insufficient_privilege THEN NULL;
  END;
END
$guard$;

-- PG17 FK SPI validation can see FORCE RLS under the DDL owner. Migrations
-- switch to the worker and check the effective RLS state before validation.
GRANT USAGE ON SCHEMA identity_owner_guard TO setjoin_worker;
SET LOCAL ROLE setjoin_worker;
DO $guard$
BEGIN
  IF pg_catalog.row_security_active('identity_owner_guard.backfill_probe') THEN
    RAISE EXCEPTION 'FORCE RLS unexpectedly active as setjoin_worker';
  END IF;
END
$guard$;
ROLLBACK;
SQL

echo "identity owner migration guard: OK"

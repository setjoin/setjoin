#!/usr/bin/env bash
# guard-requires: db
# Proves worker ownership transfers and FORCE RLS under the migration roles.
# Forward migrations use the owner-safe DDL patterns.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DB_HOST="${DB_HOST:-127.0.0.1}"
DB_PORT="${DB_PORT:-5432}"
DB_USER="${DB_USER:-mail}"
DB_NAME="${DB_NAME:-mailserver_test}"

check_static() {
  python3 - "$1" <<'PY'
import hashlib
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


# These two immutable prefixes wrapped every transfer in one CREATE
# window. Pin the actual SQL, then verify the window and the role behavior.
historical = {
    "V019__a04_shared_calendar_imip_dst.sql": (
        "67fc8d974d361a7a841987fd61fe61852f83b5bafa50118c2da469f7c317350b", 13
    ),
    "V020__a08_mail_task_reminders_and_ref_separation.sql": (
        "da5dae79f1e51d2d53c0d7483b4292f08051f5d22d09607a071c9cf035921def", 8
    ),
}
errors = []
for name in historical:
    if not (migrations / name).is_file():
        errors.append(f"{name}: missing frozen migration")
for path in sorted(migrations.glob("V*.sql")):
    version = re.match(r"V(\d+)__", path.name)
    if not version or int(version[1]) < 2:
        continue
    raw = path.read_bytes()
    sql = raw.decode("utf-8")
    uncommented = sql_code(sql)
    transfers = list(re.finditer(r'\bapply_worker_ownership"?\s*\(', uncommented, re.IGNORECASE))
    if path.name in historical:
        expected, count = historical[path.name]
        grant = "GRANT CREATE ON SCHEMA public TO setjoin_worker;"
        revoke = "REVOKE CREATE ON SCHEMA public FROM setjoin_worker;"
        if path.is_symlink() or hashlib.sha256(raw).hexdigest() != expected:
            errors.append(f"{path.name}: changed frozen migration")
        if (len(transfers) != count or uncommented.count(grant) != 1
                or uncommented.count(revoke) != 1 or not all(
                    uncommented.index(grant) < call.start() < uncommented.index(revoke)
                    for call in transfers
                )):
            errors.append(f"{path.name}: invalid ownership transfer window")
    elif transfers:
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
  printf '%s\n' '-- V001 is loaded by the bootstrap.' >"$tmp/V001__baseline.sql"
  frozen=(
    V019__a04_shared_calendar_imip_dst.sql
    V020__a08_mail_task_reminders_and_ref_separation.sql
  )
  for name in "${frozen[@]}"; do
    cp "$ROOT/sql/dbschema/$name" "$tmp/$name"
  done
  check_static "$tmp"
  migration="$tmp/V002__probe.sql"

  expect_static_failure() {
    local output
    if output="$(check_static "$tmp" 2>&1)" || [[ "$output" != *"$1"* ]]; then
      echo "identity owner migration guard self-test: expected $1: $output" >&2
      exit 1
    fi
  }

  for name in "${frozen[@]}"; do
    mv "$tmp/$name" "$tmp/renamed"
    expect_static_failure "$name: missing frozen migration"
    cp "$tmp/renamed" "$tmp/$name"
    printf '\n' >>"$tmp/$name"
    expect_static_failure "$name: changed frozen migration"
    sed '/^REVOKE CREATE ON SCHEMA public FROM setjoin_worker;/d' "$tmp/renamed" >"$tmp/$name"
    expect_static_failure "$name: invalid ownership transfer window"
    mv "$tmp/renamed" "$tmp/$name"
  done

  cat >"$tmp/V037__unsupported.sql" <<'SQL'
GRANT CREATE ON SCHEMA public TO setjoin_worker;
SELECT public.apply_worker_ownership('sample()'::regprocedure);
REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
SQL
  expect_static_failure 'V037__unsupported.sql: apply_worker_ownership()'
  rm "$tmp/V037__unsupported.sql"

  printf '%s\n' "SELECT public.apply_worker_ownership('sample()'::regprocedure);" >"$migration"
  expect_static_failure 'V002__probe.sql: apply_worker_ownership()'

  cat >"$migration" <<'SQL'
-- SELECT public.apply_worker_ownership('sample()'::regprocedure);
-- SELECT pg_catalog.row_security_active('child');
ALTER TABLE child
  ADD CONSTRAINT "child parent FK"
  FOREIGN KEY (parent_id) REFERENCES parent(id);
SQL
  expect_static_failure 'V002__probe.sql: ADD CONSTRAINT ... FOREIGN KEY'
  cat >"$migration" <<'SQL'
-- The migration runner provides the transaction.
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
  IF (
    SELECT COUNT(*) FROM pg_class
    WHERE oid IN ('public.user_identity_links'::regclass,
                  'public.identity_link_events'::regclass,
                  'public.identity_attribute_authority'::regclass)
      AND relrowsecurity AND relforcerowsecurity
      AND relowner = 'setjoin_owner'::regrole
  ) <> 3 THEN
    RAISE EXCEPTION 'identity link, event and authority tables require FORCE RLS under setjoin_owner';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'setjoin_owner' AND NOT rolbypassrls AND NOT rolsuper) THEN
    RAISE EXCEPTION 'setjoin_owner must remain NOSUPERUSER NOBYPASSRLS';
  END IF;
  -- PG16 split SET membership from MEMBER. In PG15, MEMBER permits SET ROLE.
  IF NOT pg_has_role('setjoin_owner', 'setjoin_worker', 'USAGE')
     OR NOT pg_has_role('setjoin_owner', 'setjoin_worker',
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

-- V001's INVOKER helper must fail without CREATE. Its grants execute
-- after the transfer, through the owner's inherited worker privileges.
CREATE FUNCTION identity_owner_guard.legacy_probe() RETURNS integer
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
AS 'SELECT 1';
DO $guard$
DECLARE
  target regprocedure := 'identity_owner_guard.legacy_probe()'::regprocedure;
  original_acl aclitem[];
BEGIN
  SELECT proacl INTO STRICT original_acl FROM pg_proc WHERE oid=target;
  BEGIN
    PERFORM public.apply_worker_ownership(target);
    RAISE EXCEPTION 'legacy transfer succeeded without CREATE';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  IF NOT EXISTS (SELECT FROM pg_proc WHERE oid=target AND proowner='setjoin_owner'::regrole
                 AND proacl IS NOT DISTINCT FROM original_acl) THEN
    RAISE EXCEPTION 'refused transfer edited owner or grants';
  END IF;
END
$guard$;
GRANT CREATE ON SCHEMA identity_owner_guard TO setjoin_worker;
SELECT public.apply_worker_ownership('identity_owner_guard.legacy_probe()'::regprocedure);
REVOKE CREATE ON SCHEMA identity_owner_guard FROM setjoin_worker;
DO $guard$
BEGIN
  IF has_schema_privilege('setjoin_worker', 'identity_owner_guard', 'CREATE')
     OR NOT EXISTS (
       SELECT FROM pg_proc p
       WHERE p.oid='identity_owner_guard.legacy_probe()'::regprocedure
         AND p.proowner='setjoin_worker'::regrole
         AND (SELECT bool_and(g.grantor=p.proowner AND NOT g.is_grantable AND g.privilege_type='EXECUTE')
                     AND array_agg(g.grantee ORDER BY g.grantee) = ARRAY(
                       SELECT oid FROM pg_roles
                        WHERE rolname IN ('setjoin_worker','setjoin_owner','setjoin_app') ORDER BY oid)
                FROM aclexplode(p.proacl) g)
     ) THEN
    RAISE EXCEPTION 'historical ownership or execution grants drifted';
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
DO $guard$
BEGIN
  IF to_regnamespace('identity_owner_guard') IS NOT NULL THEN
    RAISE EXCEPTION 'ownership probe survived rollback';
  END IF;
END
$guard$;
SQL

echo "identity owner migration guard: OK"

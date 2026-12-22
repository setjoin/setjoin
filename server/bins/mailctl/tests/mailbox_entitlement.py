"""Product V003 checks inside the direct CLI's guarded disposable database."""

import json
import subprocess
from pathlib import Path

from backup_support import clean_dsn, pg_env, sql

V003 = "V003__retire_mailbox_entitlement_wrapper.sql"
PREDECESSOR = Path(__file__).with_name("v002_mailbox_entitlement.sql")
WRAPPER = "public.check_app_entitlement(bigint,text)"


def product(catalog):
    if catalog == [(1, "V001__baseline.sql")]:
        return False
    if catalog[1:] == [(2, "V002__fixture_patch.sql"), (3, "V003__fixture_patch.sql")]:
        return False
    assert catalog[1:3] == [(2, "V002__atomic_overwrite_import.sql"), (3, V003)]
    return True


def snapshot(dsn):
    """Compare actual object identity, authority and body, including after failure."""
    value = sql(
        dsn,
        """SELECT json_build_object(
          'routines', (SELECT json_agg(json_build_array(
            p.proname, p.oid, p.proowner, p.proacl, p.prosecdef, p.provolatile,
            p.proconfig, p.proargtypes, p.prorettype,
            encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')) ORDER BY p.oid)
            FROM pg_proc p WHERE p.pronamespace='public'::regnamespace
             AND p.proname IN ('account_scope','check_user_app_entitlement',
               'effective_capabilities','set_app_entitlement','check_app_entitlement')),
          'ledger', (SELECT json_agg(m ORDER BY version) FROM public.schema_migrations m),
          'evidence', (SELECT json_agg(e ORDER BY schema_version)
                         FROM public.schema_migration_evidence e))""",
    )
    return json.loads(value)


def verify_step(dsn, before, added_versions):
    after = snapshot(dsn)
    if not added_versions:
        assert after == before, "refused CLI step changed the entitlement catalog"
        return
    survivors = [r for r in before["routines"] if r[0] != "check_app_entitlement"]
    assert len(survivors) == 5 and after["routines"] == survivors
    start = len(before["ledger"])
    assert after["ledger"][:start] == before["ledger"]
    assert [row["version"] for row in after["ledger"][start:]] == added_versions
    assert after["evidence"] == before["evidence"]


def _psql(dsn, script, *, timeout):
    return subprocess.run(
        [
            "psql",
            clean_dsn(dsn),
            "-XwqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-v",
            "VERBOSITY=verbose",
        ],
        env=pg_env(dsn),
        input=script,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def concurrent_read(owner):
    """The ledger lock must not stall either read on a separate connection."""
    result = _psql(
        owner,
        """BEGIN READ ONLY;
SET LOCAL statement_timeout = '2s';
SET LOCAL lock_timeout = '500ms';
SET LOCAL search_path = pg_catalog, public;
SELECT public.check_user_app_entitlement(-1::bigint, 'mail');
DO $read$
BEGIN
    PERFORM public.effective_capabilities(-1::bigint);
    RAISE EXCEPTION 'missing mailbox unexpectedly resolved';
EXCEPTION WHEN SQLSTATE 'BZ001' THEN
    NULL;
END;
$read$;
ROLLBACK;
""",
        timeout=5,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "f"


def probe(dsn, setup="", failure=None):
    """Use a real caller transaction, including rollback after successful DDL."""
    migration = Path(__file__).resolve().parents[4] / "sql/dbschema" / V003
    body = migration.read_text(encoding="utf-8")
    result = _psql(
        dsn,
        f"""BEGIN;
SET LOCAL lock_timeout = '7s';
SET LOCAL search_path = '';
{setup}
{body}
SELECT current_setting('lock_timeout'),
       to_regprocedure('{WRAPPER}') IS NULL,
       array_agg(version ORDER BY version) FROM public.schema_migrations;
ROLLBACK;
""",
        timeout=12,
    )
    if failure is None:
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "7s|t|{1,2,3}"
    else:
        assert result.returncode == 3, failure
        assert failure in result.stderr, f"expected {failure}, got {result.stderr}"


def bootstrap(dsn):
    probe(dsn)
    probe(
        dsn,
        """INSERT INTO public.users(id,username,domain_id,email,display_name,enabled)
           SELECT 70001,'v003',id,'v003@guest.invalid','test',false
           FROM public.domains WHERE name='guest.invalid';""",
        "V003 populated bootstrap",
    )


def installed(dsn, owner):
    """The original V002 wrapper is a test input, never a surviving reducer."""
    before = snapshot(dsn)
    assert len(before["routines"]) == 6
    probe(owner)
    probe(owner, f"DROP FUNCTION {WRAPPER};")
    probe(dsn, failure="V003 installed owner")
    probe(dsn, "SET LOCAL ROLE setjoin_owner;", "V003 direct login")
    changed = """CREATE OR REPLACE FUNCTION public.effective_capabilities(p_mailbox_id bigint)
      RETURNS jsonb LANGUAGE plpgsql STABLE AS $$BEGIN RETURN '{}'::jsonb; END;$$;"""
    for setup, error in [
        (changed, "V003 routine"),
        (f"DROP FUNCTION {WRAPPER};\n{changed}", "V003 routine"),
        (
            "ALTER FUNCTION public.check_user_app_entitlement(bigint,text) RENAME TO missing_gate;",
            "V003 family",
        ),
        (
            "CREATE FUNCTION public.effective_capabilities(int) RETURNS int LANGUAGE sql AS 'SELECT 1';",
            "V003 family",
        ),
        (f"ALTER FUNCTION {WRAPPER} OWNER TO setjoin_owner;", "V003 routine"),
        (
            "GRANT EXECUTE ON FUNCTION public.account_scope(bigint) TO PUBLIC;",
            "V003 routine",
        ),
        (
            "ALTER FUNCTION public.approval_personal_consumer(text) RENAME TO absent;",
            "V003 dependency",
        ),
        (
            "REVOKE EXECUTE ON FUNCTION public.admin_assignment_active(boolean,timestamptz) FROM setjoin_app;",
            "V003 dependency",
        ),
        (
            """ALTER FUNCTION public.is_guest_account(bigint) OWNER TO setjoin_owner;
               REVOKE EXECUTE ON FUNCTION public.is_guest_account(bigint) FROM setjoin_worker;
               DO $$ BEGIN
                 IF pg_catalog.has_function_privilege('setjoin_worker',
                      'public.is_guest_account(bigint)', 'EXECUTE') THEN
                   RAISE EXCEPTION 'worker denial fixture failed';
                 END IF;
               END; $$;""",
            "V003 worker execute",
        ),
        (
            """CREATE FUNCTION public.indirect_caller() RETURNS boolean LANGUAGE plpgsql
               AS $$BEGIN RETURN public.check_app_entitlement(1,'mail'); END;$$;""",
            "V003 stored caller",
        ),
        (
            "CREATE VIEW public.dependent_gate AS SELECT public.check_app_entitlement(1,'mail') AS permitted;",
            "2BP01",
        ),
    ]:
        probe(owner, setup, error)
    assert snapshot(dsn) == before, "V003 probes failed to roll back"

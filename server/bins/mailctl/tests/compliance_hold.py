"""#756.19. Exercise the real V004 file in the direct CLI's disposable database."""

import json
from pathlib import Path

from backup_support import sql
from mailbox_entitlement import _psql

V004 = "V004__retire_legacy_compliance_hold.sql"
PREDECESSOR = Path(__file__).with_name("v003_compliance_hold.sql")
OLD = "public.rust_compliance_message_hold(bigint,bigint[],boolean,text)"
CURRENT = "public.rust_compliance_message_hold(bigint,bigint[],boolean,text,boolean)"


def routines(dsn, *, legacy=False, installed=True):
    """Keep the entire pg_proc row, including OID, body, arguments and ACL."""
    value = sql(
        dsn,
        f"""SELECT json_object_agg(
              CASE p.oid WHEN to_regprocedure('{CURRENT}') THEN 'current'
                         WHEN to_regprocedure('{OLD}') THEN 'old'
                         ELSE 'unexpected' END,
              json_build_object('routine',p, 'owner',pg_get_userbyid(p.proowner),
                'grants',(SELECT array_agg(r.rolname ORDER BY r.rolname)
                            FROM aclexplode(p.proacl) a LEFT JOIN pg_roles r ON r.oid=a.grantee
                           WHERE a.privilege_type='EXECUTE')))
            FROM pg_proc p WHERE p.pronamespace='public'::regnamespace
              AND p.proname='rust_compliance_message_hold'""",
    )
    found = json.loads(value)
    assert set(found) == ({"old", "current"} if legacy else {"current"})
    for item in found.values():
        assert not item["routine"]["prosecdef"]
        if installed:
            assert item["owner"] == "setjoin_owner"
            assert item["grants"] == ["setjoin_app", "setjoin_owner", "setjoin_worker"]
    return found


def probe(dsn, setup="", failure=None, *, fresh=False):
    """All changes, including test DDL and a successful V004, roll back together."""
    migration = Path(__file__).resolve().parents[4] / "sql/dbschema" / V004
    result = _psql(
        dsn,
        f"""BEGIN;
SET LOCAL lock_timeout = '7s';
SET LOCAL search_path = '';
{setup}
{migration.read_text(encoding="utf-8")}
SELECT current_setting('lock_timeout'),
       to_regprocedure('{OLD}') IS NULL,
       to_regprocedure('{CURRENT}') IS NOT NULL,
       array_agg(version ORDER BY version) FROM public.schema_migrations;
ROLLBACK;
""",
        timeout=12,
    )
    if failure is None:
        assert result.returncode == 0, result.stderr
        expected = "7s|t|f|{1,2,3,4}" if fresh else "7s|t|t|{1,2,3,4}"
        assert result.stdout.strip() == expected, result.stdout
    else:
        assert result.returncode == 3, result.stderr
        assert failure in result.stderr, f"expected {failure}, got {result.stderr}"


def bootstrap(dsn):
    # The administrator owns the V003 ledger before users or holds exist.
    probe(dsn, fresh=True)
    probe(
        dsn,
        """INSERT INTO public.users(id,username,domain_id,email,display_name,enabled)
           SELECT 70002,'v004',id,'v004@guest.invalid','test',false
           FROM public.domains WHERE name='guest.invalid';""",
        "V004 populated bootstrap",
    )


def concurrent_read(owner):
    # The valid signature rejects a missing actor before DML in a read-only tx.
    result = _psql(
        owner,
        """BEGIN READ ONLY;
SET LOCAL statement_timeout = '2s';
SET LOCAL lock_timeout = '500ms';
SELECT public.rust_compliance_message_hold(NULL,ARRAY[1]::bigint[],true,'',true);
ROLLBACK;
""",
        timeout=5,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "[]"


def installed(dsn, owner):
    before = routines(dsn, legacy=True)
    probe(owner)
    probe(owner, f"DROP FUNCTION {OLD};")
    probe(dsn, failure="V004 installed owner")
    probe(dsn, "SET LOCAL ROLE setjoin_owner;", "V004 direct login")
    prefix_error = "V004 requires the standard V003 prefix"
    for setup, error in [
        ("DELETE FROM public.schema_migrations WHERE version=2;", prefix_error),
        ("COMMENT ON TABLE public.schema_migrations IS NULL;", prefix_error),
        (f"DROP FUNCTION {CURRENT};", "V004 family"),
        (
            "CREATE FUNCTION public.rust_compliance_message_hold(int) RETURNS int LANGUAGE sql AS 'SELECT 1';",
            "V004 family",
        ),
        (
            "CREATE SCHEMA other; CREATE FUNCTION other.rust_compliance_message_hold(int) RETURNS int LANGUAGE sql AS 'SELECT 1';",
            "V004 family",
        ),
        (
            """CREATE OR REPLACE FUNCTION public.rust_compliance_message_hold(
                 p_actor bigint,p_ids bigint[],p_on boolean,p_ip text,p_with_refs boolean
               ) RETURNS jsonb LANGUAGE plpgsql AS $$BEGIN RETURN '[]'::jsonb; END;$$;""",
            "V004 routine",
        ),
        (
            f"""DROP FUNCTION {OLD};
               DO $$ BEGIN
                 EXECUTE replace(pg_get_functiondef('{CURRENT}'::regprocedure),
                   'p_with_refs boolean)', 'p_with_refs boolean DEFAULT true)');
               END $$;""",
            "V004 routine",
        ),
        (
            f"""GRANT CREATE ON SCHEMA public TO setjoin_worker;
               ALTER FUNCTION {OLD} OWNER TO setjoin_worker;""",
            "V004 routine",
        ),
        (f"GRANT EXECUTE ON FUNCTION {CURRENT} TO PUBLIC;", "V004 routine"),
        (f"REVOKE EXECUTE ON FUNCTION {OLD} FROM setjoin_app;", "V004 routine"),
        (f"REVOKE EXECUTE ON FUNCTION {CURRENT} FROM setjoin_worker;", "V004 routine"),
        (
            f"""CREATE EXTENSION hstore WITH SCHEMA public;
               ALTER EXTENSION hstore ADD FUNCTION {CURRENT};""",
            "V004 routine",
        ),
        (
            """CREATE SCHEMA other;
               CREATE FUNCTION other.indirect_hold() RETURNS bigint[] LANGUAGE plpgsql
               AS $$BEGIN RETURN public.rust_compliance_message_hold(1,ARRAY[1]::bigint[],true,''); END;$$;""",
            "V004 stored caller",
        ),
        (
            f"""DROP FUNCTION {OLD};
               CREATE FUNCTION public.unresolved_hold() RETURNS int LANGUAGE sql
               AS $$ /* rust_compliance_message_hold */ SELECT 1 $$;""",
            "V004 stored caller",
        ),
        (
            """CREATE VIEW public.dependent_hold AS
               SELECT public.rust_compliance_message_hold(1,ARRAY[1]::bigint[],true,'') AS held;""",
            "2BP01",
        ),
        (
            """CREATE FUNCTION pg_temp.no_ledger_space() RETURNS trigger LANGUAGE plpgsql
               AS $$BEGIN RAISE EXCEPTION 'ledger full' USING ERRCODE='53100'; END;$$;
               CREATE TRIGGER no_space BEFORE INSERT ON public.schema_migrations
               FOR EACH ROW WHEN (NEW.version=4) EXECUTE FUNCTION pg_temp.no_ledger_space();""",
            "53100",
        ),
    ]:
        probe(owner, setup, error)
    assert routines(dsn, legacy=True) == before, "V004 probes changed installed holds"

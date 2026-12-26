"""#756.19. Identity retirement on the direct CLI's disposable preimages."""

import copy
import json
from pathlib import Path

from backup_support import sql
from mailbox_entitlement import V020, _psql, routine_definition

V006 = "V006__retire_legacy_identity_entries.sql"
PREDECESSOR = Path(__file__).with_name("v005_identity_predecessor.sql")
SENTINELS = Path(__file__).with_name("v005_identity_sentinels.sql")
SCIM = (
    "public.scim_upsert_user("
    "text,text,text,text,text,text,text,text,text,boolean,boolean)"
)
OVERLAP = "public.identity_address_overlap_backfill()"
APPLY = "public.identity_source_scim_apply(bigint,bigint,uuid,text,jsonb)"
PROVISION = (
    "public.provision_account(text,text,text,text,boolean,boolean,text,text,text,"
    "text,text,bigint,bigint,uuid,bigint,text,text,text,text[],boolean,bigint,"
    "timestamp with time zone,boolean,bigint)"
)
RESOLVE = "public.resolve_identity(text)"
CURRENT = (APPLY, PROVISION, RESOLVE)
RETIRED = (SCIM, OVERLAP)


def routines(dsn, *, legacy=False, installed=True, applied=False):
    """Pin complete pg_proc rows, expanded grants and the one known reference."""
    values = ", ".join(f"('{sig}')" for sig in CURRENT + RETIRED)
    catalog = json.loads(
        sql(
            dsn,
            rf"""WITH family(signature) AS (VALUES {values})
            SELECT json_build_object(
              'roles',(SELECT json_object_agg(rolname,oid::bigint) FROM pg_roles
                       WHERE rolname IN ('setjoin_owner','setjoin_worker','setjoin_app')),
              'callers',(SELECT array_agg(oid::bigint ORDER BY oid) FROM pg_proc
                          WHERE prosrc ~* '\m(scim_upsert_user|identity_address_overlap_backfill)\M'),
              'items',(SELECT json_agg(json_build_object(
                 'signature',f.signature,'exact',p.oid=to_regprocedure(f.signature),
                 'routine',p,'owner',pg_get_userbyid(p.proowner),
                 'defaults',pg_get_expr(p.proargdefaults,0),
                 'acl',(SELECT json_agg(json_build_array(a.grantee::bigint,a.grantor::bigint,
                               a.privilege_type,a.is_grantable) ORDER BY a.grantee)
                        FROM aclexplode(p.proacl) a)))
              FROM family f JOIN pg_proc p
              ON p.proname=split_part(split_part(f.signature,'.',2),'(',1)))""",
        )
    )
    expected = set(CURRENT)
    if not applied:
        expected.update(RETIRED if legacy else (OVERLAP,))
    items = catalog["items"]
    assert len(items) == len(expected), "unexpected V006 overload or shadow schema"
    found = {item["signature"]: item for item in items}
    assert set(found) == expected
    assert catalog["callers"] == [int(found[PROVISION]["routine"]["oid"])]
    assert found[PROVISION]["routine"]["pronargdefaults"] == 23
    roles = catalog["roles"]
    assert set(roles) == {"setjoin_owner", "setjoin_worker", "setjoin_app"}
    for signature, item in found.items():
        worker = signature in (APPLY, RESOLVE, OVERLAP)
        assert item["exact"] and item["routine"]["prosecdef"] == worker
        if installed or worker:
            owner = "setjoin_worker" if worker else "setjoin_owner"
            assert item["owner"] == owner
            assert item["acl"] == [
                [grantee, roles[owner], "EXECUTE", False]
                for grantee in sorted(roles.values())
            ]
    return found


def _state(dsn):
    """Inspect quarantine evidence as the fixture administrator, never via RLS."""
    return json.loads(
        sql(
            dsn,
            """SELECT json_build_object(
              'source',(SELECT json_build_array(id,generation,state,capabilities)
                        FROM public.identity_sources
                        WHERE source_key='legacy:scim' AND kind='scim'),
              'triggers',(SELECT json_agg(json_build_array(t.oid,t.tgenabled,
                            pg_get_triggerdef(t.oid),p) ORDER BY t.tgname)
                          FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
                          WHERE (t.tgrelid,t.tgname) IN (
                            ('public.users'::regclass,'trg_identity_address_admission_users'),
                            ('public.aliases'::regclass,'trg_identity_address_admission_aliases'),
                            ('public.mailboxes'::regclass,'trg_identity_address_admission_mailboxes'))),
              'ledger_table',(SELECT json_build_array(c.oid,pg_get_userbyid(c.relowner),
                              c.relrowsecurity,c.relforcerowsecurity,c.relacl,
                              (SELECT count(*) FROM pg_policy WHERE polrelid=c.oid))
                              FROM pg_class c WHERE c.oid='public.identity_address_quarantine'::regclass),
              'helpers',(SELECT json_agg(p ORDER BY p.oid) FROM pg_proc p
                         WHERE p.oid IN ('public.identity_address_claims(text)'::regprocedure,
                                         'public.identity_address_claim_count(text)'::regprocedure,
                                         'public.identity_address_quarantined(text)'::regprocedure)),
              'accounts',(SELECT json_agg(json_build_array(u.id,u.email,u.enabled,
                          u.ad_upn,m.id,m.is_primary) ORDER BY u.id)
                          FROM public.users u JOIN public.mailboxes m ON m.user_id=u.id
                          WHERE u.domain_id=70600 AND u.id IN (70601,70602)),
              'quarantine',(SELECT json_agg(q ORDER BY address)
                            FROM public.identity_address_quarantine q
                            WHERE address IN ('single@v006.invalid','held@v006.invalid')),
              'claims',(SELECT json_agg(json_build_array(a,
                         (SELECT array_agg(user_id ORDER BY user_id)
                          FROM public.identity_address_claims(a)),
                         public.identity_address_quarantined(a),
                         (SELECT array_agg(user_id ORDER BY user_id)
                          FROM public.resolve_identity(a))) ORDER BY a)
                       FROM (VALUES ('single@v006.invalid'),('held@v006.invalid')) AS addresses(a)),
              'audit',(SELECT count(*) FROM public.admin_audit_log
                       WHERE user_id IN (70601,70602)),
              'notifications',(SELECT count(*) FROM public.notify_intents),
              'outbound',(SELECT count(*) FROM public.outbound_queue))""",
        )
    )


def seed(dsn, *, legacy):
    """After adapters.seed, run historical behavior only on the V005 predecessor."""
    script = SENTINELS.read_text(encoding="utf-8")
    if legacy and sql(dsn, "SELECT max(version) FROM public.schema_migrations") == "5":
        before = _state(dsn)
        assert before["accounts"] is None and before["quarantine"] is None
        result = _psql(dsn, "\\set historical on\n" + script, timeout=12)
        assert result.returncode == 0, result.stderr
        assert _state(dsn) == before, "V005 historical controls escaped rollback"
    result = _psql(dsn, "\\set historical off\n" + script, timeout=12)
    assert result.returncode == 0, result.stderr


def snapshot(dsn, *, legacy, applied=False):
    data = _state(dsn)
    assert data["source"][2] == "active"
    assert data["source"][3]["provision_lifecycle"] is True
    assert len(data["helpers"]) == len(data["triggers"]) == 3
    assert all(row[1] == "O" for row in data["triggers"])
    table = data["ledger_table"]
    assert table[1:4] == ["setjoin_owner", True, True] and table[5] == 0
    assert data["accounts"] == [
        [70601, "single@v006.invalid", True, None, 70611, True],
        [70602, "held@v006.invalid", True, None, 70612, True],
    ]
    (held,) = data["quarantine"]
    assert held["address"] == "held@v006.invalid"
    assert held["owners"] == [70601, 70602] and held["reason"] == "cross_person_overlap"
    assert data["claims"] == [
        ["held@v006.invalid", [70602], True, None],
        ["single@v006.invalid", [70601], False, [70601]],
    ]
    assert data["outbound"] == 0
    ledger = sql(
        dsn,
        "SELECT json_agg(m ORDER BY version) FROM public.schema_migrations m",
    )
    return {
        "routines": routines(dsn, legacy=legacy, applied=applied),
        "ledger": json.loads(ledger),
        "data": data,
    }


def retiring_oids(before):
    items = before["routines"]
    targets = RETIRED if SCIM in items else (OVERLAP,)
    assert set(items) == set(CURRENT + targets)
    return [int(items[sig]["routine"]["oid"]) for sig in targets]


def _apply_v020_expectations(expected):
    """Only the known bodies and paths may change. Keep OIDs, ACLs and evidence."""
    old = PREDECESSOR.read_text(encoding="utf-8")
    new = V020.read_text(encoding="utf-8")
    helpers = {row["proname"]: row for row in expected["data"]["helpers"]}
    resolver = expected["routines"][RESOLVE]["routine"]
    for row in (resolver, helpers["identity_address_claims"], helpers["identity_address_claim_count"]):
        name = row["proname"]
        signature = rf"{name}\(\s*p_address\s+(?:TEXT|text)\s*\)"
        old_path = "pg_catalog, public"
        if name != "identity_address_claim_count":
            old_path += ", pg_temp"
        assert row["proconfig"] == [f"search_path={old_path}"], name
        assert row["prosrc"] == routine_definition(old, signature)["body"], name
        row["proconfig"] = ["search_path=pg_catalog, public"]
        row["prosrc"] = routine_definition(new, signature)["body"]


def verify_step(dsn, before, added_versions):
    legacy = SCIM in before["routines"]
    # Rolling back a later migration cannot restore routines retired in V006.
    already_retired = any(row["version"] == 6 for row in before["ledger"])
    after = snapshot(dsn, legacy=legacy, applied=already_retired or 6 in added_versions)
    expected = copy.deepcopy(before)
    if 6 in added_versions:
        expected["routines"] = {sig: expected["routines"][sig] for sig in CURRENT}
    if 20 in added_versions:
        _apply_v020_expectations(expected)
    assert after["data"] == expected["data"], "unexpected identity evidence change"
    assert after["routines"] == expected["routines"], "unexpected identity routine change"
    start = len(before["ledger"])
    assert after["ledger"][:start] == before["ledger"]
    assert [row["version"] for row in after["ledger"][start:]] == added_versions


def probe(dsn, setup="", failure=None, *, fresh=False):
    """Run a single migration with transaction-local drift, then discard it."""
    migration = Path(__file__).resolve().parents[4] / "sql/dbschema" / V006
    survivors = ", ".join(f"to_regprocedure('{sig}')::oid" for sig in CURRENT)
    result = _psql(
        dsn,
        f"""BEGIN;
SET LOCAL lock_timeout = '7s';
SET LOCAL search_path = '';
{setup}
SELECT current_setting('search_path') AS saved_path,
       current_setting('lock_timeout') AS saved_timeout,
       array_remove(ARRAY[{survivors}], NULL)::text AS saved_oids
\\gset
{migration.read_text(encoding="utf-8")}
SELECT current_setting('search_path') = :'saved_path',
       current_setting('lock_timeout') = :'saved_timeout',
       to_regprocedure('{SCIM}') IS NULL AND to_regprocedure('{OVERLAP}') IS NULL,
       array_remove(ARRAY[{survivors}], NULL)::text = :'saved_oids',
       cardinality(:'saved_oids'::oid[]),
       array_agg(version ORDER BY version) FROM public.schema_migrations;
ROLLBACK;
""",
        timeout=12,
    )
    if failure is not None:
        assert result.returncode == 3, result.stderr
        assert failure in result.stderr, f"expected {failure}, got {result.stderr}"
        return
    assert result.returncode == 0, result.stderr
    count = 0 if fresh else len(CURRENT)
    assert result.stdout.strip() == f"t|t|t|t|{count}|{{1,2,3,4,5,6}}", result.stdout


def bootstrap(dsn):
    """V001 already owns a worker definer, regardless of the bootstrap login."""
    probe(dsn, fresh=True)
    probe(dsn, f"DROP FUNCTION {OVERLAP};", "V006 family")
    probe(dsn, f"ALTER FUNCTION {OVERLAP} SECURITY INVOKER;", "V006 routine")
    probe(dsn, f"GRANT EXECUTE ON FUNCTION {OVERLAP} TO PUBLIC;", "V006 routine")
    probe(
        dsn,
        """INSERT INTO public.users(id,username,domain_id,email,display_name,enabled)
           SELECT 70601,'v006',id,'v006@guest.invalid','fixture',false
           FROM public.domains WHERE name='guest.invalid';""",
        "V006 populated bootstrap",
    )


def concurrent_read(owner):
    """A genuine positive and denial use the current resolver under ledger lock."""
    result = _psql(
        owner,
        """BEGIN READ ONLY;
SET LOCAL statement_timeout = '2s';
SET LOCAL lock_timeout = '500ms';
SELECT (SELECT user_id FROM public.resolve_identity('single@v006.invalid')),
       public.identity_address_quarantined('held@v006.invalid'),
       (SELECT count(*) FROM public.resolve_identity('held@v006.invalid'));
ROLLBACK;
""",
        timeout=5,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "70601|t|0", result.stdout


def installed(dsn, owner):
    """Require the real installed identities and exact standard preimages."""
    before = snapshot(dsn, legacy=True)
    probe(owner)
    probe(owner, f"DROP FUNCTION {OVERLAP};")
    probe(owner, f"DROP FUNCTION {SCIM}; DROP FUNCTION {OVERLAP};")
    probe(dsn, failure="V006 installed owner")
    probe(dsn, "SET LOCAL ROLE setjoin_owner;", "V006 direct login")
    prefix = "V006 requires the standard V005 prefix"
    for signature in CURRENT:
        rename = f"ALTER FUNCTION {signature} RENAME TO hidden_writer;"
        probe(owner, rename, "V006 family")
    for setup, error in [
        ("DELETE FROM public.schema_migrations WHERE version=3;", prefix),
        ("COMMENT ON TABLE public.schema_migrations IS NULL;", prefix),
        (
            """GRANT CREATE ON SCHEMA public TO setjoin_worker;
               ALTER TABLE public.schema_migrations OWNER TO setjoin_worker;""",
            "V006 ledger owner",
        ),
        (
            """CREATE FUNCTION public.scim_upsert_user(int)
               RETURNS int LANGUAGE sql AS 'SELECT 1';""",
            "V006 family",
        ),
        (
            f"""DROP FUNCTION {OVERLAP};
               CREATE SCHEMA other;
               CREATE FUNCTION other.identity_address_overlap_backfill()
               RETURNS int LANGUAGE sql AS 'SELECT 0';""",
            "V006 family",
        ),
        (
            """CREATE SCHEMA other;
               CREATE FUNCTION other.resolve_identity(text)
               RETURNS int LANGUAGE sql AS 'SELECT 0';""",
            "V006 family",
        ),
        (
            f"""DO $control$ BEGIN
                 EXECUTE replace(pg_get_functiondef('{SCIM}'::regprocedure),
                     'RETURN v_user_id;', 'RETURN NULL;');
               END $control$;""",
            "V006 routine",
        ),
        (
            f"""DO $control$ BEGIN
                 EXECUTE replace(pg_get_functiondef('{PROVISION}'::regprocedure),
                     'p_create_only boolean DEFAULT false', 'p_create_only boolean DEFAULT true');
               END $control$;""",
            "V006 routine",
        ),
        (
            f"""DO $control$ BEGIN
                 EXECUTE replace(pg_get_functiondef('{PROVISION}'::regprocedure),
                     'scim_upsert_user is a thin caller', 'custom copy of scim_upsert_user');
               END $control$;""",
            "V006 routine",
        ),
        (
            f"""DROP FUNCTION {OVERLAP};
               CREATE FUNCTION public.identity_address_overlap_backfill()
                 RETURNS TABLE(wrong_name text, owner_ids bigint[], action text)
                 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog, public
                 AS $$BEGIN RETURN; END;$$;""",
            "V006 routine",
        ),
        (f"ALTER FUNCTION {SCIM} SECURITY DEFINER;", "V006 routine"),
        (f"ALTER FUNCTION {OVERLAP} OWNER TO setjoin_owner;", "V006 routine"),
        (f"ALTER FUNCTION {APPLY} SECURITY INVOKER;", "V006 routine"),
        (f"ALTER FUNCTION {RESOLVE} RESET ALL;", "V006 routine"),
        (f"ALTER FUNCTION {SCIM} SET search_path TO public;", "V006 routine"),
        (f"ALTER FUNCTION {OVERLAP} STABLE;", "V006 routine"),
        (f"GRANT EXECUTE ON FUNCTION {SCIM} TO PUBLIC;", "V006 routine"),
        (f"REVOKE EXECUTE ON FUNCTION {OVERLAP} FROM setjoin_app;", "V006 routine"),
        (
            f"REVOKE EXECUTE ON FUNCTION {PROVISION} FROM setjoin_worker;",
            "V006 routine",
        ),
        (
            f"GRANT EXECUTE ON FUNCTION {SCIM} TO setjoin_app WITH GRANT OPTION;",
            "V006 routine",
        ),
        (
            f"""CREATE EXTENSION hstore WITH SCHEMA public;
               ALTER EXTENSION hstore ADD FUNCTION {SCIM};""",
            "V006 routine",
        ),
        (
            """CREATE SCHEMA other;
               CREATE FUNCTION other.legacy_report() RETURNS void LANGUAGE plpgsql
               AS $$BEGIN PERFORM public.identity_address_overlap_backfill(); END;$$;""",
            "V006 stored caller",
        ),
        (
            f"""DROP FUNCTION {SCIM};
               CREATE FUNCTION public.unresolved_scim() RETURNS int LANGUAGE sql
               AS $$ /* scim_upsert_user */ SELECT 1 $$;""",
            "V006 stored caller",
        ),
        (
            f"""DO $control$ BEGIN
                 EXECUTE replace(pg_get_functiondef('{PROVISION}'::regprocedure),
                     'public.provision_account(', 'public.copied_provision(');
               END $control$;""",
            "V006 stored caller",
        ),
        (
            """CREATE VIEW public.dependent_report AS
               SELECT * FROM public.identity_address_overlap_backfill();""",
            "2BP01",
        ),
        (
            """CREATE FUNCTION pg_temp.no_space() RETURNS trigger LANGUAGE plpgsql
               AS $$BEGIN RAISE EXCEPTION 'ledger full' USING ERRCODE='53100'; END;$$;
               CREATE TRIGGER no_space BEFORE INSERT ON public.schema_migrations
               FOR EACH ROW WHEN (NEW.version=6) EXECUTE FUNCTION pg_temp.no_space();""",
            "53100",
        ),
    ]:
        probe(owner, setup, error)
    verify_step(dsn, before, [])

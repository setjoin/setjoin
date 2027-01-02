"""#756.19. V005 checks on the real CLI's guarded disposable predecessors."""

import json
from pathlib import Path

from backup_support import sql
from mailbox_entitlement import _psql

V005 = "V005__retire_legacy_adapters.sql"
PREDECESSOR = Path(__file__).with_name("v004_retired_adapters.sql")
SENTINELS = Path(__file__).with_name("v004_adapter_sentinels.sql")
CHECKPOINT = "public.migration_checkpoint_commit(bigint,text,text,jsonb,bigint,bigint)"
OPT_IN = "public.offline_device_opt_in(bigint,bigint,boolean,integer)"
BACKFILL = "public.backfill_scheduled_actions()"
CHECKPOINT_V2 = (
    "public.migration_checkpoint_commit_v2(bigint,text,text,text,jsonb,bigint,bigint)"
)
PREFERENCES = (
    "public.offline_device_set_preferences("
    "bigint,bigint,boolean,integer,boolean,text,text)"
)
RETIRED = (CHECKPOINT, OPT_IN, BACKFILL)
CURRENT = (CHECKPOINT_V2, PREFERENCES)


def routines(dsn, *, legacy=False, installed=True, applied=False):
    """Snapshot every family member, including the exact body, OID and raw ACL."""
    signatures = ", ".join(f"('{sig}')" for sig in RETIRED + CURRENT)
    document = json.loads(
        sql(
            dsn,
            f"""WITH family(signature) AS (VALUES {signatures})
            SELECT json_build_object(
              'roles', (SELECT json_object_agg(rolname,oid::bigint) FROM pg_roles
                         WHERE rolname IN ('setjoin_owner','setjoin_app','setjoin_worker')),
              'items', (SELECT json_agg(json_build_object(
                  'signature',f.signature, 'exact',p.oid=to_regprocedure(f.signature),
                  'routine',p, 'owner',pg_get_userbyid(p.proowner),
                  'rights',(SELECT json_agg(json_build_array(a.grantee::bigint,
                             a.grantor::bigint,a.privilege_type,a.is_grantable)
                             ORDER BY a.grantee) FROM aclexplode(p.proacl) a)))
                FROM pg_proc p JOIN family f
                  ON p.proname=split_part(split_part(f.signature,'.',2),'(',1)))""",
        )
    )
    expected = set(CURRENT)
    if not applied:
        expected.update(RETIRED if legacy else (BACKFILL,))
    items = document["items"]
    assert len(items) == len(expected), "unexpected V005 overload or shadow schema"
    found = {item["signature"]: item for item in items}
    assert set(found) == expected
    for signature, item in found.items():
        worker = signature in (CHECKPOINT, CHECKPOINT_V2)
        assert item["exact"] and item["routine"]["prosecdef"] == worker
        if installed:
            roles = document["roles"]
            assert set(roles) == {"setjoin_owner", "setjoin_app", "setjoin_worker"}
            name = "setjoin_worker" if worker else "setjoin_owner"
            assert item["owner"] == name
            assert item["rights"] == [
                [grantee, roles[name], "EXECUTE", False]
                for grantee in sorted(roles.values())
            ]
    return found


def seed(dsn, *, legacy):
    """Run old behavior in its own rolled-back session, then commit inert data."""
    script = SENTINELS.read_text(encoding="utf-8")
    passes = (True, False) if legacy else (False,)
    for historical in passes:
        result = _psql(
            dsn,
            f"\\set legacy {'on' if historical else 'off'}\n{script}",
            timeout=12,
        )
        assert result.returncode == 0, result.stderr
        if historical:
            assert (
                sql(
                    dsn,
                    """SELECT NOT EXISTS (SELECT FROM public.users)
                       AND NOT EXISTS (SELECT FROM public.message_tags)
                       AND NOT EXISTS (SELECT FROM public.scheduled_actions)
                       AND NOT EXISTS (SELECT FROM public.outbound_queue)""",
                )
                == "t"
            ), "historical checks escaped rollback"


def snapshot(dsn, *, legacy, applied=False):
    """Only fixture mailboxes exist. Include queue, audit and notice side effects."""
    data = json.loads(
        sql(
            dsn,
            """SELECT json_build_object(
              'ledger',(SELECT json_agg(m ORDER BY version) FROM public.schema_migrations m),
              'mailboxes',(SELECT json_agg(m ORDER BY id) FROM public.mailboxes m
                           WHERE id IN (70511,70512) AND user_id IN (70501,70502)),
              'devices',(SELECT json_agg(d ORDER BY id) FROM public.user_devices d
                         WHERE user_id IN (70501,70502)),
              'jobs',(SELECT json_agg(j ORDER BY id) FROM public.migration_jobs j
                      WHERE user_id IN (70501,70502)),
              'sources',(SELECT json_agg(s ORDER BY job_id) FROM public.migration_source_instances s
                         WHERE job_id=70551),
              'checkpoints',(SELECT json_agg(c ORDER BY scope_key,cursor_kind)
                             FROM public.migration_checkpoints c WHERE job_id=70551),
              'messages',(SELECT json_agg(m ORDER BY id,received_at) FROM public.messages m
                          WHERE mailbox_id IN (70511,70512)),
              'tags',(SELECT json_agg(t ORDER BY id) FROM public.tags t
                      WHERE mailbox_id IN (70511,70512)),
              'links',(SELECT json_agg(mt ORDER BY mt.message_id,mt.received_at,mt.tag_id)
                       FROM public.message_tags mt JOIN public.tags t ON t.id=mt.tag_id
                       WHERE t.mailbox_id IN (70511,70512)),
              'timers',(SELECT json_agg(a ORDER BY id) FROM public.scheduled_actions a
                        WHERE mailbox_id IN (70511,70512)),
              'work',(SELECT json_agg(w ORDER BY id) FROM public.work_items w),
              'outbox',(SELECT count(*) FROM public.outbound_queue),
              'audit',(SELECT json_agg(a ORDER BY id) FROM public.admin_audit_log a
                       WHERE user_id IN (70501,70502)),
              'mailbox_audit',(SELECT json_agg(a ORDER BY id,occurred_at)
                               FROM public.mailbox_audit_log a WHERE mailbox_id IN (70511,70512)),
              'user_audit',(SELECT json_agg(a ORDER BY id,occurred_at)
                            FROM public.audit_log a WHERE user_id IN (70501,70502)),
              'notifications',(SELECT json_agg(n ORDER BY id) FROM public.notify_intents n),
              'index',(SELECT json_agg(s ORDER BY seq) FROM public.search_index_outbox s
                       WHERE scope_id IN (70511,70512)))""",
        )
    )
    assert len(data["mailboxes"]) == len(data["links"]) == 2
    assert len(data["messages"]) == 3
    assert len(data["jobs"]) == len(data["sources"]) == len(data["checkpoints"]) == 1
    assert len(data["devices"]) == len(data["timers"]) == 1
    timer = data["timers"][0]
    assert timer["action_kind"] == "snooze" and timer["mailbox_id"] == 70512
    assert timer["payload"]["message_id"] == 70533
    # Keep the database-generated identity in the full before/after snapshot.
    jobs = [job for job in data["work"] if job["kind"] == "fixture.v005"]
    assert len(jobs) == 1 and jobs[0]["id"] > 0
    assert jobs[0]["payload"] == {"fixture": True} and jobs[0]["status"] == "pending"
    assert data["outbox"] == 0
    return {
        "routines": routines(dsn, legacy=legacy, applied=applied),
        "ledger": data.pop("ledger"),
        "data": data,
    }


def retiring_oids(before):
    """The CLI's BEFORE INSERT fault must see every predecessor OID gone."""
    items = before["routines"]
    expected = RETIRED if CHECKPOINT in items else (BACKFILL,)
    assert set(items) == set(CURRENT + expected)
    return [int(items[key]["routine"]["oid"]) for key in expected]


# Forward-migration columns added with fixed defaults after V004/V005.
_FORWARD_COLUMNS = {
    "mailboxes": (
        (17, "delegated_sent_policy", "both"),
        (25, "message_copy_for_sent_as_enabled", True),
        (25, "message_copy_for_send_on_behalf_enabled", True),
    ),
    "messages": (
        (17, "sender_addr", None),
        (36, "imap_append_message_id", None),
        (37, "imap_internal_date", None),
        (37, "imap_internal_zone", None),
    ),
    "timers": ((17, "send_handed_off_at", None),),
}


def strip_forward_columns(data, before_ver, after_ver):
    if after_ver <= before_ver:
        return data
    normalized = {k: v for k, v in data.items()}
    for key, specs in _FORWARD_COLUMNS.items():
        rows = data.get(key)
        if not rows:
            continue
        cleaned = []
        for row in rows:
            copy = dict(row)
            for ver, col, default in specs:
                if before_ver < ver <= after_ver:
                    if col not in copy:
                        raise AssertionError(f"missing V{ver:03d} column {key}.{col}")
                    if copy.pop(col) != default:
                        raise AssertionError(
                            f"unexpected default for V{ver:03d} column {key}.{col}"
                        )
            cleaned.append(copy)
        normalized[key] = cleaned
    return normalized


def verify_step(dsn, before, applied):
    legacy = CHECKPOINT in before["routines"]
    after = snapshot(dsn, legacy=legacy, applied=applied)
    before_ver = max(row["version"] for row in before["ledger"])
    after_ver = max(row["version"] for row in after["ledger"])
    after_data = (
        strip_forward_columns(after["data"], before_ver, after_ver)
        if applied
        else after["data"]
    )
    assert after_data == before["data"], "schema command changed fixture data"
    expected = before["routines"]
    if applied:
        expected = {key: expected[key] for key in CURRENT}
        assert after["ledger"][: len(before["ledger"])] == before["ledger"]
        assert [row["version"] for row in after["ledger"][:5]] == [1, 2, 3, 4, 5]
        _current_denials(dsn)
    else:
        assert after["ledger"] == before["ledger"]
    assert after["routines"] == expected, "schema command changed retained routines"


def _current_denials(dsn):
    """Unlike its predecessor, the live API refuses both absent and foreign scopes."""
    result = _psql(
        dsn,
        """BEGIN;
SET LOCAL search_path = pg_catalog, public;
DO $denials$
DECLARE
    previous user_devices%ROWTYPE;
    mailbox bigint;
    audits bigint;
    notices bigint;
BEGIN
    SELECT * INTO STRICT previous FROM user_devices WHERE user_id=70501 AND id=70521;
    UPDATE audit_policy SET level='full' WHERE id=1;
    IF NOT FOUND THEN RAISE EXCEPTION 'missing fixture audit policy'; END IF;
    SELECT count(*) INTO audits FROM admin_audit_log WHERE user_id IN (70501,70502);
    SELECT count(*) INTO notices FROM notify_intents;
    FOREACH mailbox IN ARRAY ARRAY[-1,70512] LOOP
        BEGIN
            PERFORM offline_device_set_preferences(mailbox,70521,true,NULL,NULL,NULL,NULL);
            RAISE EXCEPTION 'unexpected preference change for %',mailbox;
        EXCEPTION WHEN SQLSTATE 'BZ100' THEN NULL;
        END;
    END LOOP;
    IF (SELECT d FROM user_devices d WHERE user_id=70501 AND id=70521)
           IS DISTINCT FROM previous
       OR (SELECT count(*) FROM admin_audit_log WHERE user_id IN (70501,70502)) <> audits
       OR (SELECT count(*) FROM notify_intents) <> notices
    THEN RAISE EXCEPTION 'refusal changed the device or emitted effects';
    END IF;
END
$denials$;
ROLLBACK;
""",
        timeout=5,
    )
    assert result.returncode == 0, result.stderr


def probe(dsn, setup="", failure=None, *, fresh=False):
    """Probe the real forward step under a hostile path and roll back all DDL."""
    migration = Path(__file__).resolve().parents[4] / "sql/dbschema" / V005
    result = _psql(
        dsn,
        f"""BEGIN;
SET LOCAL lock_timeout = '7s';
SET LOCAL search_path = '';
{setup}
SELECT current_setting('search_path') AS saved_path,
       current_setting('lock_timeout') AS saved_timeout,
       coalesce(to_regprocedure('{CHECKPOINT_V2}')::oid,0::oid) AS saved_checkpoint,
       coalesce(to_regprocedure('{PREFERENCES}')::oid,0::oid) AS saved_preferences
\\gset
{migration.read_text(encoding="utf-8")}
SELECT current_setting('search_path') = :'saved_path',
       current_setting('lock_timeout') = :'saved_timeout',
       to_regprocedure('{CHECKPOINT}') IS NULL AND to_regprocedure('{OPT_IN}') IS NULL
           AND to_regprocedure('{BACKFILL}') IS NULL,
       coalesce(to_regprocedure('{CHECKPOINT_V2}')::oid,0::oid) = :saved_checkpoint::oid
           AND coalesce(to_regprocedure('{PREFERENCES}')::oid,0::oid) = :saved_preferences::oid,
       :saved_checkpoint::oid <> 0::oid, :saved_preferences::oid <> 0::oid,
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
    survivors = "f|f" if fresh else "t|t"
    expected = f"t|t|t|t|{survivors}|{{1,2,3,4,5}}"
    assert result.stdout.strip() == expected, result.stdout


def bootstrap(dsn):
    """The baseline supplies the old timer even before any reducer replay."""
    probe(dsn, fresh=True)
    probe(dsn, f"DROP FUNCTION {BACKFILL};", "V005 family")
    probe(
        dsn,
        """INSERT INTO public.users(id,username,domain_id,email,display_name,enabled)
           SELECT 70501,'v005',id,'v005@guest.invalid','test',false
           FROM public.domains WHERE name='guest.invalid';""",
        "V005 populated bootstrap",
    )


def concurrent_read(owner):
    """The current policy reader stays available while another session locks DDL."""
    result = _psql(
        owner,
        """BEGIN READ ONLY;
SET LOCAL statement_timeout = '2s';
SET LOCAL lock_timeout = '500ms';
SET LOCAL search_path = pg_catalog, public;
SELECT policy->>'allowed',policy->>'maxOfflineDays'
  FROM (SELECT public.offline_effective_policy(-1,-1) AS policy) AS current_policy;
ROLLBACK;
""",
        timeout=5,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "false|0", result.stdout


def installed(dsn, owner):
    """An installed historical V004 must reject drift before retiring any OID."""
    before = snapshot(dsn, legacy=True)
    probe(owner)
    probe(owner, "\n".join(f"DROP FUNCTION {sig};" for sig in RETIRED))
    # The current checkpoint identifier must not match the old word.
    probe(
        owner,
        """CREATE FUNCTION public.current_checkpoint_caller() RETURNS void
           LANGUAGE plpgsql AS $$BEGIN
             PERFORM public.migration_checkpoint_commit_v2(
                 70551,'scope','legacy','imap_uid','{}',1,1);
           END;$$;""",
    )
    probe(dsn, failure="V005 installed owner")
    probe(dsn, "SET LOCAL ROLE setjoin_owner;", "V005 direct login")
    prefix_error = "V005 requires the standard V004 prefix"
    for setup, error in [
        ("DELETE FROM public.schema_migrations WHERE version=2;", prefix_error),
        ("COMMENT ON TABLE public.schema_migrations IS NULL;", prefix_error),
        (
            """GRANT CREATE ON SCHEMA public TO setjoin_worker;
               ALTER TABLE public.schema_migrations OWNER TO setjoin_worker;""",
            "V005 ledger owner",
        ),
        (f"DROP FUNCTION {CHECKPOINT_V2};", "V005 family"),
        (f"DROP FUNCTION {PREFERENCES};", "V005 family"),
        (
            "CREATE FUNCTION public.offline_device_opt_in(int) RETURNS int LANGUAGE sql AS 'SELECT 1';",
            "V005 family",
        ),
        (
            f"""DROP FUNCTION {BACKFILL};
               CREATE SCHEMA other;
               CREATE FUNCTION other.backfill_scheduled_actions() RETURNS integer
               LANGUAGE sql AS 'SELECT 0';""",
            "V005 family",
        ),
        (
            """CREATE SCHEMA other;
               CREATE FUNCTION other.migration_checkpoint_commit_v2(int) RETURNS int
               LANGUAGE sql AS 'SELECT 1';""",
            "V005 family",
        ),
        (
            """CREATE OR REPLACE FUNCTION public.backfill_scheduled_actions()
               RETURNS integer LANGUAGE plpgsql AS $$BEGIN RETURN 0; END;$$;""",
            "V005 routine",
        ),
        (
            f"""DO $$ BEGIN
                 EXECUTE replace(pg_get_functiondef('{OPT_IN}'::regprocedure),
                    'p_window_days integer)', 'p_window_days integer DEFAULT NULL)');
               END $$;""",
            "V005 routine",
        ),
        (
            f"""DO $$ DECLARE ddl text := pg_get_functiondef('{PREFERENCES}'::regprocedure);
               BEGIN
                 DROP FUNCTION {PREFERENCES};
                 EXECUTE replace(ddl,'p_device_id bigint','p_other_device_id bigint');
               END $$;
               REVOKE EXECUTE ON FUNCTION {PREFERENCES} FROM PUBLIC;
               GRANT EXECUTE ON FUNCTION {PREFERENCES} TO setjoin_app,setjoin_worker;""",
            "V005 routine",
        ),
        (f"ALTER FUNCTION {CHECKPOINT} SECURITY INVOKER;", "V005 routine"),
        (f"ALTER FUNCTION {PREFERENCES} SECURITY DEFINER;", "V005 routine"),
        (f"ALTER FUNCTION {CHECKPOINT_V2} RESET ALL;", "V005 routine"),
        (f"ALTER FUNCTION {OPT_IN} SET search_path TO public;", "V005 routine"),
        (f"ALTER FUNCTION {BACKFILL} STABLE;", "V005 routine"),
        (f"ALTER FUNCTION {CHECKPOINT} OWNER TO setjoin_owner;", "V005 routine"),
        (f"GRANT EXECUTE ON FUNCTION {PREFERENCES} TO PUBLIC;", "V005 routine"),
        (f"REVOKE EXECUTE ON FUNCTION {BACKFILL} FROM setjoin_app;", "V005 routine"),
        (f"REVOKE EXECUTE ON FUNCTION {OPT_IN} FROM setjoin_worker;", "V005 routine"),
        (
            f"GRANT EXECUTE ON FUNCTION {PREFERENCES} TO setjoin_app WITH GRANT OPTION;",
            "V005 routine",
        ),
        (
            f"""CREATE EXTENSION hstore WITH SCHEMA public;
               ALTER EXTENSION hstore ADD FUNCTION {PREFERENCES};""",
            "V005 routine",
        ),
        (
            """CREATE SCHEMA other;
               CREATE FUNCTION other.old_checkpoint_caller() RETURNS void LANGUAGE plpgsql
               AS $$BEGIN PERFORM public.migration_checkpoint_commit(
                   70551,'scope','imap_uid','{}',1,1); END;$$;""",
            "V005 stored caller",
        ),
        (
            f"""DROP FUNCTION {OPT_IN};
               CREATE FUNCTION public.unresolved_preference() RETURNS int LANGUAGE sql
               AS $$ /* offline_device_opt_in */ SELECT 1 $$;""",
            "V005 stored caller",
        ),
        (
            """CREATE VIEW public.dependent_timer AS
               SELECT public.backfill_scheduled_actions() AS scheduled;""",
            "2BP01",
        ),
        (
            """CREATE FUNCTION pg_temp.no_ledger_space() RETURNS trigger LANGUAGE plpgsql
               AS $$BEGIN RAISE EXCEPTION 'ledger full' USING ERRCODE='53100'; END;$$;
               CREATE TRIGGER no_space BEFORE INSERT ON public.schema_migrations
               FOR EACH ROW WHEN (NEW.version=5) EXECUTE FUNCTION pg_temp.no_ledger_space();""",
            "53100",
        ),
    ]:
        probe(owner, setup, error)
    verify_step(dsn, before, False)

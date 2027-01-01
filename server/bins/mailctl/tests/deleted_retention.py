"""#922. Compare the disposable V006 preimage and V007 CLI result without running a sweep."""

import hashlib
import json
from pathlib import Path

from backup_support import sql

V007 = "V007__deleted_message_retention.sql"
PREDECESSOR = Path(__file__).with_name("v006_deleted_items_predecessor.sql")
REDUCERS = Path(__file__).resolve().parents[4] / "sql" / "reducers"
SWEEP = "public.purge_deleted_messages()"
DAYS = "public.effective_deleted_purge_days(integer,jsonb,boolean)"
DUE = "public.deleted_message_purge_due(timestamptz,timestamptz,integer)"
# Body in ee3958ca2 before the scheduled-retention change.
OLD_BODY = "d704ada8a9cebe36fa206c92293ce19ac9b2a96b0415a5ac863db1f009e5ead4"
# Body installed by V007 before the V036 purge_deleted_messages() update.
V007_BODY = "2922ab011a2f1c7b47d099a2b87698b8c0b5f91edc000769a24326f3d0dbdcee"
V007_PATH = Path(__file__).resolve().parents[4] / "sql" / "dbschema" / V007


def replay_pre_v036():
    """Restore V007's purge_deleted_messages() on pre-V036 fixtures after reducer replay."""
    text = V007_PATH.read_text(encoding="utf-8")
    marker = "CREATE OR REPLACE FUNCTION public.purge_deleted_messages()"
    assert text.count(marker) == 1, "V007 missing purge_deleted_messages definition"
    start = text.index(marker)
    end = text.index("$$;", start) + 3
    stmt = text[start:end]
    body = stmt.split("AS $$", 1)[1].partition("$$;")[0]
    assert hashlib.sha256(body.encode()).hexdigest() == V007_BODY, "V007 body mismatch"
    return stmt


def source_digest(signature, *, version=37):
    """Compare against the fresh-install reducers independently of migration SQL."""
    if signature == SWEEP and version < 36:
        return V007_BODY
    name = signature.split("(", 1)[0]
    stem = "jmap_email" if signature == SWEEP else name.split(".")[1]
    text = (REDUCERS / (stem + ".sql")).read_text(encoding="utf-8")
    marker = "CREATE OR REPLACE FUNCTION " + name + "("
    assert text.count(marker) == 1
    body, _, _ = text.split(marker)[1].split("AS $$", 1)[1].partition("$$;")
    return hashlib.sha256(body.encode()).hexdigest()


def seed(dsn):
    """The existing V006 identity sentinel owns this isolated mailbox."""
    sql(
        dsn,
        """DO $seed$
        BEGIN
            IF current_database() !~ '^(gofree_[a-zA-Z0-9_]+|[a-zA-Z0-9_]+_test)$'
               OR current_user IN ('setjoin_app','setjoin_worker','setjoin_owner')
               OR row_security_active('public.messages'::regclass)
               OR (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
                  IS DISTINCT FROM ARRAY[1,2,3,4,5,6]
               OR NOT EXISTS (SELECT FROM public.domains WHERE id=70600 AND name='v006.invalid') THEN
                RAISE EXCEPTION 'expected the synthetic V006 identity fixture';
            END IF;
            UPDATE public.mailboxes SET deleted_purge_days=0
              WHERE id=70611 AND user_id=70601 AND domain_id=70600;
            IF NOT FOUND THEN RAISE EXCEPTION 'missing test mailbox'; END IF;
            INSERT INTO public.messages(id,mailbox_id,folder_id,message_id,subject,from_addr,
                                        thread_id,raw_ref,received_at,is_deleted,deleted_at)
            SELECT 70731,mailbox_id,id,'retention-70731','V007 sentinel','sender@v007.invalid',
                   'test-v007','v007-synthetic-raw','2026-06-03 12:00:00+00',true,'2026-06-04 12:00:00+00'
            FROM public.folders WHERE mailbox_id=70611 AND role='inbox';
            IF NOT FOUND THEN RAISE EXCEPTION 'missing test inbox'; END IF;
        END;
        $seed$;""",
    )


def snapshot(dsn, *, legacy, version=37):
    """Preserve exact identity and grants across rollback, retries and reprovisioning."""
    state = json.loads(
        sql(
            dsn,
            f"""WITH family(signature) AS (VALUES ('{SWEEP}'), ('{DAYS}'), ('{DUE}'))
            SELECT json_build_object(
                'functions', (SELECT json_agg(json_build_object(
                    'signature', f.signature, 'exact', p.oid=to_regprocedure(f.signature),
                    'oid', p.oid::bigint, 'owner', pg_get_userbyid(p.proowner),
                    'digest', encode(sha256(convert_to(p.prosrc, 'UTF8')), 'hex'),
                    'invoker', NOT p.prosecdef, 'kind', p.prokind,
                    'language', l.lanname, 'volatile', p.provolatile,
                    'result', p.prorettype::regtype::text, 'settings', p.proconfig,
                    'app', has_function_privilege('setjoin_app',p.oid,'EXECUTE'),
                    'worker', has_function_privilege('setjoin_worker',p.oid,'EXECUTE'),
                    'acl', (SELECT json_agg(json_build_array(pg_get_userbyid(a.grantee),
                              pg_get_userbyid(a.grantor),a.privilege_type,a.is_grantable))
                            FROM aclexplode(p.proacl) a)))
                  FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
                  JOIN family f ON p.proname=split_part(split_part(f.signature,'.',2),'(',1)),
                'data', json_build_object(
                    'global', (SELECT to_jsonb(c) FROM public.system_config c
                               WHERE key='deleted_items_purge_days'),
                    'override', (SELECT deleted_purge_days FROM public.mailboxes
                                 WHERE id=70611 AND user_id=70601),
                    'mail', (SELECT to_jsonb(m) FROM public.messages m
                             WHERE m.mailbox_id=70611 AND m.id=70731),
                    'orphans', (SELECT count(*) FROM public.orphaned_message_blobs
                                WHERE raw_ref='v007-synthetic-raw')))""",
        )
    )
    assert state["data"]["global"]["value"] == 30
    assert state["data"]["override"] == 0
    assert state["data"]["mail"]["is_deleted"] is True
    assert state["data"]["orphans"] == 0
    contracts = {SWEEP: ("plpgsql", "v", "integer")}
    if not legacy:
        contracts[DAYS] = ("plpgsql", "i", "integer")
        contracts[DUE] = ("sql", "s", "boolean")
    items = state["functions"]
    assert len(items) == len(contracts), "unexpected V007 overload or shadow schema"
    found = {row["signature"]: row for row in items}
    assert set(found) == set(contracts)
    for signature, row in found.items():
        assert row["exact"] and row["kind"] == "f" and row["invoker"]
        assert row["owner"] == "setjoin_owner"
        assert (row["language"], row["volatile"], row["result"]) == contracts[signature]
        assert row["digest"] == (
            OLD_BODY if legacy else source_digest(signature, version=version)
        )
        app = legacy or signature == DAYS
        assert row["worker"] is True and row["app"] is app
        roles = ["setjoin_owner", "setjoin_worker"]
        if app:
            roles.append("setjoin_app")
        row["acl"].sort()
        assert row["acl"] == [
            [role, "setjoin_owner", "EXECUTE", False] for role in sorted(roles)
        ]
    return {"functions": found, "data": state["data"]}


def before_ledger(oid):
    """Fail the ledger write only after the real definitions and grants are installed."""
    assert type(oid) is int and 0 < oid < 2**32
    return f"""IF to_regprocedure('{SWEEP}')::oid IS DISTINCT FROM {oid}::oid
       OR (SELECT encode(sha256(convert_to(prosrc, 'UTF8')), 'hex') FROM pg_proc
           WHERE oid={oid}::oid) IS DISTINCT FROM '{V007_BODY}'
       OR to_regprocedure('{DAYS}') IS NULL OR to_regprocedure('{DUE}') IS NULL
       OR has_function_privilege('setjoin_app','{SWEEP}','EXECUTE')
       OR has_function_privilege('setjoin_app','{DUE}','EXECUTE')
       OR NOT has_function_privilege('setjoin_app','{DAYS}','EXECUTE')
       OR NOT has_function_privilege('setjoin_worker','{SWEEP}','EXECUTE')
       OR NOT has_function_privilege('setjoin_worker','{DUE}','EXECUTE')
       OR NOT has_function_privilege('setjoin_worker','{DAYS}','EXECUTE') THEN
        RAISE EXCEPTION 'V007 ledger insert preceded routine or grant delivery';
    END IF;"""


def verify_step(dsn, before, *, legacy, applied, start=6, latest=37):
    after = snapshot(
        dsn, legacy=legacy and not applied, version=latest if applied else start
    )
    after_data = dict(after["data"])
    if applied:
        mail_row = dict(after_data["mail"])
        for ver, col, default in (
            (17, "sender_addr", None),
            (36, "imap_append_message_id", None),
            (37, "imap_internal_date", None),
            (37, "imap_internal_zone", None),
        ):
            if start < ver <= latest:
                if col not in mail_row:
                    raise AssertionError(f"missing V{ver:03d} column messages.{col}")
                if mail_row.pop(col) != default:
                    raise AssertionError(
                        f"unexpected default for V{ver:03d} column messages.{col}"
                    )
        after_data["mail"] = mail_row
    assert after_data == before["data"], "V007 changed retention settings or mail"
    assert after["functions"][SWEEP]["oid"] == before["functions"][SWEEP]["oid"]
    if not applied or (not legacy and latest < 36):
        assert after == before, "V007 rollback or replay changed the predecessor"

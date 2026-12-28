"""Rehearse the populated V035 -> V036 upgrade with the V036 mailctl binary.

Run v036_upgrade.py <mailctl> serially on the disposable direct_db fixture.
Set REDUCERS_ROOT to the pinned V035 checkout (88bc6c9f), TEST_DB_DSN to
the fixture administrator, and DB_APP_DSN and DB_WORKER_DSN to the same
database. The usual TEST_OWNER_DSN / dormant owner rules apply.
"""

import fcntl
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from backup_support import clean_dsn, exclusive_database, preserve_database, sql
from direct_checks import CATALOG
from schema_preimage import (
    advisory_lock,
    check_catalog,
    load_owned_catalog,
    migration_owner,
    owner_refusals,
)

COPY = "public.imap_batch_copy(bigint,bigint,bigint,bigint[],timestamptz[],bigint[])"
RESERVE = "public.smtp_submission_reserve(bigint,bigint,text,text,jsonb,text)"

# Distinct MIME keys ensure no queue, message or attachment can mask a missing
# approval root. Keep the protected run separate from the unfenced COPY probe.
SEED = """
INSERT INTO public.domains (id,name,is_local) VALUES (73600,'v036.invalid',true);
INSERT INTO public.users (id,username,domain_id,email,display_name,enabled) VALUES
    (73601,'sender',73600,'sender@v036.invalid','Sender',true),
    (73602,'holder',73600,'holder@v036.invalid','Holder',true);
INSERT INTO public.mailboxes (id,user_id,domain_id,email,display_name,type,is_primary)
SELECT id+10,id,domain_id,email,display_name,'personal',true FROM public.users
WHERE domain_id=73600 AND id IN (73601,73602);

INSERT INTO public.outbound_queue_hot
    (mailbox_id,message_id,from_addr,rcpt_addrs,raw_ref,dedup_key)
VALUES (73611,'v036-hot','sender@v036.invalid',ARRAY['to@outside.invalid'],
        'blobs/'||repeat('a',64),'v036-hot');
INSERT INTO public.outbound_queue
    (mailbox_id,message_id,from_addr,rcpt_addrs,raw_ref,dedup_key)
VALUES (73611,'v036-cold','sender@v036.invalid',ARRAY['to@outside.invalid'],
        'blobs/'||repeat('b',64),'v036-cold');

INSERT INTO public.blobs (sha256,minio_ref,size_bytes)
SELECT repeat(k,64),'blobs/'||repeat(k,64),10 FROM unnest(ARRAY['c','d','e','f']) k;
INSERT INTO public.approval_requests
    (consumer_type,requester_user_id,subject,payload,status,approver_kind,
     approver_ref,expires_at,domain_id)
SELECT 'mail.external_send',73601,'V036 '||s,jsonb_build_object('p_raw_ref',repeat(k,64)),
       s,'user',73602,now()+interval '1 day',73600
FROM (VALUES ('pending','c'),('approved','d'),('denied','e')) AS a(s,k);

INSERT INTO public.tags (mailbox_id,name) VALUES (73611,'Copy target');
INSERT INTO public.messages
    (mailbox_id,folder_id,imap_uid,message_id,from_addr,thread_id,raw_ref,
     size_bytes,has_attachments)
VALUES (73611,public.get_tag_id('Inbox',73611),7,'v036-source','from@outside.invalid',
        'v036-thread','v036-source-mime',10,true);
INSERT INTO public.message_tags (message_id,received_at,tag_id,is_primary,imap_uid)
SELECT id,received_at,folder_id,true,imap_uid FROM public.messages
WHERE mailbox_id=73611 AND message_id='v036-source';
INSERT INTO public.message_attachments
    (message_id,received_at,blob_sha256,filename,content_type,size_bytes)
SELECT id,received_at,repeat('f',64),'sample.txt','text/plain',10 FROM public.messages
WHERE mailbox_id=73611 AND message_id='v036-source';

INSERT INTO public.migration_jobs (user_id,target_mailbox_id,source_type,status)
VALUES (73602,73612,'ews','completed');
INSERT INTO public.ews_cutover_heads
    (run_id,tenant_id,mailbox_id,holder_id,fence_epoch,authority_epoch,version_sha256)
SELECT id,73600,target_mailbox_id,user_id,1,1,decode(repeat('01',32),'hex')
FROM public.migration_jobs WHERE user_id=73602 AND target_mailbox_id=73612;
WITH binding AS (
    SELECT run_id,jsonb_build_object('run_id',run_id,'tenant_id',tenant_id,
           'mailbox_id',mailbox_id,'holder_id',holder_id) AS scope
    FROM public.ews_cutover_heads WHERE mailbox_id=73612 AND holder_id=73602
)
UPDATE public.migration_jobs j SET progress=jsonb_build_object('ewsFenceV2',
    jsonb_build_object(
        'version',jsonb_build_object('scope',b.scope,'fence_epoch',1,
                                     'sha256',array_fill(1,ARRAY[32])),
        'checkpoint',jsonb_build_object('scope',b.scope,'fence_epoch',1,
                                        'authority_epoch',1,'head',NULL)))
FROM binding b WHERE j.id=b.run_id AND j.user_id=73602 AND j.target_mailbox_id=73612;
"""


def snapshot(dsn):
    """Compare entire rows, including queue IDs, deduplication and partition keys."""
    return sql(dsn, """
        SELECT jsonb_build_array(
            (SELECT jsonb_agg(q ORDER BY id) FROM public.outbound_queue_hot q),
            (SELECT jsonb_agg(q ORDER BY id) FROM public.outbound_queue q),
            (SELECT jsonb_agg(a ORDER BY id) FROM public.approval_requests a
             WHERE requester_user_id=73601 AND domain_id=73600),
            (SELECT jsonb_agg(jsonb_build_array(m,t,a) ORDER BY m.id,t.tag_id,a.id)
             FROM public.messages m JOIN public.message_tags t
               ON (t.message_id,t.received_at)=(m.id,m.received_at)
             JOIN public.message_attachments a
               ON (a.message_id,a.received_at)=(m.id,m.received_at)
             WHERE m.mailbox_id=73611),
            (SELECT jsonb_agg(jsonb_build_array(j,h) ORDER BY j.id)
             FROM public.migration_jobs j JOIN public.ews_cutover_heads h
               ON (h.run_id,h.mailbox_id,h.holder_id)=(j.id,j.target_mailbox_id,j.user_id)
             WHERE j.target_mailbox_id=73612 AND j.user_id=73602 AND j.progress ? 'ewsFenceV2'),
            (SELECT jsonb_agg(s ORDER BY version) FROM public.schema_migrations s WHERE version<=35),
            'public.outbound_queue_hot'::regclass::oid,
            'public.outbound_queue_id_seq'::regclass::oid)
    """)


def check_state(dsn, worker, *, upgraded):
    check_catalog(dsn, CATALOG if upgraded else CATALOG[:35])
    storage = sql(dsn, """
        SELECT string_agg(c.relpersistence::text,',' ORDER BY c.relname COLLATE "C")
        FROM pg_class c
        WHERE (c.oid='public.outbound_queue_id_seq'::regclass AND c.relkind='S')
           OR (c.oid IN ('public.outbound_queue'::regclass,'public.outbound_queue_hot'::regclass)
               AND c.relkind='r' AND EXISTS (
                   SELECT FROM pg_attrdef d JOIN pg_attribute a
                     ON a.attrelid=d.adrelid AND a.attnum=d.adnum
                   WHERE d.adrelid=c.oid AND a.attname='id'
                     AND pg_get_expr(d.adbin,d.adrelid) =
                         format('nextval(%L::regclass)','public.outbound_queue_id_seq'::regclass)))
    """)
    assert storage == ("p,p,p" if upgraded else "p,u,p"), storage
    roots = json.loads(sql(worker, """
        SELECT json_agg(json_build_array(
            public.blob_has_live_reference(sha),
            public.blob_gc_live_sources(sha),
            EXISTS (SELECT FROM public.blob_live_catalog() c WHERE c.sha256=sha)
        ) ORDER BY sha)
        FROM (VALUES (repeat('c',64)),(repeat('d',64)),(repeat('e',64))) AS refs(sha)
    """))
    absent = [False, [], False]
    live = [True, ["approval_requests.payload"], True] if upgraded else absent
    assert roots == [live, live, absent], roots
    if not upgraded:
        assert sql(dsn, f"""
            SELECT to_regprocedure('{COPY}') IS NULL AND to_regprocedure('{RESERVE}') IS NULL
        """) == "t"
        return
    assert sql(dsn, ROUTINES) == "t", "unexpected V036 function settings or grants"


ROUTINES = f"""
    SELECT count(*)=2 AND bool_and(
        p.proowner='setjoin_worker'::regrole AND p.prosecdef=r.is_copy
        AND ('search_path=pg_catalog, public, pg_temp'=ANY(p.proconfig)) IS TRUE
        AND EXISTS (SELECT FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc')
        AND NOT has_function_privilege('public',p.oid,'EXECUTE')
        AND has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
        AND has_function_privilege('setjoin_app',p.oid,'EXECUTE')=r.is_copy)
    FROM (VALUES ('{COPY}'::regprocedure,true),('{RESERVE}'::regprocedure,false))
         AS r(signature,is_copy)
    JOIN pg_proc p ON p.oid=r.signature
"""


def exercise_reducers(app, worker):
    # Separate transactions preserve the submission-before-mailbox lock order.
    sql(worker, """
        BEGIN;
        DO $probe$
        DECLARE plan jsonb;
        BEGIN
            plan := public.smtp_submission_reserve(
                73601,73611,'sender@v036.invalid','owner','["to@outside.invalid"]'::jsonb,
                'blobs/'||repeat('9',64));
            IF jsonb_typeof(plan) IS DISTINCT FROM 'object' OR plan='{}'::jsonb THEN
                RAISE EXCEPTION 'missing submission plan';
            END IF;
        END $probe$;
        ROLLBACK;
    """)
    sql(app, """
        BEGIN;
        SET LOCAL app.current_user_id='73601';
        SET LOCAL app.current_mailbox_id='73611';
        SET LOCAL app.current_tenant_id='73600';
        DO $probe$
        DECLARE
            src public.messages%ROWTYPE;
            dst bigint := public.get_tag_id('Copy target',73611);
            copied record;
        BEGIN
            SELECT * INTO STRICT src FROM public.messages
            WHERE mailbox_id=73611 AND message_id='v036-source';
            SELECT * INTO STRICT copied FROM public.imap_batch_copy(
                73611,src.folder_id,dst,ARRAY[src.id],ARRAY[src.received_at],ARRAY[src.imap_uid]);
            IF (copied.ordinal,copied.source_id,copied.source_received_at,copied.source_uid)
                IS DISTINCT FROM (1::bigint,src.id,src.received_at,src.imap_uid)
               OR copied.destination_id=src.id OR NOT EXISTS (
                SELECT FROM public.messages m
                JOIN public.message_tags t ON (t.message_id,t.received_at)=(m.id,m.received_at)
                WHERE m.mailbox_id=73611 AND m.id=src.id AND m.received_at=src.received_at
                  AND t.tag_id=src.folder_id AND t.imap_uid=src.imap_uid
            ) OR NOT EXISTS (
                SELECT FROM public.messages m
                JOIN public.message_tags t ON (t.message_id,t.received_at)=(m.id,m.received_at)
                JOIN public.message_attachments a ON (a.message_id,a.received_at)=(m.id,m.received_at)
                WHERE m.mailbox_id=73611 AND m.id=copied.destination_id
                  AND m.received_at=src.received_at AND m.received_at=copied.destination_received_at
                  AND t.tag_id=dst AND t.imap_uid=copied.destination_uid
                  AND a.blob_sha256=repeat('f',64)
            ) THEN RAISE EXCEPTION 'invalid independent COPY mapping'; END IF;
        END $probe$;
        ROLLBACK;
    """)


def runtime_dsn(dsn, variable, role):
    candidate = os.environ[variable]
    target = urlsplit(clean_dsn(dsn))
    runtime = urlsplit(clean_dsn(candidate))
    assert runtime.username == role
    assert (runtime.hostname, runtime.port, runtime.path, runtime.query) == (
        target.hostname, target.port, target.path, target.query
    ), f"{variable} must use the assigned disposable database"
    assert sql(candidate, "SELECT current_user WHERE current_user=session_user") == role
    return candidate


def rehearse(binary, dsn, owner, app, worker):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("DB_", "MAILCTL_", "TEST_"))}
    env["DB_OWNER_DSN"] = owner

    def run(action="apply", *, failure=None):
        proc = subprocess.run(
            [binary, "schema", action, "--yes"], env=env, text=True,
            capture_output=True, timeout=120, check=False,
        )
        if failure is not None:
            assert proc.returncode == 1 and failure in proc.stderr, proc.stderr
            assert f"{CATALOG[35][1]} failed (rolled back, schema unchanged)" in proc.stderr
        else:
            assert proc.returncode == 0, proc.stderr
        return proc.stdout

    load_owned_catalog(dsn, CATALOG[:35])
    sql(dsn, SEED)
    before = snapshot(dsn)
    assert [len(rows) for rows in json.loads(before)[:6]] == [1, 1, 3, 1, 1, 35]
    check_state(dsn, worker, upgraded=False)

    with advisory_lock(dsn, 21848):
        run(failure="V036 operator lock unavailable")
    assert snapshot(dsn) == before
    check_state(dsn, worker, upgraded=False)

    # The migration must reject incompatible drain layouts and conflicting
    # queue IDs without consuming, rewriting or re-enqueuing either row.
    for damage, repair in (
        (
            "ALTER TABLE public.outbound_queue_hot RENAME forward_unwrap_links TO drifted",
            "ALTER TABLE public.outbound_queue_hot RENAME drifted TO forward_unwrap_links",
        ),
        (
            """INSERT INTO public.outbound_queue
                   (id,mailbox_id,message_id,from_addr,rcpt_addrs,raw_ref,dedup_key)
               SELECT id,mailbox_id,'conflict',from_addr,rcpt_addrs,'other','v036-conflict'
               FROM public.outbound_queue_hot WHERE mailbox_id=73611 AND dedup_key='v036-hot'""",
            """DELETE FROM public.outbound_queue
               WHERE mailbox_id=73611 AND dedup_key='v036-conflict'""",
        ),
    ):
        sql(dsn, damage)
        damaged = snapshot(dsn)
        assert damaged != before
        run(failure="(SQLSTATE P0001)")
        assert snapshot(dsn) == damaged
        check_state(dsn, worker, upgraded=False)
        sql(dsn, repair)
        assert snapshot(dsn) == before

    # Fail only after the migration itself has installed its DDL and grants.
    sql(owner, f"""
        CREATE FUNCTION public.v036_abort() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF ({ROUTINES}) IS NOT TRUE OR NOT EXISTS (
                SELECT FROM pg_class WHERE oid='public.outbound_queue_hot'::regclass
                  AND relkind='r' AND relpersistence='p'
            ) THEN RAISE EXCEPTION 'premature V036 ledger insert'; END IF;
            RAISE EXCEPTION 'V036 fixture ledger fault';
        END $$;
        CREATE TRIGGER v036_abort BEFORE INSERT ON public.schema_migrations
        FOR EACH ROW WHEN (NEW.version=36) EXECUTE FUNCTION public.v036_abort();
    """)
    run(failure="V036 fixture ledger fault (SQLSTATE P0001)")
    assert snapshot(dsn) == before
    check_state(dsn, worker, upgraded=False)
    sql(owner, """
        DROP TRIGGER v036_abort ON public.schema_migrations;
        DROP FUNCTION public.v036_abort();
    """)

    assert f"  applied {CATALOG[35][1]}\n" in run()
    assert snapshot(dsn) == before
    check_state(dsn, worker, upgraded=True)
    exercise_reducers(app, worker)
    stamps = "SELECT version, applied_at FROM public.schema_migrations ORDER BY version"
    installed = sql(dsn, stamps)
    for _ in range(2):
        run("provision-roles")
        check_state(dsn, worker, upgraded=True)
    assert run() == "database schema is up to date (version 36)\n"
    assert sql(dsn, stamps) == installed
    assert snapshot(dsn) == before
    check_state(dsn, worker, upgraded=True)


def main(binary):
    # load_owned_catalog invokes reload-reducers.sh, which honors REDUCERS_ROOT.
    # Replaying HEAD here would preinstall exactly the fixes under test.
    with exclusive_database() as dsn:
        assert [v for v, _ in CATALOG] == list(range(1, 37)), "V036 catalog required"
        root = Path(os.environ["REDUCERS_ROOT"]).resolve(strict=True)
        assert sorted(p.name for p in (root / "sql/dbschema").glob("V*.sql")) == [
            name for _, name in CATALOG[:35]
        ], "REDUCERS_ROOT must point to the pinned V035 tree"
        # Share direct_db.py's fixture lock before acquiring the owner login.
        key = hashlib.sha256(dsn.encode()).hexdigest()[:16]
        lockfile = Path(tempfile.gettempdir()) / f"gofree-mctl3-{key}.lock"
        with (
            lockfile.open("a") as lock,
            tempfile.TemporaryDirectory(prefix="gofree-v036-") as tmp,
        ):
            fcntl.flock(lock, fcntl.LOCK_EX)
            app = runtime_dsn(dsn, "DB_APP_DSN", "setjoin_app")
            worker = runtime_dsn(dsn, "DB_WORKER_DSN", "setjoin_worker")
            with migration_owner(dsn) as owner, preserve_database(dsn, Path(tmp)):
                rehearse(binary, dsn, owner, app, worker)
                owner_refusals(binary, dsn, owner)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))

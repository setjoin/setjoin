"""#2125. Rehearse the populated V036 upgrade without replaying HEAD first.

Run v037_upgrade.py <mailctl> on the serial direct_db fixture. REDUCERS_ROOT
must contain sql/ and scripts/provision-roles.sql from 52b8a38a. Use TEST_DB_DSN,
DB_APP_DSN, DB_WORKER_DSN and TEST_OWNER_DSN or the dormant owner login.
"""

import fcntl
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import unquote, urlsplit

from backup_support import clean_dsn, exclusive_database, pg_env, preserve_database, sql
from direct_checks import CATALOG
from schema_preimage import (
    LOCAL_PASS,
    MIGRATIONS,
    ROOT,
    check_catalog,
    held_lock,
    load_owned_catalog,
    migration_owner,
)
from v036_upgrade import (
    ACL_FAILURE,
    APPEND_FAILURE,
    COPY,
    inspect_target,
    require,
    runtime_dsn,
    standalone,
)

OLD_BODY = "2d9c8425f60615e550bdf0566937c66059a2a2bf8c2e5aa2d8e257e2024acdcc"
NEW_BODY = "65a1538484beb6a584c723780921399796afd5ceb255c279d60c1f7ed2da5f29"
BODY = "encode(sha256(convert_to(replace(p.prosrc,chr(13),''),'UTF8')),'hex')"
CHECK = "messages_imap_internal_date_check"
COLLISION = "V037 IMAP INTERNALDATE metadata predates the migration"
COPY_REFUSAL = "V037 requires V036 IMAP COPY and its execution grants"
V037 = "V037__imap_append_internaldate.sql"

SEED = """
INSERT INTO public.schema_migration_evidence
    (schema_version,release_id,manifest_digest,migration_id,migration_sha256)
VALUES (36,'fixture-36',repeat('a',64),'V036',repeat('b',64));
INSERT INTO public.domains(id,name,is_local) VALUES (73700,'v037.invalid',true);
INSERT INTO public.users(id,username,domain_id,email,display_name,enabled)
VALUES (73701,'reader',73700,'reader@v037.invalid','Reader',true);
INSERT INTO public.mailboxes(id,user_id,domain_id,email,display_name,type,is_primary)
VALUES (73711,73701,73700,'reader@v037.invalid','Reader','personal',true);
INSERT INTO public.messages
    (id,mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,size_bytes,received_at,
     imap_uid,imap_append_message_id,is_flagged)
SELECT id,73711,public.get_tag_id('Inbox',73711),'stored-'||id,'sender@v037.invalid',
       'thread-'||id,'raw-'||id,12,receipt,uid,header,uid=81
  FROM (VALUES
    (74701,'2026-12-15 01:02:03.456789+00'::timestamptz,81,'<append@v037.invalid>'),
    (74702,'2000-02-29 23:45:01-0330'::timestamptz,82,NULL)
  ) AS fixture(id,receipt,uid,header);
INSERT INTO public.message_tags(message_id,received_at,tag_id,is_primary,imap_uid)
SELECT id,received_at,folder_id,true,imap_uid FROM public.messages WHERE mailbox_id=73711;
UPDATE public.mailboxes SET used_bytes=24 WHERE id=73711 AND user_id=73701;
"""


def snapshot(dsn):
    return json.loads(
        sql(
            dsn,
            f"""
            WITH tree AS (SELECT relid FROM pg_partition_tree('public.messages'))
            SELECT jsonb_build_object(
              'ledger', (SELECT jsonb_agg(l ORDER BY version) FROM public.schema_migrations l),
              'evidence', (SELECT jsonb_agg(e ORDER BY schema_version)
                             FROM public.schema_migration_evidence e),
              'messages', (SELECT jsonb_agg(jsonb_build_array(m.tableoid,m.ctid,m.xmin,m)
                                             ORDER BY m.id,m.received_at)
                             FROM public.messages m WHERE m.mailbox_id=73711),
              'tags', (SELECT jsonb_agg(t ORDER BY t.message_id,t.received_at,t.tag_id)
                         FROM public.messages m JOIN public.message_tags t
                           ON (t.message_id,t.received_at)=(m.id,m.received_at)
                        WHERE m.mailbox_id=73711),
              'mailbox', (SELECT to_jsonb(b) FROM public.mailboxes b
                            WHERE b.id=73711 AND b.user_id=73701),
              'tables', (SELECT jsonb_agg(jsonb_build_array(c.oid,c.relfilenode,c.relowner,
                              c.relrowsecurity,c.relforcerowsecurity,c.relacl) ORDER BY c.oid)
                           FROM tree JOIN pg_class c ON c.oid=relid),
              'columns', (SELECT jsonb_agg(jsonb_build_array(a,pg_get_expr(d.adbin,d.adrelid))
                                            ORDER BY a.attrelid,a.attnum)
                            FROM tree JOIN pg_attribute a ON a.attrelid=relid
                            LEFT JOIN pg_attrdef d ON (d.adrelid,d.adnum)=(a.attrelid,a.attnum)
                           WHERE NOT a.attisdropped AND a.attname LIKE 'imap_internal_%'),
              'checks', (SELECT jsonb_agg(pg_get_constraintdef(k.oid) ORDER BY k.conrelid)
                           FROM tree JOIN pg_constraint k ON k.conrelid=relid
                          WHERE k.conname='{CHECK}'),
              'indexes', (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY i.indexrelid)
                            FROM tree JOIN pg_index i ON i.indrelid=relid),
              'body', {BODY},
              'copy', jsonb_build_array(p.oid,p.proowner,p.prosecdef,p.proconfig,
                         (SELECT jsonb_agg(g ORDER BY g.grantee) FROM aclexplode(p.proacl) g)))
              FROM pg_proc p WHERE p.oid='{COPY}'::regprocedure
            """,
        )
    )


def check_runtime(app, worker):
    for role in (app, worker):
        require(
            sql(
                role,
                f"""SELECT has_function_privilege('{COPY}','EXECUTE')
                      AND has_table_privilege('public.messages','SELECT')
                      AND has_table_privilege('public.messages','INSERT')""",
            )
            == "t",
            "runtime lost COPY or message access",
        )
    require(
        sql(
            app,
            """
            SET app.current_user_id='73701';
            SET app.current_mailbox_id='73711';
            SET app.current_tenant_id='73700';
            SELECT array_agg(imap_uid ORDER BY id)
              FROM public.messages WHERE mailbox_id=73711;
            """,
        ).splitlines()[-1]
        == "{81,82}",
        "application lost the V036 inbox",
    )


def exercise_drift(dsn, owner, run, *, installed):
    table = "ALTER TABLE public.messages"
    leaf = "ALTER TABLE ONLY public.messages_default"
    ddl = (MIGRATIONS / V037).read_text("utf-8")
    current = sql(owner, f"SELECT pg_get_functiondef('{COPY}'::regprocedure)")
    field = "imap_internal_zone" if installed else "imap_append_message_id"
    stale = current.replace(f"v_message.{field}", "NULL::text", 1)
    require(stale != current, "missing COPY source field")

    def refuse(damage, repair, *, copy=False, grant=False):
        sql(dsn, damage)
        try:
            before = snapshot(dsn)
            inspect_target(owner, not grant, append_valid=grant)
            if grant:
                error = ACL_FAILURE if installed else COPY_REFUSAL
                local = ACL_FAILURE
            else:
                inspect_target(owner, True, append_valid=False, source=True)
                error = APPEND_FAILURE
                local = "V037 IMAP INTERNALDATE" if installed else COLLISION
                if copy:
                    local = APPEND_FAILURE
            run(failure=error)
            require(snapshot(dsn) == before, f"apply changed {damage[:70]}")
            if installed:
                run("provision-roles", failure=error)
                require(snapshot(dsn) == before, "role repair hid drift")
            else:
                refusal = COPY_REFUSAL if copy or grant else COLLISION
                standalone(owner, refusal, source=ddl)
                require(snapshot(dsn) == before, "migration changed a refused source")
            standalone(owner, local)
            require(snapshot(dsn) == before, "standalone grants hid drift")
        finally:
            sql(dsn, repair)
        inspect_target(owner, True)

    refuse(stale, current, copy=True)
    for grantee, option in (("pg_monitor", False), ("setjoin_app", True)):
        refuse(
            f"GRANT EXECUTE ON FUNCTION {COPY} TO {grantee}"
            + (" WITH GRANT OPTION" if option else ""),
            "REVOKE "
            + ("GRANT OPTION FOR " if option else "")
            + f"EXECUTE ON FUNCTION {COPY} FROM {grantee}",
            grant=True,
        )
    if not installed:
        for column in ("imap_internal_date timestamp(0)", "imap_internal_zone text"):
            refuse(
                f"{table} ADD COLUMN {column}",
                f"{table} DROP COLUMN {column.split()[0]}",
            )
        refuse(
            f"{leaf} ADD CONSTRAINT {CHECK} CHECK (true) NOT VALID",
            f"{leaf} DROP CONSTRAINT {CHECK}",
        )
        return

    refuse(
        f"{table} RENAME COLUMN imap_internal_date TO v037_hidden",
        f"{table} RENAME COLUMN v037_hidden TO imap_internal_date",
    )
    refuse(
        f"{leaf} ALTER COLUMN imap_internal_zone SET DEFAULT '+0000'",
        f"{leaf} ALTER COLUMN imap_internal_zone DROP DEFAULT",
    )
    refuse(
        "GRANT SELECT (imap_internal_date) ON public.messages_2026_12 TO pg_monitor",
        "REVOKE SELECT (imap_internal_date) ON public.messages_2026_12 FROM pg_monitor",
    )
    refuse(
        "CREATE UNIQUE INDEX v037_bad ON public.messages_default (lower(imap_internal_zone))",
        "DROP INDEX public.v037_bad",
    )
    original = sql(
        owner,
        f"""SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conrelid='public.messages'::regclass AND conname='{CHECK}'""",
    )
    replace = f"{table} DROP CONSTRAINT {CHECK}; {table} ADD CONSTRAINT {CHECK}"
    refuse(f"{replace} CHECK (true) NOT VALID", f"{replace} {original}")


def exercise_refusals(dsn, owner, run):
    before = snapshot(dsn)
    ddl = (MIGRATIONS / V037).read_text("utf-8")
    standalone(dsn, "V037 requires the direct migration owner", source=ddl)
    for fault, reason in (
        ("INSERT INTO public.schema_migrations(version) VALUES (0)", "V036 prefix"),
        (f"ALTER FUNCTION {COPY} OWNER TO setjoin_owner", COPY_REFUSAL),
        (f"GRANT EXECUTE ON FUNCTION {COPY} TO PUBLIC", COPY_REFUSAL),
        (f"REVOKE EXECUTE ON FUNCTION {COPY} FROM setjoin_app", COPY_REFUSAL),
        (
            "ALTER TABLE public.messages NO FORCE ROW LEVEL SECURITY",
            "V036 messages schema",
        ),
    ):
        standalone(owner, reason, source=f"{fault};\n{ddl}")
        require(snapshot(dsn) == before, f"failed rollback for {fault}")

    with held_lock(
        dsn,
        "BEGIN; LOCK TABLE ONLY public.messages_2026_12 IN ACCESS SHARE MODE; SELECT 'locked';",
    ):
        run(failure="SQLSTATE 55P03", rollback=True)
        standalone(
            owner,
            "55P03",
            source="\\set VERBOSITY verbose\n"
            "SET LOCAL lock_timeout='150ms'; SET LOCAL statement_timeout='1s';\n" + ddl,
        )
    require(snapshot(dsn) == before, "leaf contention changed the predecessor")

    sql(
        owner,
        f"""
        CREATE FUNCTION public.v037_abort() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT FROM pg_proc p WHERE p.oid='{COPY}'::regprocedure
                  AND p.oid={int(before["copy"][0])} AND {BODY}='{NEW_BODY}'
            ) OR EXISTS (
                SELECT FROM pg_partition_tree('public.messages') t
                 WHERE (SELECT count(*) FROM pg_attribute a WHERE a.attrelid=t.relid
                          AND NOT a.attisdropped AND NOT a.attnotnull AND NOT a.atthasdef
                          AND (a.attname,a.atttypid,a.atttypmod) IN (
                            ('imap_internal_date','timestamp'::regtype,0),
                            ('imap_internal_zone','text'::regtype,-1))) <> 2
                    OR NOT EXISTS (SELECT FROM pg_constraint k WHERE k.conrelid=t.relid
                        AND k.conname='{CHECK}' AND k.contype='c' AND NOT k.convalidated)
            ) THEN RAISE EXCEPTION 'premature V037 ledger insert'; END IF;
            RAISE EXCEPTION 'V037 fixture ledger fault';
        END $$;
        CREATE TRIGGER v037_abort BEFORE INSERT ON public.schema_migrations
        FOR EACH ROW WHEN (NEW.version=37) EXECUTE FUNCTION public.v037_abort();
        """,
    )
    try:
        run(failure="V037 fixture ledger fault (SQLSTATE P0001)", rollback=True)
        require(snapshot(dsn) == before, "V037 ledger failure left partial changes")
    finally:
        sql(
            owner,
            """DROP TRIGGER v037_abort ON public.schema_migrations;
               DROP FUNCTION public.v037_abort()""",
        )


def check_partition(owner, worker):
    sql(
        owner,
        """CREATE TABLE public.messages_2199_03 PARTITION OF public.messages
             FOR VALUES FROM ('2199-03-01 00:00+00') TO ('2199-04-01 00:00+00')""",
    )
    inspect_target(owner, True)
    sql(
        worker,
        f"""
        BEGIN;
        DO $rotation$
        DECLARE
            leaf oid;
            violation text;
        BEGIN
            IF NOT EXISTS (
                SELECT FROM pg_constraint p JOIN pg_constraint c ON c.conname=p.conname
                 WHERE p.conrelid='public.messages'::regclass AND p.conname='{CHECK}'
                   AND c.conrelid='public.messages_2199_03'::regclass
                   AND NOT p.convalidated AND c.convalidated AND c.coninhcount=1
                   AND pg_get_expr(c.conbin,c.conrelid)=pg_get_expr(p.conbin,p.conrelid)
            ) THEN RAISE EXCEPTION 'new partition changed the inherited date check'; END IF;
            INSERT INTO public.messages
                (id,mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,received_at,
                 imap_internal_date,imap_internal_zone)
            VALUES (74703,73711,public.get_tag_id('Inbox',73711),'rotated','sender@v037.invalid',
                    'rotated','rotated','2199-03-10 12:00+00','2000-02-29','-0000')
            RETURNING tableoid INTO leaf;
            IF leaf <> 'public.messages_2199_03'::regclass THEN
                RAISE EXCEPTION 'wrong receipt partition';
            END IF;
            BEGIN
                UPDATE public.messages SET imap_internal_zone=NULL
                 WHERE mailbox_id=73711 AND id=74703 AND received_at='2199-03-10 12:00+00';
                RAISE EXCEPTION 'new partition did not enforce the date pair';
            EXCEPTION WHEN check_violation THEN
                GET STACKED DIAGNOSTICS violation = CONSTRAINT_NAME;
                IF violation <> '{CHECK}' THEN RAISE; END IF;
            END;
        END $rotation$;
        ROLLBACK;
        """,
    )


def copy_suite(dsn):
    target = urlsplit(clean_dsn(dsn))
    subprocess.run(
        [
            "pg_prove",
            "-h",
            target.hostname,
            "-p",
            str(target.port),
            "-U",
            unquote(target.username),
            "-d",
            unquote(target.path[1:]),
            str(ROOT / "sql/tests/imap_internal_date.pg"),
        ],
        env=pg_env(dsn),
        check=True,
        timeout=120,
    )


def rehearse(binary, dsn, owner, app, worker, grants):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("DB_", "MAILCTL_", "TEST_"))
    }

    def run(action="apply", *, failure=None, rollback=False):
        result = subprocess.run(
            [binary, "schema", action, "--yes"],
            env=env | {"DB_OWNER_DSN": owner},
            capture_output=True,
            text=True,
            timeout=15 if failure == "SQLSTATE 55P03" else 120,
            check=False,
        )
        if failure:
            require(
                result.returncode == 1 and failure in result.stderr,
                f"expected {action} refusal {failure}, got {result.stderr}",
            )
            if rollback:
                require(
                    f"{V037} failed (rolled back, schema unchanged)" in result.stderr,
                    result.stderr,
                )
        else:
            require(result.returncode == 0, result.stderr)
        return result.stdout

    def predecessor():
        load_owned_catalog(dsn, CATALOG[:36], local_grants=grants)
        sql(dsn, SEED)
        check_catalog(dsn, CATALOG[:36])
        inspect_target(owner, True)
        check_runtime(app, worker)
        return snapshot(dsn)

    probed = predecessor()
    exercise_drift(dsn, owner, run, installed=False)
    require(snapshot(dsn) == probed, "drift probes changed visible V036 state")

    # DROP COLUMN leaves attribute slots. Run the upgrade on rebuilt V036 tables.
    before = predecessor()
    probed_oids = {row[0] for row in probed["tables"]}
    require(
        probed_oids.isdisjoint(row[0] for row in before["tables"]),
        "upgrade would reuse tables from collision probes",
    )
    require(
        before["body"] == OLD_BODY
        and before["columns"] is None
        and before["checks"] is None
        and len(before["evidence"]) == 1
        and len(before["tags"]) == len(before["messages"]) == 2
        and len({row[0] for row in before["messages"]}) == 2,
        "expected the V036 COPY and populated month and default partitions",
    )
    exercise_refusals(dsn, owner, run)

    head = CATALOG[-1][0]
    pending = [name for _, name in CATALOG[36:]]
    require(
        run() == f"pending (current=36 → target={head}): {', '.join(pending)}\n"
        + "".join(f"  applied {name}\n" for name in pending)
        + f"database schema is now at version {head}\n",
        f"expected V037 through {head} on retry",
    )
    check_catalog(dsn, CATALOG)
    inspect_target(owner, True)
    check_runtime(app, worker)
    installed = snapshot(dsn)
    require(
        installed["ledger"][: -len(pending)] == before["ledger"]
        and installed["body"] == NEW_BODY
        and len(installed["columns"]) == 2 * len(before["tables"])
        and len(installed["checks"]) == len(before["tables"])
        and all(c.endswith("NOT VALID") for c in installed["checks"]),
        "incorrect V037 ledger, COPY body or inherited date contract",
    )
    for row in before["messages"]:
        row[-1].update(imap_internal_date=None, imap_internal_zone=None)
    for key in ("messages", "mailbox", "tags", "tables", "indexes", "copy", "evidence"):
        require(installed[key] == before[key], f"V037 changed {key}")

    copy_suite(dsn)
    head = CATALOG[-1][0]
    require(
        run() == f"database schema is up to date (version {head})\n"
        and snapshot(dsn) == installed,
        f"reapply changed the installed V{head} state",
    )
    exercise_drift(dsn, owner, run, installed=True)
    require(snapshot(dsn) == installed, "target probes changed V037")
    reducer = ROOT / "sql/reducers/imap_batch_copy.sql"
    standalone(owner, source=reducer.read_text("utf-8"))
    inspect_target(owner, True)
    require(snapshot(dsn) == installed, "canonical COPY reload changed V037")
    copy_suite(dsn)
    check_partition(owner, worker)
    run("provision-roles")
    inspect_target(owner, True)
    check_runtime(app, worker)


def predecessor_grants():
    head = CATALOG[-1][0]
    require(
        [v for v, _ in CATALOG] == list(range(1, head + 1))
        and head >= 38
        and CATALOG[36][1] == V037,
        "V038+ catalog required",
    )
    root = Path(os.environ["REDUCERS_ROOT"])
    schema = root / "sql/dbschema"
    files = sorted(p.name for p in schema.glob("V*.sql"))
    require(
        root.is_absolute()
        and files == [name for _, name in CATALOG[:36]]
        and all(
            (schema / name).read_bytes() == (MIGRATIONS / name).read_bytes()
            for _, name in CATALOG[:36]
        ),
        "REDUCERS_ROOT must be the absolute path to the pinned V036 tree",
    )
    roles = (root / "scripts/provision-roles.sql").read_bytes()
    copy = (root / "sql/reducers/imap_batch_copy.sql").read_bytes()
    require(
        hashlib.sha256(roles).hexdigest()
        == "3b6ab72b1c3a4bfb2bbe84b730d74898f3143ef3fce7e7f899fce1acc10944aa"
        and hashlib.sha256(copy).hexdigest()
        == "d5788f97fe7d5d494d50869af0f70dccc74b6a3662aecdb65968bd5b91c19a5a",
        "expected the V036 roles and COPY from 52b8a38a",
    )
    return roles.decode("utf-8").split(LOCAL_PASS)[1]


def main(binary):
    grants = predecessor_grants()
    with exclusive_database() as dsn:
        key = hashlib.sha256(dsn.encode()).hexdigest()[:16]
        lockfile = Path(tempfile.gettempdir()) / f"gofree-mctl3-{key}.lock"
        with (
            lockfile.open("a") as lock,
            tempfile.TemporaryDirectory(prefix="gofree-v037-") as tmp,
        ):
            fcntl.flock(lock, fcntl.LOCK_EX)
            app = runtime_dsn(dsn, "DB_APP_DSN", "setjoin_app")
            worker = runtime_dsn(dsn, "DB_WORKER_DSN", "setjoin_worker")
            with migration_owner(dsn) as owner, preserve_database(dsn, Path(tmp)):
                rehearse(binary, dsn, owner, app, worker, grants)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))

"""Rehearse the V037 -> V038 NSPI GAL migration with the current mailctl.

Run v038_upgrade.py <mailctl> on a disposable PostgreSQL 17 database.
"""

import fcntl
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from backup_support import clean_dsn, exclusive_database, pg_env, preserve_database, sql
from direct_checks import CATALOG
from schema_preimage import (
    MIGRATIONS,
    ROOT,
    check_catalog,
    load_owned_catalog,
    migration_owner,
)
from v036_upgrade import require, runtime_dsn, standalone

V038 = "V038__nspi_gal_resolve.sql"
FUNCS = (
    "public.ablm_member_guard()",
    "public.address_book_list_member_apply(bigint,bigint,boolean)",
    "public.nspi_viewer_policy_resolve(bigint)",
    "public.nspi_gal_resolve_names(bigint,text[])",
)


def run_apply(binary, app, owner, *extra):
    cmd = [str(binary), "schema", *(extra or ("apply", "--yes"))]
    env = pg_env(owner) | {"DB_DSN": app, "DB_OWNER_DSN": owner}
    return subprocess.run(cmd, env=env, text=True, capture_output=True)


def check_v038_state(owner, app, worker):
    ok = sql(
        owner,
        """
        SELECT jsonb_build_object(
          'tbl', EXISTS (
            SELECT 1 FROM pg_class c
             WHERE c.oid = 'public.address_book_list_members'::regclass
               AND c.relrowsecurity AND c.relforcerowsecurity
               AND NOT has_table_privilege('setjoin_app', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
               AND NOT has_table_privilege('public', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
               AND has_table_privilege('setjoin_worker', c.oid, 'SELECT')
               AND has_table_privilege('setjoin_worker', c.oid, 'INSERT')
               AND has_table_privilege('setjoin_worker', c.oid, 'DELETE')
               AND NOT has_table_privilege('setjoin_worker', c.oid, 'UPDATE,TRUNCATE,REFERENCES,TRIGGER')
          ),
          'cols', (SELECT count(*) FROM (VALUES
            ('tenant_id', 'bigint'::regtype, true, ''::text),
            ('list_id', 'bigint'::regtype, true, ''::text),
            ('list_kind', 'text'::regtype, false, 's'::text),
            ('mailbox_id', 'bigint'::regtype, true, ''::text),
            ('user_id', 'bigint'::regtype, true, ''::text),
            ('created_at', 'timestamptz'::regtype, true, ''::text)
          ) AS col(name, typ, nn, gen)
          JOIN pg_attribute a ON a.attrelid = 'public.address_book_list_members'::regclass
            AND a.attname = col.name AND NOT a.attisdropped
          WHERE a.atttypid = col.typ AND a.attnotnull = col.nn AND a.attgenerated::text = col.gen) = 6,
          'pk', (SELECT count(*) FROM pg_constraint c
                  WHERE c.conrelid = 'public.address_book_list_members'::regclass
                    AND c.contype = 'p'
                    AND c.convalidated
                    AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                           FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord)
                           JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum)
                        = ARRAY['tenant_id','list_id','mailbox_id']) = 1
                AND (SELECT count(*) FROM pg_constraint
                      WHERE conrelid = 'public.address_book_list_members'::regclass AND contype = 'p') = 1,
          'fks', (SELECT count(*) FROM (VALUES
                   (ARRAY['tenant_id','list_id','list_kind'], 'public.address_book_lists'::regclass, ARRAY['tenant_id','list_id','kind'], 'a'::"char"),
                   (ARRAY['mailbox_id','tenant_id'], 'public.mailboxes'::regclass, ARRAY['id','domain_id'], 'c'::"char"),
                   (ARRAY['user_id','tenant_id'], 'public.users'::regclass, ARRAY['id','domain_id'], 'c'::"char")
                 ) AS fk(cols, ref_tbl, ref_cols, del_action)
                 WHERE (SELECT count(*) FROM pg_constraint c
                         WHERE c.conrelid = 'public.address_book_list_members'::regclass
                           AND c.contype = 'f'
                           AND c.convalidated
                           AND c.confrelid = fk.ref_tbl
                           AND c.confdeltype = fk.del_action
                           AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                                  FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord)
                                  JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum) = fk.cols
                           AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                                  FROM unnest(c.confkey) WITH ORDINALITY AS k(attnum, ord)
                                  JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.attnum) = fk.ref_cols) = 1) = 3
                 AND (SELECT count(*) FROM pg_constraint
                       WHERE conrelid = 'public.address_book_list_members'::regclass AND contype = 'f') = 3,
          'idx', (SELECT count(*) FROM (VALUES
            ('ablm_list_idx', ARRAY['tenant_id','list_id','list_kind']),
            ('ablm_mailbox_idx', ARRAY['mailbox_id','tenant_id']),
            ('ablm_user_idx', ARRAY['user_id','tenant_id'])
          ) AS idx(name, cols)
          JOIN pg_class ic ON ic.relnamespace = 'public'::regnamespace AND ic.relname = idx.name
          JOIN pg_am am ON am.oid = ic.relam AND am.amname = 'btree'
          JOIN pg_index i ON i.indexrelid = ic.oid AND i.indrelid = 'public.address_book_list_members'::regclass
          WHERE i.indisvalid AND i.indisready AND NOT i.indisunique AND i.indpred IS NULL AND NOT i.indisexclusion
            AND i.indnkeyatts = array_length(idx.cols, 1)
            AND i.indnatts = array_length(idx.cols, 1)
            AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                   FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                   JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum) = idx.cols) = 3,
          'no_worker_create', NOT has_schema_privilege('setjoin_worker', 'public', 'CREATE'),
          'no_app_create', NOT has_schema_privilege('setjoin_app', 'public', 'CREATE'),
          'no_app_db_create', NOT has_database_privilege('setjoin_app', current_database(), 'CREATE'),
          'procs', (SELECT count(*) FROM (VALUES
                ('public.ablm_member_guard()'::regprocedure, 'v', false),
                ('public.address_book_list_member_apply(bigint,bigint,boolean)'::regprocedure, 'v', true),
                ('public.nspi_viewer_policy_resolve(bigint)'::regprocedure, 's', true),
                ('public.nspi_gal_resolve_names(bigint,text[])'::regprocedure, 's', true)
              ) AS expected(fn, vol, needs_utc)
              JOIN pg_proc p ON p.oid = expected.fn
              WHERE p.prosecdef
                AND p.proowner = 'setjoin_worker'::regrole
                AND p.provolatile = expected.vol
                AND 'search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig)
                AND (NOT expected.needs_utc OR EXISTS (
                  SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg) = 'timezone=utc'))
                AND NOT has_function_privilege('public', p.oid, 'EXECUTE')) = 4,
          'app_apply', has_function_privilege('setjoin_app', 'public.address_book_list_member_apply(bigint,bigint,boolean)'::regprocedure, 'EXECUTE'),
          'app_viewer', has_function_privilege('setjoin_app', 'public.nspi_viewer_policy_resolve(bigint)'::regprocedure, 'EXECUTE'),
          'app_resolve', has_function_privilege('setjoin_app', 'public.nspi_gal_resolve_names(bigint,text[])'::regprocedure, 'EXECUTE'),
          'no_app_guard', NOT has_function_privilege('setjoin_app', 'public.ablm_member_guard()'::regprocedure, 'EXECUTE')
        )::text
        """,
    )
    import json
    state = json.loads(ok)
    require(all(state.values()), f"V038 catalog, index, grant, or schema privilege check failed: {state}")
    res = subprocess.run(
        ["psql", clean_dsn(app), "-XwqAt", "-v", "ON_ERROR_STOP=1", "-c", "SELECT * FROM public.address_book_list_members"],
        env=pg_env(app),
        text=True,
        capture_output=True,
    )
    require(res.returncode != 0 and "permission denied" in res.stderr.lower(), "setjoin_app must not read address_book_list_members")
    worker_ok = sql(worker, "SELECT count(*)::text FROM public.address_book_list_members")
    require(worker_ok.isdigit(), "setjoin_worker must read address_book_list_members")


def rehearse(binary, dsn, owner, app, worker):
    v038_catalog = CATALOG[:38]
    require(
        [v for v, _ in v038_catalog] == list(range(1, 39)) and v038_catalog[-1][1] == V038,
        "V038 catalog required",
    )
    load_owned_catalog(dsn, v038_catalog[:37])
    sql(
        dsn,
        """
        INSERT INTO public.domains(id, name, is_local) VALUES (73800, 'v038.invalid', true);
        INSERT INTO public.users(id, username, domain_id, email, display_name, enabled)
          VALUES (73801, 'viewer', 73800, 'viewer@v038.invalid', 'Viewer', true);
        INSERT INTO public.mailboxes(id, user_id, domain_id, email, display_name, type, is_primary)
          VALUES (73811, 73801, 73800, 'viewer@v038.invalid', 'Viewer', 'personal', true);
        """,
    )
    # Failed migration rollback must leave setjoin_worker without CREATE on public.
    sql(
        owner,
        """
        CREATE FUNCTION public.v038_abort() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION 'V038 fixture ledger fault';
        END;
        $$;
        CREATE TRIGGER v038_abort BEFORE INSERT ON public.schema_migrations
          FOR EACH ROW WHEN (NEW.version = 38) EXECUTE FUNCTION public.v038_abort();
        """,
    )
    failed = run_apply(binary, app, owner)
    require(
        failed.returncode != 0 and "V038 fixture ledger fault" in failed.stderr,
        f"expected V038 ledger fault rollback, got rc={failed.returncode} stderr={failed.stderr}",
    )
    require(
        sql(owner, "SELECT to_regclass('public.address_book_list_members') IS NULL AND NOT has_schema_privilege('setjoin_worker','public','CREATE')") == "t",
        "V038 rollback left table or CREATE privilege behind",
    )
    sql(
        owner,
        "DROP TRIGGER v038_abort ON public.schema_migrations; DROP FUNCTION public.v038_abort();",
    )

    # Apply V038 under non-super setjoin_owner. (When later migrations like V039
    # are present in CATALOG, mailctl applies through the catalog head.)
    applied = run_apply(binary, app, owner)
    pending_names = ", ".join(name for _, name in CATALOG[37:])
    applied_lines = "".join(f"  applied {name}\n" for _, name in CATALOG[37:])
    head = CATALOG[-1][0]
    require(
        applied.returncode == 0
        and applied.stdout
        == f"pending (current=37 → target={head}): {pending_names}\n{applied_lines}database schema is now at version {head}\n",
        f"unexpected V038 apply output: rc={applied.returncode} out={applied.stdout!r} err={applied.stderr!r}",
    )
    check_catalog(dsn, CATALOG)
    check_v038_state(owner, app, worker)

    # Repeat apply is a no-op.
    repeat = run_apply(binary, app, owner)
    require(
        repeat.returncode == 0
        and repeat.stdout == f"database schema is up to date (version {head})\n",
        f"repeat failed: {repeat.stdout!r}",
    )

    # Reload canonical reducer preserves ownership and ACL.
    reducer = (ROOT / "sql/reducers/v038_nspi_gal_resolve.sql").read_text("utf-8")
    standalone(owner, source=reducer)
    check_v038_state(owner, app, worker)

    # Reprovision roles preserves invariants.
    reprov = run_apply(binary, app, owner, "provision-roles", "--yes")
    require(reprov.returncode == 0, f"provision-roles failed: {reprov.stderr!r}")
    check_v038_state(owner, app, worker)

    # Negative drift probes: missing index and function-owner drift must fail closed.
    sql(owner, "DROP INDEX public.ablm_user_idx;")
    try:
        check_v038_state(owner, app, worker)
    except AssertionError:
        pass
    else:
        raise AssertionError("check_v038_state must reject missing ablm_user_idx")
    sql(owner, "CREATE INDEX ablm_user_idx ON public.address_book_list_members (user_id, tenant_id);")
    # Unique replacement of ablm_list_idx must fail closed.
    sql(owner, "DROP INDEX public.ablm_list_idx; CREATE UNIQUE INDEX ablm_list_idx ON public.address_book_list_members (tenant_id, list_id, list_kind);")
    try:
        check_v038_state(owner, app, worker)
    except AssertionError:
        pass
    else:
        raise AssertionError("check_v038_state must reject unique ablm_list_idx")
    sql(owner, "DROP INDEX public.ablm_list_idx; CREATE INDEX ablm_list_idx ON public.address_book_list_members (tenant_id, list_id, list_kind);")
    # Duplicate mailbox FK replacing lists FK must fail closed.
    list_fk = sql(
        owner,
        """
        SELECT conname FROM pg_constraint
         WHERE conrelid = 'public.address_book_list_members'::regclass
           AND contype = 'f' AND confrelid = 'public.address_book_lists'::regclass
        """,
    )
    sql(
        owner,
        f"ALTER TABLE public.address_book_list_members DROP CONSTRAINT {list_fk}, "
        "ADD CONSTRAINT ablm_dup_mb_fk FOREIGN KEY (mailbox_id, tenant_id) REFERENCES public.mailboxes(id, domain_id) ON DELETE CASCADE;",
    )
    try:
        check_v038_state(owner, app, worker)
    except AssertionError:
        pass
    else:
        raise AssertionError("check_v038_state must reject duplicate FK concealing missing lists FK")
    sql(
        owner,
        "ALTER TABLE public.address_book_list_members DROP CONSTRAINT ablm_dup_mb_fk, "
        "ADD FOREIGN KEY (tenant_id, list_id, list_kind) REFERENCES public.address_book_lists(tenant_id, list_id, kind);",
    )
    sql(owner, "ALTER FUNCTION public.nspi_viewer_policy_resolve(bigint) OWNER TO setjoin_owner;")
    drift = run_apply(binary, app, owner, "provision-roles", "--yes")
    require(drift.returncode != 0, f"provision-roles must fail on V038 function owner drift: out={drift.stdout!r}")

    # Fresh install rehearsal from scratch through catalog head.
    load_owned_catalog(dsn, CATALOG)
    fresh = run_apply(binary, app, owner)
    head = CATALOG[-1][0]
    require(
        fresh.returncode == 0
        and fresh.stdout == f"database schema is up to date (version {head})\n",
        f"fresh V038 install failed: rc={fresh.returncode} out={fresh.stdout!r} err={fresh.stderr!r}",
    )
    check_catalog(dsn, CATALOG)
    check_v038_state(owner, app, worker)


def main(binary):
    with exclusive_database() as dsn:
        key = hashlib.sha256(dsn.encode()).hexdigest()[:16]
        lockfile = Path(tempfile.gettempdir()) / f"gofree-mctl3-{key}.lock"
        with lockfile.open("a") as lock, tempfile.TemporaryDirectory(prefix="gofree-v038-") as tmp:
            fcntl.flock(lock, fcntl.LOCK_EX)
            app = runtime_dsn(dsn, "DB_APP_DSN", "setjoin_app")
            worker = runtime_dsn(dsn, "DB_WORKER_DSN", "setjoin_worker")
            with migration_owner(dsn) as owner, preserve_database(dsn, Path(tmp)):
                rehearse(binary, dsn, owner, app, worker)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))

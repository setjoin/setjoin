"""Rehearse the V038 -> V039 authority revocation notification migration.

Run v039_upgrade.py <mailctl> on a disposable PostgreSQL 17 database.
"""

import fcntl
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from backup_support import exclusive_database, pg_env, preserve_database, sql
from direct_checks import CATALOG
from schema_preimage import (
    ROOT,
    check_catalog,
    load_owned_catalog,
    migration_owner,
)
from v036_upgrade import require, runtime_dsn, standalone

V039 = "V039__exchange_trial_revocation_notify.sql"
EXPECTED_TRIGGERS = (
    "trg_v039_entitlements_authority_ins_del",
    "trg_v039_entitlements_authority_upd",
    "trg_v039_users_authority_upd",
    "trg_v039_users_authority_del",
    "trg_v039_domains_authority_upd",
    "trg_v039_domains_authority_del",
    "trg_v039_mailboxes_authority_upd",
    "trg_v039_mailboxes_authority_del",
    "trg_v039_oauth_tokens_authority_upd",
    "trg_v039_oauth_tokens_authority_del",
    "trg_v039_user_devices_authority_upd",
    "trg_v039_user_devices_authority_del",
    "trg_v039_abp_assignments_authority_del",
)


def run_apply(binary, app, owner, *extra):
    cmd = [str(binary), "schema", *(extra or ("apply", "--yes"))]
    env = pg_env(owner) | {"DB_DSN": app, "DB_OWNER_DSN": owner}
    return subprocess.run(cmd, env=env, text=True, capture_output=True)


def check_v039_state(owner):
    raw = sql(
        owner,
        """
        SELECT jsonb_build_object(
          'fn', EXISTS (
            SELECT 1 FROM pg_proc p
             WHERE p.oid = 'public.trg_exchange_authority_changed_fn()'::regprocedure
               AND NOT p.prosecdef
               AND 'search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig)
               AND NOT has_function_privilege('public', p.oid, 'EXECUTE')
               AND has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
               AND has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')
          ),
          'triggers', (
            SELECT count(*) FROM pg_trigger t
             WHERE NOT t.tgisinternal
               AND t.tgfoid = 'public.trg_exchange_authority_changed_fn()'::regprocedure
               AND t.tgenabled = 'O'
               AND t.tgname = ANY(ARRAY[
                 'trg_v039_entitlements_authority_ins_del',
                 'trg_v039_entitlements_authority_upd',
                 'trg_v039_users_authority_upd',
                 'trg_v039_users_authority_del',
                 'trg_v039_domains_authority_upd',
                 'trg_v039_domains_authority_del',
                 'trg_v039_mailboxes_authority_upd',
                 'trg_v039_mailboxes_authority_del',
                 'trg_v039_oauth_tokens_authority_upd',
                 'trg_v039_oauth_tokens_authority_del',
                 'trg_v039_user_devices_authority_upd',
                 'trg_v039_user_devices_authority_del',
                 'trg_v039_abp_assignments_authority_del'
               ])
          ) = 13,
          'no_worker_create', NOT has_schema_privilege('setjoin_worker', 'public', 'CREATE'),
          'no_app_create', NOT has_schema_privilege('setjoin_app', 'public', 'CREATE'),
          'no_app_db_create', NOT has_database_privilege('setjoin_app', current_database(), 'CREATE')
        )::text
        """,
    )
    state = json.loads(raw)
    require(all(state.values()), f"V039 catalog or trigger check failed: {state}")


def rehearse(binary, dsn, owner, app):
    require(
        [v for v, _ in CATALOG] == list(range(1, 40)) and CATALOG[-1][1] == V039,
        "V039 catalog required",
    )
    load_owned_catalog(dsn, CATALOG[:38])

    # Failed migration rollback must leave no V039 function or triggers behind.
    sql(
        owner,
        """
        CREATE FUNCTION public.v039_abort() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION 'V039 fixture ledger fault';
        END;
        $$;
        CREATE TRIGGER v039_abort BEFORE INSERT ON public.schema_migrations
          FOR EACH ROW WHEN (NEW.version = 39) EXECUTE FUNCTION public.v039_abort();
        """,
    )
    failed = run_apply(binary, app, owner)
    require(
        failed.returncode != 0 and "V039 fixture ledger fault" in failed.stderr,
        f"expected V039 ledger fault rollback, got rc={failed.returncode} stderr={failed.stderr}",
    )
    require(
        sql(
            owner,
            "SELECT to_regprocedure('public.trg_exchange_authority_changed_fn()') IS NULL",
        )
        == "t",
        "V039 rollback left trigger function behind",
    )
    sql(
        owner,
        "DROP TRIGGER v039_abort ON public.schema_migrations; DROP FUNCTION public.v039_abort();",
    )

    # Negative role-drift preflight: granting CREATE on database to setjoin_app must abort V039.
    db_name = sql(dsn, "SELECT current_database()")
    sql(dsn, f'GRANT CREATE ON DATABASE "{db_name}" TO setjoin_app;')
    try:
        drift_role = run_apply(binary, app, owner)
        require(
            drift_role.returncode != 0
            and "V039 requires isolated application and worker roles" in drift_role.stderr,
            f"expected V039 role-drift rejection, got rc={drift_role.returncode} stderr={drift_role.stderr!r}",
        )
        require(
            sql(
                owner,
                "SELECT to_regprocedure('public.trg_exchange_authority_changed_fn()') IS NULL",
            )
            == "t",
            "V039 role-drift rejection left trigger function behind",
        )
    finally:
        sql(dsn, f'REVOKE CREATE ON DATABASE "{db_name}" FROM setjoin_app;')

    applied = run_apply(binary, app, owner)
    require(
        applied.returncode == 0
        and applied.stdout
        == f"pending (current=38 → target=39): {V039}\n  applied {V039}\ndatabase schema is now at version 39\n",
        f"unexpected V039 apply output: rc={applied.returncode} out={applied.stdout!r} err={applied.stderr!r}",
    )
    check_catalog(dsn, CATALOG)
    check_v039_state(owner)

    # Repeat apply is a no-op.
    repeat = run_apply(binary, app, owner)
    require(
        repeat.returncode == 0
        and repeat.stdout == "database schema is up to date (version 39)\n",
        f"repeat failed: {repeat.stdout!r}",
    )

    # Canonical reducer reload preserves signature, SECURITY INVOKER, and ACL.
    reducer = (ROOT / "sql/reducers/v039_exchange_trial_revocation_notify.sql").read_text(
        "utf-8"
    )
    standalone(owner, source=reducer)
    check_v039_state(owner)

    # Reprovision roles preserves invariants.
    reprov = run_apply(binary, app, owner, "provision-roles", "--yes")
    require(reprov.returncode == 0, f"provision-roles failed: {reprov.stderr!r}")
    check_v039_state(owner)

    # Negative drift probe: dropped trigger must fail check_v039_state.
    sql(owner, f"DROP TRIGGER {EXPECTED_TRIGGERS[0]} ON public.user_app_entitlements;")
    try:
        check_v039_state(owner)
    except AssertionError:
        pass
    else:
        raise AssertionError("check_v039_state must reject dropped V039 trigger")

    # Fresh install rehearsal through V039.
    load_owned_catalog(dsn, CATALOG)
    fresh = run_apply(binary, app, owner)
    require(
        fresh.returncode == 0
        and fresh.stdout == "database schema is up to date (version 39)\n",
        f"fresh V039 install failed: rc={fresh.returncode} out={fresh.stdout!r} err={fresh.stderr!r}",
    )
    check_catalog(dsn, CATALOG)
    check_v039_state(owner)


def main(binary):
    with exclusive_database() as dsn:
        key = hashlib.sha256(dsn.encode()).hexdigest()[:16]
        lockfile = Path(tempfile.gettempdir()) / f"gofree-mctl3-{key}.lock"
        with lockfile.open("a") as lock, tempfile.TemporaryDirectory(prefix="gofree-v039-") as tmp:
            fcntl.flock(lock, fcntl.LOCK_EX)
            app = runtime_dsn(dsn, "DB_APP_DSN", "setjoin_app")
            with migration_owner(dsn) as owner, preserve_database(dsn, Path(tmp)):
                rehearse(binary, dsn, owner, app)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))

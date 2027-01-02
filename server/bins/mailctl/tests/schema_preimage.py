"""Read or build the assigned CLI database under the current schema lineage."""

import contextlib
import fcntl
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import urllib.parse
from pathlib import Path

import all_mail_admission
import all_mail_upgrade as all_mail
import calendar_schedule_upgrade as scheduling
import compliance_hold as hold
import deleted_retention as retention
import mailbox_entitlement as mailbox
import retired_adapters as adapters
import retired_identity as identity
import rule_audit_admission
import rule_audit_upgrade as rule_audit
from backup_support import (
    clean_dsn,
    pg_env,
    preserve_database,
    reset_public_fixture,
    sql,
)
from direct_checks import CATALOG

ROOT = Path(__file__).resolve().parents[4]
MIGRATIONS = ROOT / "sql/dbschema"
SCHEMA_GENERATION = "setjoin.schema.v1.771"
LOCAL_PASS = "-- === SETJOIN_PROVISION_ROLES_DB_LOCAL_PASS ==="

# Gate SQL bodies, signatures and PL/pgSQL declarations resolved at CREATE
# time. References in deferred PL/pgSQL statements alone don't block replay.
REDUCER_MIN_VERSION = {
    # notes_pages and notes_notebooks row types
    "notes_attachments_list.sql": 12,
    "notes_publish.sql": 12,
    "mail_delegation_get.sql": 17,  # mailboxes.delegated_sent_policy
    # notes_notebook_members
    "notes_emit_scope_revoked.sql": 18,
    "notes_member_revoke.sql": 18,
    "notes_member_set.sql": 18,
    # Import batch, item and page source row types and SQL readers
    "notes_import_batch_json.sql": 21,
    "notes_import_batch_open.sql": 21,
    "notes_import_batch_run.sql": 21,
    "notes_import_finish.sql": 21,
    "notes_import_item_correct.sql": 21,
    "notes_import_item_open.sql": 21,
    "notes_import_item_resolve.sql": 21,
    "notes_import_origin.sql": 21,
    "mailbox_proxy_addresses.sql": 26,
    "ex13_17_18_19_routing_abp_journal.sql": 28,
    "blob_gc.sql": 29,  # blob_live_catalog also reads recoverable_item_versions
    "ex13_20_21_recoverable_quotas_pst.sql": 29,
    # All five need erp_company_memberships. Two also declare later row types.
    "erp_m0_company_tx.sql": 30,
    "erp_m4_w4_ops_cn_governance.sql": 30,
    "erp_phase2_migration_consolidation.sql": 30,
    "erp_m0_accounting_fiscal_parties.sql": 31,  # erp_journal_lines
    "erp_m1_m3_trade_inventory.sql": 32,  # erp_lots and erp_purchase_orders
    # V027 introduced the row types, but V036 checks the V035 wipe guard
    # before adding the enrollment columns used by its replacement.
    "ex13_09_11_ics_eas.sql": 36,
    "imap_batch_copy.sql": 37,
    "v038_nspi_gal_resolve.sql": 38,
    "v039_exchange_trial_revocation_notify.sql": 39,
}


@contextlib.contextmanager
def reducer_env(dsn, version):
    env = pg_env(dsn)
    if version == CATALOG[-1][0] or env.get("REDUCERS_ROOT"):
        yield env
        return

    # The dedicated V036 rehearsal supplies a pinned V035 source tree.
    source = Path(env.get("REDUCERS_ROOT") or ROOT) / "sql/reducers"
    if source.parent.is_symlink() or source.is_symlink():
        raise RuntimeError(f"linked reducer directory: {source}")
    with tempfile.TemporaryDirectory(prefix="gofree-mctl3-reducers-") as tmp:
        staged = Path(tmp) / "sql/reducers"
        staged.mkdir(parents=True)
        for path in source.glob("*.sql"):
            if path.is_symlink() or not path.is_file():
                raise RuntimeError(f"expected a regular reducer file: {path}")
            if REDUCER_MIN_VERSION.get(path.name, 1) <= version:
                shutil.copyfile(path, staged / path.name)
        yield env | {"REDUCERS_ROOT": tmp}


def require_fixture(dsn):
    name = urllib.parse.unquote(
        urllib.parse.urlsplit(clean_dsn(dsn)).path[1:], errors="strict"
    )
    if not (
        __debug__
        and dsn == os.environ.get("TEST_DB_DSN")
        and re.fullmatch(r"(?:gofree_\w+|\w+_test)", name)
        and sql(dsn, "SELECT current_database()") == name
        and sql(dsn, "SELECT to_regprocedure('public.mk_account(text)') IS NOT NULL")
        == "t"
    ):
        raise RuntimeError(
            "expected the assigned disposable TEST_DB_DSN with test fixtures"
        )


def advisory_lock(dsn, number):
    return held_lock(dsn, f"SELECT 'locked' FROM pg_advisory_lock(21322,{number});")


@contextlib.contextmanager
def held_lock(dsn, command):
    with subprocess.Popen(
        ["psql", clean_dsn(dsn), "-XwqAt", "-v", "ON_ERROR_STOP=1"],
        env=pg_env(dsn),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as lock:
        try:
            lock.stdin.write(f"SET statement_timeout='60s'; {command}\n")
            lock.stdin.flush()
            assert lock.stdout.readline().strip() == "locked"
            yield
        finally:
            lock.stdin.close()
            assert lock.wait(timeout=10) == 0


@contextlib.contextmanager
def migration_owner(dsn):
    """Never overwrite a login or password shared by another fixture."""
    require_fixture(dsn)
    target = urllib.parse.urlsplit(clean_dsn(dsn))
    owner = os.environ.get("TEST_OWNER_DSN")
    # Share the PG role fixture lock with pg/tests/rls_preflight.rs.
    with (
        open("/tmp/setjoin-test-dormant-owner.lock", "a") as guard,
        advisory_lock(dsn, 545),
    ):
        fcntl.flock(guard, fcntl.LOCK_EX)
        temporary = not owner
        if temporary:
            if (
                sql(
                    dsn,
                    """SELECT NOT rolcanlogin AND rolpassword IS NULL
                   FROM pg_authid WHERE rolname='setjoin_owner'""",
                )
                != "t"
            ):
                raise RuntimeError("existing owner login requires TEST_OWNER_DSN")
            password = secrets.token_hex(24)
            host = target.netloc.rsplit("@", 1)[-1]
            owner = target._replace(netloc=f"setjoin_owner:{password}@{host}").geturl()
        info = urllib.parse.urlsplit(clean_dsn(owner))
        assert info.username == "setjoin_owner"
        assert (info.hostname, info.port, info.path, info.query) == (
            target.hostname,
            target.port,
            target.path,
            target.query,
        )
        database = urllib.parse.unquote(target.path[1:])
        previous = sql(
            dsn,
            "SELECT quote_ident(pg_get_userbyid(datdba)) FROM pg_database "
            "WHERE datname=current_database()",
        )
        if temporary:
            # Pass the ephemeral credential only on stdin, never in argv.
            subprocess.run(
                ["psql", clean_dsn(dsn), "-Xwq", "-v", "ON_ERROR_STOP=1"],
                env=pg_env(dsn),
                input=f"ALTER ROLE setjoin_owner LOGIN PASSWORD '{password}';\n",
                text=True,
                capture_output=True,
                check=True,
            )
        try:
            assert (
                sql(
                    owner,
                    """SELECT current_user=session_user AND current_user='setjoin_owner'
                   AND NOT rolsuper AND NOT rolbypassrls FROM pg_roles
                   WHERE rolname=current_user""",
                )
                == "t"
            )
            sql(dsn, f'ALTER DATABASE "{database}" OWNER TO setjoin_owner')
            try:
                yield owner
            finally:
                sql(dsn, f'ALTER DATABASE "{database}" OWNER TO {previous}')
        finally:
            if temporary:
                sql(dsn, "ALTER ROLE setjoin_owner NOLOGIN PASSWORD NULL")


def load_owned_catalog(
    dsn,
    catalog,
    *,
    v002_routines=False,
    v002_wrapper=False,
    v003_hold=False,
    v004_adapters=False,
    v005_identity=False,
    v006_retention=False,
    calendar_predecessor=False,
    mail_predecessor=False,
    rule_predecessor=False,
    local_grants=None,
):
    # Build the requested prefix using the installer's dedicated DDL ownership.
    # Canonical reducers supply the baseline and fixture deltas ship their
    # forward SQL. Cluster-global roles were provisioned by the test loader.
    if local_grants is None:
        roles = (ROOT / "scripts/provision-roles.sql").read_text(encoding="utf-8")
        _, local_grants = roles.split(LOCAL_PASS)
    reset_public_fixture(dsn)

    def load(*args, stdin=None):
        subprocess.run(
            ["psql", clean_dsn(dsn), "-Xwq", "-v", "ON_ERROR_STOP=1", *args],
            env=pg_env(dsn) | {"PGOPTIONS": "-c client_min_messages=warning"},
            cwd=MIGRATIONS,
            input=stdin,
            stdout=subprocess.DEVNULL,
            text=True,
            check=True,
        )

    load("--single-transaction", "--file", "-", stdin=local_grants)
    for _, filename in catalog:
        load("--single-transaction", "--file", str(MIGRATIONS / filename))
    if mail_predecessor:
        if catalog[-1][0] != 9:
            raise AssertionError("V010 bootstrap needs an empty V009 catalog")
        all_mail_admission.bootstrap(dsn)
    if rule_predecessor:
        if catalog[-1][0] != 10:
            raise AssertionError("V011 bootstrap needs an empty V010 catalog")
        rule_audit_admission.bootstrap(dsn)
    if v002_wrapper and catalog[-1][0] == 2:
        mailbox.bootstrap(dsn)
    if v003_hold and catalog[-1][0] == 3:
        hold.bootstrap(dsn)
    if v004_adapters and catalog[-1][0] == 4:
        adapters.bootstrap(dsn)
    if v005_identity and catalog[-1][0] == 5:
        identity.bootstrap(dsn)
    # Reproduce the fresh install grant phase before reducer replay.
    load("--single-transaction", "--file", "-", stdin=local_grants)
    target = urllib.parse.urlsplit(clean_dsn(dsn))
    with reducer_env(dsn, catalog[-1][0]) as env:
        subprocess.run(
            ["bash", str(ROOT / "scripts/reload-reducers.sh")],
            env=env
            | {
                "DB_NAME": urllib.parse.unquote(target.path[1:]),
                "DB_HOST": target.hostname,
                "DB_PORT": str(target.port),
                "DB_USER": urllib.parse.unquote(target.username),
            },
            stdout=subprocess.DEVNULL,
            check=True,
        )

    # HEAD replay also replaces helpers on prefixes without a legacy wrapper
    # or SCIM writer. Restore those helpers without reviving retired entry points.
    before_v020 = catalog[-1][0] < 20 <= CATALOG[-1][0]

    def restore_predecessor(path, include_legacy):
        if include_legacy:
            load("--single-transaction", "--file", str(path))
        elif before_v020:
            _, helpers = path.read_text(encoding="utf-8").split(
                "-- Pre-V020 helpers retained after the retirement."
            )
            load("--single-transaction", stdin=helpers)

    restore_predecessor(mailbox.ROUTINES_PREDECESSOR, v002_routines)
    if before_v020 and not v002_routines:
        # V003+ preimages have always used the Notes-era gate after replay.
        gate = mailbox.routine_definition(
            mailbox.V012.read_text(encoding="utf-8"), mailbox.ENTITLEMENT_SIG
        )
        load(stdin=gate.group())
    if v002_wrapper:
        load("--single-transaction", "--file", str(mailbox.PREDECESSOR))
    if v003_hold:
        load("--single-transaction", "--file", str(hold.PREDECESSOR))
    if v004_adapters:
        load("--single-transaction", "--file", str(adapters.PREDECESSOR))
    restore_predecessor(identity.PREDECESSOR, v005_identity)
    load("--single-transaction", "--file", "-", stdin=local_grants)
    if v006_retention:
        # Restore V006 grants after the current worker-only provisioning pass.
        load("--single-transaction", "--file", str(retention.PREDECESSOR))
    if catalog[-1][0] < 19 <= CATALOG[-1][0]:
        for definition in scheduling.replay_pre_v019():
            load(stdin=definition)
    if catalog[-1][0] < 36 <= CATALOG[-1][0]:
        if not v006_retention:
            load(stdin=retention.replay_pre_v036())
        load(stdin=all_mail.replay_pre_v036())
    if calendar_predecessor:
        load("--single-transaction", "--file", str(scheduling.PREDECESSOR))
    if mail_predecessor:
        load("--single-transaction", "--file", str(all_mail.PREDECESSOR))
    if rule_predecessor:
        load("--single-transaction", "--file", str(rule_audit.PREDECESSOR))
    # Narrow handover of the freshly replayed fixture. Preserve extension
    # members and the worker-owned definers installed by provisioning.
    load(
        stdin="""DO $fixture$
DECLARE
    object record;
BEGIN
    IF EXISTS (SELECT FROM public.users)
       OR NOT EXISTS (SELECT FROM pg_database WHERE datname=current_database()
          AND datdba='setjoin_owner'::regrole)
    THEN RAISE EXCEPTION 'fixture must be a fresh owner database';
    END IF;
    FOR object IN
        SELECT c.oid::regclass AS name,
          CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW'
              WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END AS kind
        FROM pg_catalog.pg_class c
        WHERE c.relnamespace='public'::regnamespace
          AND c.relowner=current_user::regrole
          AND c.relkind IN ('p','r','v','m','S')
          AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid='pg_class'::regclass
               AND d.objid=c.oid AND (d.deptype='e' OR (c.relkind='S' AND d.deptype IN ('a','i'))))
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO setjoin_owner', object.kind, object.name);
    END LOOP;
    FOR object IN
        SELECT p.oid::regprocedure AS name FROM pg_catalog.pg_proc p
        WHERE p.pronamespace='public'::regnamespace
          AND p.proowner=current_user::regrole
          AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid='pg_proc'::regclass
               AND d.objid=p.oid AND d.deptype='e')
    LOOP
        EXECUTE format('ALTER ROUTINE %s OWNER TO setjoin_owner', object.name);
    END LOOP;
    FOR object IN
        SELECT t.oid::regtype AS name FROM pg_catalog.pg_type t
        WHERE t.typnamespace='public'::regnamespace AND t.typowner=current_user::regrole
          AND (t.typtype IN ('e','d','r') OR t.typrelid IN (SELECT oid FROM pg_class WHERE relkind='c'))
          AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid='pg_type'::regclass
               AND d.objid=t.oid AND d.deptype='e')
    LOOP
        EXECUTE format('ALTER TYPE %s OWNER TO setjoin_owner', object.name);
    END LOOP;
END
$fixture$;
"""
    )


def check_catalog(dsn, catalog):
    versions = sql(
        dsn, "SELECT json_agg(version ORDER BY version) FROM public.schema_migrations"
    )
    assert json.loads(versions) == [version for version, _ in catalog], versions
    retired = sql(
        dsn,
        """SELECT count(*) FROM pg_catalog.pg_class
        WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p')
          AND relname IN ('mail_recovery_ledger','mail_recovery_quarantine_artifacts',
                          'mail_recovery_upload_chunks','mail_recovery_upload_items',
                          'mail_recovery_upload_sessions','mail_recovery_incident_accounts',
                          'mail_recovery_incidents','continuity_client_witnesses')""",
    )
    assert retired == "0", retired
    assert (
        sql(
            dsn,
            """SELECT pg_catalog.obj_description(
        'public.schema_migrations'::regclass, 'pg_class')""",
        )
        == SCHEMA_GENERATION
    )


def owner_refusals(binary, dsn, owner):
    """A current ledger must not bypass the lock or failed owner checks."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("DB_", "MAILCTL_", "TEST_"))
    }

    def refused(action, reason, **credentials):
        proc = subprocess.run(
            [binary, "schema", action, "--yes"],
            env=env | credentials,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert proc.returncode == 1 and not proc.stdout
        assert reason in proc.stderr, proc.stderr

    refused("apply", "direct DB_OWNER_DSN", DB_DSN=dsn)
    refused("apply", "setjoin_owner", DB_OWNER_DSN=dsn)
    url = urllib.parse.urlsplit(owner)
    host = url.hostname if ":" not in url.hostname else f"[{url.hostname}]"
    pooled = url._replace(netloc=f"setjoin_owner@{host}:6432").geturl()
    refused("apply", "direct setjoin_owner", DB_OWNER_DSN=pooled)
    refused("apply", "separate setjoin_app", DB_OWNER_DSN=owner, DB_DSN=owner)
    with advisory_lock(dsn, 21840):
        for action in ("apply", "provision-roles"):
            refused(action, "schema migration lock is held", DB_OWNER_DSN=owner)
        refused(
            "apply",
            "schema migration lock is held",
            DB_OWNER_DSN=pooled,
            DB_DIRECT_OWNER_DSN=owner,
        )

    # A gap with unchanged MAX and a phantom version are both corrupt.
    for bad in (0, CATALOG[-1][0] + 1):
        sql(dsn, f"INSERT INTO schema_migrations(version) VALUES ({bad})")
        try:
            reason = "ahead" if bad > CATALOG[-1][0] else "invalid schema ledger"
            refused("apply", reason, DB_OWNER_DSN=owner)
        finally:
            sql(dsn, f"DELETE FROM schema_migrations WHERE version={bad}")
    sql(dsn, "COMMENT ON TABLE public.schema_migrations IS NULL")
    try:
        for action in ("apply", "provision-roles"):
            refused(
                action, "unsupported database schema generation", DB_OWNER_DSN=owner
            )
    finally:
        sql(dsn, f"COMMENT ON TABLE public.schema_migrations IS '{SCHEMA_GENERATION}'")
    if len(CATALOG) > 2:
        version = CATALOG[1][0]
        ledger = "public.schema_migrations"
        saved = sql(
            dsn, f"SELECT row_to_json(m) FROM {ledger} m WHERE version={version}"
        )
        sql(dsn, f"DELETE FROM {ledger} WHERE version={version}")
        try:
            refused("apply", "invalid schema ledger", DB_OWNER_DSN=owner)
        finally:
            escaped = saved.replace("'", "''")
            sql(
                dsn,
                f"INSERT INTO {ledger} SELECT * FROM json_populate_record(NULL::{ledger}, '{escaped}')",
            )


def installed_probes(dsn, owner, checks, version):
    checks.installed(dsn, owner)
    with advisory_lock(dsn, 21840):
        checks.probe(owner, failure=f"V{version:03d} operator lock")
    with held_lock(
        dsn,
        "BEGIN; LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE; "
        "SELECT 'locked';",
    ):
        # A raised lock timeout would hit statement_timeout (57014) first.
        checks.probe(
            owner,
            "SET LOCAL statement_timeout = '1s'; SET LOCAL lock_timeout = '150ms';",
            "55P03",
        )
        checks.concurrent_read(owner)


def exercise_upgrades(binary, dsn, pending, exercise):
    """Keep each retirement predecessor when the latest catalog advances."""
    require_fixture(dsn)
    check_catalog(dsn, CATALOG)
    product = mailbox.product(CATALOG)
    v004 = product and len(CATALOG) >= 4
    v005 = product and len(CATALOG) >= 5
    v006 = product and len(CATALOG) >= 6
    v007 = product and len(CATALOG) >= 7
    v008 = product and len(CATALOG) >= 8
    v009 = product and len(CATALOG) >= 9
    v010 = product and len(CATALOG) >= 10
    v011 = product and len(CATALOG) >= 11
    prefixes = []
    if product:
        mailbox.check_sources(v012=len(CATALOG) >= 12)
        prefixes.append(CATALOG[:2])
        fresh = mailbox.snapshot(dsn)["routines"]
        assert len(fresh) == 5 and all(r[0] != "check_app_entitlement" for r in fresh)
    if v004:
        assert CATALOG[3] == (4, hold.V004)
        prefixes.append(CATALOG[:3])
        hold.routines(dsn, installed=False)
    if v005:
        assert CATALOG[4] == (5, adapters.V005)
        prefixes.insert(0, CATALOG[:1])
        prefixes.append(CATALOG[:4])
        adapters.routines(dsn, installed=False, applied=True)
    if v006:
        assert CATALOG[5] == (6, identity.V006)
        prefixes.append(CATALOG[:5])
        identity.routines(dsn, installed=False, applied=True)
    if v007:
        assert CATALOG[6] == (7, retention.V007)
        prefixes.append(CATALOG[:6])
    if v008:
        if CATALOG[7] != (8, "V008__continuous_calendar_windows.sql"):
            raise AssertionError("V008 catalog mismatch")
        prefixes.append(CATALOG[:7])
    if v009:
        if CATALOG[8] != (9, "V009__calendar_availability.sql"):
            raise AssertionError("V009 catalog mismatch")
        prefixes.append(CATALOG[:8])
    if v010:
        if CATALOG[9] != (10, all_mail.MIGRATION.name):
            raise AssertionError("V010 catalog mismatch")
        all_mail.check_sources()
        prefixes.append(CATALOG[:9])
    if v011:
        if CATALOG[10] != (11, rule_audit.MIGRATION.name):
            raise AssertionError("V011 catalog mismatch")
        rule_audit.check_sources()
        prefixes.append(CATALOG[:10])
    if product and len(CATALOG) >= 36:
        prefixes.append(CATALOG[:35])
    current = next(c for c in pending if c["name"] == "schema-apply-current")
    empty = next(c for c in pending if c["name"] == "schema-missing-baseline")
    behind = [c for c in pending if c.get("schema") == "behind"]
    if len(CATALOG) > 1:
        if CATALOG[:-1] not in prefixes:
            prefixes.append(CATALOG[:-1])
        cases = {case["name"]: case for case in behind}
        assert len(cases) == len(behind)
        rollback = cases.pop("schema-rollback")
        assert rollback["schema_fault"]
        apply = cases.pop("schema-apply")
        yes = cases.pop("schema-yes")
        # Pin the failing step to the same predecessor as its successful retry.
        # Each success consumes one preimage, irrespective of inventory order.
        paths = (
            (True, [*cases.values(), rollback], apply),
            (False, [rollback] if v004 else [], yes),
        )
    else:
        assert not behind
        paths = ()
    with (
        tempfile.TemporaryDirectory(prefix="gofree-mctl3-upgrade-") as tmp,
        migration_owner(dsn) as owner,
        preserve_database(dsn, Path(tmp)),
    ):
        if not behind:
            # A one-entry catalog has no predecessor. The ordinary test loader
            # leaves its tables owned by the fixture administrator. Exercise the
            # real no-op and refusal paths on a fresh, installer-owned database.
            load_owned_catalog(dsn, CATALOG)
            check_catalog(dsn, CATALOG)
        for prefix in prefixes:
            start = prefix[-1][0]
            versions = [v for v, _ in CATALOG[len(prefix) :]]
            # The historical V001 install exercises one real forward apply.
            # Its earlier steps commit independently, so inject failures only
            # on the immediate predecessor of each retirement.
            trials = ((True, [], apply),) if start == 1 else paths
            for historical, checks, success in trials:
                old_entitlements = product and start <= 2
                wrapper = old_entitlements and historical
                legacy = v004 and (start < 3 or (start == 3 and historical))
                # V001 supplies the backfill even with current-only V004
                # replay. Restore the two adapters on both V002/V003 inputs.
                old_adapters = v005 and (start < 4 or (start == 4 and historical))
                old_identity = v006 and (start < 5 or (start == 5 and historical))
                check_retention = v007 and start == 6
                old_retention = check_retention and historical
                check_scheduling = (v008 and start == 7) or (v009 and start == 8)
                check_mail = v010 and start == 9
                check_rule = v011 and start == 10
                load_owned_catalog(
                    dsn,
                    prefix,
                    v002_routines=old_entitlements,
                    v002_wrapper=wrapper,
                    v003_hold=legacy,
                    v004_adapters=old_adapters,
                    v005_identity=old_identity,
                    v006_retention=old_retention,
                    calendar_predecessor=check_scheduling and historical,
                    mail_predecessor=check_mail and historical,
                    rule_predecessor=check_rule and historical,
                )
                check_catalog(dsn, prefix)
                if start == 35:
                    # V035 needs the standalone GC helpers, but must retain
                    # the old partnership routines until V036 applies.
                    assert (
                        sql(
                            dsn,
                            """SELECT to_regprocedure('public.blob_gc_lock_key(text)')
                                      IS NOT NULL AND NOT EXISTS (
                                SELECT FROM pg_catalog.pg_proc
                                WHERE pronamespace = 'public'::regnamespace
                                  AND proname = 'eas_partnership_apply_bound')""",
                        )
                        == "t"
                    ), "V035 reducer replay crossed the V036 boundary"
                if product:
                    before = mailbox.snapshot(dsn)
                    names = [row[0] for row in before["routines"]]
                    assert names.count("check_app_entitlement") == int(wrapper)
                    assert len(names) == 5 + int(wrapper)
                if v004:
                    holds = hold.routines(dsn, legacy=legacy)
                if wrapper and start == 2:
                    installed_probes(dsn, owner, mailbox, 3)
                if legacy and start == 3:
                    installed_probes(dsn, owner, hold, 4)
                if v005:
                    # The timer fixture needs an empty database. Its own
                    # retirement already ran on the V005 predecessor.
                    adapters.seed(dsn, legacy=old_adapters)
                if v006:
                    identity.seed(dsn, legacy=old_identity)
                    if check_retention:
                        retention.seed(dsn)
                        mail = retention.snapshot(
                            dsn, legacy=old_retention, version=start
                        )
                    people = identity.snapshot(
                        dsn, legacy=old_identity, applied=start > 5
                    )
                    if start == 5 and historical:
                        installed_probes(dsn, owner, identity, 6)
                if v005:
                    original = adapters.snapshot(
                        dsn, legacy=old_adapters, applied=start > 4
                    )
                    if start == 4 and historical:
                        installed_probes(dsn, owner, adapters, 5)
                if check_scheduling:
                    calendar = scheduling.snapshot(
                        dsn, version=start, historical=historical
                    )
                if check_mail:
                    inbox = all_mail.snapshot(dsn, version=9, historical=historical)
                    if historical:
                        all_mail_admission.installed(owner)
                        with advisory_lock(dsn, 21840):
                            all_mail_admission.exercise(
                                owner, "", "operator lock unavailable"
                            )
                if check_rule:
                    rules_pre = rule_audit.snapshot(
                        dsn, version=10, historical=historical
                    )
                    if historical:
                        rule_audit_admission.installed(owner)
                        with advisory_lock(dsn, 21840):
                            rule_audit_admission.exercise(
                                owner, "", "operator lock unavailable"
                            )
                for case in [*checks, success]:
                    check_catalog(dsn, prefix)
                    step = dict(case, schema_from=start)
                    if start == 3 and legacy and case.get("schema_fault"):
                        step["retiring_oids"] = [int(holds["old"]["routine"]["oid"])]
                    if start == 4 and v005 and case.get("schema_fault"):
                        oids = adapters.retiring_oids(original)
                        assert len(oids) == (3 if historical else 1)
                        step["retiring_oids"] = oids
                    if start == 5 and v006 and case.get("schema_fault"):
                        oids = identity.retiring_oids(people)
                        assert len(oids) == (2 if historical else 1)
                        step["retiring_oids"] = oids
                    if check_retention and case.get("schema_fault"):
                        step["retention_oid"] = mail["functions"][retention.SWEEP][
                            "oid"
                        ]
                    if check_scheduling and case.get("schema_fault"):
                        found = calendar["functions"]
                        step["calendar_find_oid"] = found[scheduling.FIND]["oid"]
                        step["calendar_avail_oid"] = found.get(
                            scheduling.AVAIL, {}
                        ).get("oid")
                    if check_mail and case.get("schema_fault"):
                        step["all_mail_query_oid"] = inbox["routines"][
                            "jmap_email_query"
                        ]["oid"]
                    if check_rule and case.get("schema_fault"):
                        step["rule_audit_oids"] = {
                            name: data["oid"]
                            for name, data in rules_pre["routines"].items()
                        }
                    exercise(step, owner)
                    applied = case is success
                    if product:
                        mailbox.verify_step(dsn, before, versions if applied else [])
                    if v004:
                        remaining = {"current": holds["current"]} if applied else holds
                        observed = hold.routines(dsn, legacy=legacy and not applied)
                        assert observed == remaining
                    if v005 and start <= 4:
                        adapters.verify_step(dsn, original, applied)
                    elif v005:
                        retained = adapters.snapshot(dsn, legacy=False, applied=True)
                        assert retained["routines"] == original["routines"]
                        before_ver = max(row["version"] for row in original["ledger"])
                        after_ver = max(row["version"] for row in retained["ledger"])
                        assert (
                            adapters.strip_forward_columns(
                                retained["data"], before_ver, after_ver
                            )
                            == original["data"]
                        )
                    if v006:
                        identity.verify_step(dsn, people, versions if applied else [])
                    if check_retention:
                        retention.verify_step(
                            dsn,
                            mail,
                            legacy=old_retention,
                            applied=applied,
                            start=start,
                            latest=CATALOG[-1][0],
                        )
                    if check_scheduling:
                        scheduling.verify_step(
                            dsn,
                            calendar,
                            latest=CATALOG[-1][0],
                            historical=historical,
                            applied=applied,
                        )
                    if check_mail:
                        all_mail.verify_step(
                            dsn,
                            inbox,
                            historical=historical,
                            applied=applied,
                            latest=CATALOG[-1][0],
                        )
                    if check_rule:
                        rule_audit.verify_step(
                            dsn,
                            rules_pre,
                            historical=historical,
                            applied=applied,
                            latest=CATALOG[-1][0],
                        )
                    check_catalog(dsn, CATALOG if applied else prefix)
                if check_retention:
                    # The current-target CLI reprovisions even with no pending step.
                    installed = retention.snapshot(dsn, legacy=False)
                    exercise(current, owner)
                    assert retention.snapshot(dsn, legacy=False) == installed
                    check_catalog(dsn, CATALOG)
                if check_scheduling:
                    installed = scheduling.snapshot(dsn, version=CATALOG[-1][0])
                    exercise(current, owner)
                    if scheduling.snapshot(dsn, version=CATALOG[-1][0]) != installed:
                        raise AssertionError("scheduling snapshot mismatch")
                    check_catalog(dsn, CATALOG)
                if check_mail:
                    installed = all_mail.snapshot(dsn, version=CATALOG[-1][0])
                    exercise(current, owner)
                    if all_mail.snapshot(dsn, version=CATALOG[-1][0]) != installed:
                        raise AssertionError("V010 replay changed the installed query")
                    check_catalog(dsn, CATALOG)
                if check_rule:
                    installed_rules = rule_audit.snapshot(dsn, version=CATALOG[-1][0])
                    exercise(current, owner)
                    if (
                        rule_audit.snapshot(dsn, version=CATALOG[-1][0])
                        != installed_rules
                    ):
                        raise AssertionError(
                            "V011 replay changed installed rule routines"
                        )
                    check_catalog(dsn, CATALOG)
        owner_refusals(binary, dsn, owner)
        exercise(empty, owner)
        stamps = (
            "SELECT version, applied_at FROM public.schema_migrations ORDER BY version"
        )
        before = sql(dsn, stamps)
        if product:
            current_catalog = mailbox.snapshot(dsn)
        if v004:
            terminal = hold.routines(dsn)
        if v005:
            final = adapters.snapshot(dsn, legacy=False, applied=True)
        if v006:
            final_people = identity.snapshot(dsn, legacy=False, applied=True)
        if v010:
            last_mail = all_mail.snapshot(dsn, version=CATALOG[-1][0])
        if v011:
            last_rules = rule_audit.snapshot(dsn, version=CATALOG[-1][0])
        exercise(current, owner)
        assert sql(dsn, stamps) == before
        if product:
            mailbox.verify_step(dsn, current_catalog, [])
        if v004:
            assert hold.routines(dsn) == terminal
        if v005:
            assert adapters.snapshot(dsn, legacy=False, applied=True) == final
        if v006:
            assert identity.snapshot(dsn, legacy=False, applied=True) == final_people
        if v010 and all_mail.snapshot(dsn, version=CATALOG[-1][0]) != last_mail:
            raise AssertionError("final V010 snapshot changed")
        if v011 and rule_audit.snapshot(dsn, version=CATALOG[-1][0]) != last_rules:
            raise AssertionError("final V011 snapshot changed")
        check_catalog(dsn, CATALOG)
    require_fixture(dsn)
    check_catalog(dsn, CATALOG)

"""Build the actual previous catalog on the assigned disposable CLI fixture."""

import json
import os
import re
import subprocess
import tempfile
import urllib.parse
from pathlib import Path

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
LOCAL_PASS = "-- === SETJOIN_PROVISION_ROLES_DB_LOCAL_PASS ==="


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


def load_previous(dsn):
    # Replay with the loader's transaction boundaries. Today's reducers do not
    # belong in a historical database. Cluster-global roles are already present.
    roles = (ROOT / "scripts/provision-roles.sql").read_text(encoding="utf-8")
    _, local = roles.split(LOCAL_PASS)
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

    load(stdin=local)
    for version, filename in CATALOG[:-1]:
        flags = ["--single-transaction"] if version >= 333 else []
        load(*flags, "--file", filename)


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
    assert retired == ("8" if catalog[-1][0] < 333 else "0"), retired


def exercise_upgrades(dsn, pending, exercise):
    """Check, cancel and fail on one predecessor. Each successful apply consumes it."""
    require_fixture(dsn)
    check_catalog(dsn, CATALOG)
    successes = {"schema-apply", "schema-yes"}
    assert successes.issubset(case["name"] for case in pending)
    with (
        tempfile.TemporaryDirectory(prefix="gofree-mctl3-upgrade-") as tmp,
        preserve_database(dsn, Path(tmp)),
    ):
        rebuild = True
        for case in sorted(pending, key=lambda c: c["name"] in successes):
            if rebuild:
                load_previous(dsn)
            check_catalog(dsn, CATALOG[:-1])
            exercise(case)
            rebuild = case["name"] in successes
            check_catalog(dsn, CATALOG if rebuild else CATALOG[:-1])
    require_fixture(dsn)
    check_catalog(dsn, CATALOG)

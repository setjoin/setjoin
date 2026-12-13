"""Direct database process tests require an explicit disposable DSN."""

import argparse
import base64
import contextlib
import copy
import fcntl
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

from backup_support import reset_public_fixture
from db_snapshot import diff, snapshot
from direct_cases import cases
from direct_checks import SCHEMA_LATEST, verify
from push_service import Service

HERE = Path(__file__).resolve().parent


def sql(statement):
    return subprocess.check_output(
        [
            "psql",
            DSN,
            "-XAt",
            "--set",
            "VERBOSITY=terse",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            statement,
        ],
        text=True,
    ).strip()


OFFICE_SHIMS = (
    "public.office_app_revision_record(uuid,bigint,text,uuid,text,text,jsonb,jsonb)",
    "public.office_provider_policy_set(bigint,text,boolean,boolean,text,text,jsonb,text)",
)


def office_shims():
    identities = ", ".join(
        f"to_regprocedure('{signature}')" for signature in OFFICE_SHIMS
    )
    return sql(f"""SELECT oid, proowner::regrole FROM pg_proc
        WHERE oid IN ({identities}) ORDER BY oid""").splitlines()


def assert_worker_shims(rows):
    assert [row.split("|")[1] for row in rows] == [
        "setjoin_worker",
        "setjoin_worker",
    ], rows


def prepare_schema(case, v314_preimage):
    ledger = "public.schema_migrations"
    where = f"WHERE version = {SCHEMA_LATEST}" if case["schema"] == "behind" else ""
    saved = sql(f"SELECT json_agg(t ORDER BY version) FROM {ledger} t {where}")
    assert saved, f"missing schema migration fixture rows: {where}"
    setup = []
    restore = []
    if case["schema"] == "behind" and SCHEMA_LATEST == 318:
        # A V317 preimage still has this column, including on a retry after rollback.
        setup.append(
            "ALTER TABLE public.users ADD COLUMN webauthn_credentials jsonb NOT NULL DEFAULT '[]'"
        )
        restore.append(
            "ALTER TABLE public.users DROP COLUMN IF EXISTS webauthn_credentials RESTRICT"
        )
    if v314_preimage:
        # An installed V313 has both worker-owned tombstones before V314 is applied.
        for signature in OFFICE_SHIMS:
            setup.append(f"""CREATE FUNCTION {signature} RETURNS jsonb LANGUAGE plpgsql
                SECURITY DEFINER SET search_path=pg_catalog,public AS $$
                BEGIN RAISE EXCEPTION 'retired' USING ERRCODE='BZ324'; END; $$""")
            setup.append(
                f"SELECT public.apply_worker_ownership('{signature}'::regprocedure)"
            )
            restore.append(f"DROP FUNCTION IF EXISTS {signature}")
    if case.get("schema_fault"):
        setup.extend(
            [
                """CREATE FUNCTION gofree_mctl3_schema_fail() RETURNS trigger LANGUAGE plpgsql
               AS $$ BEGIN RAISE EXCEPTION 'fixture migration failure'; END $$""",
                f"""CREATE TRIGGER gofree_mctl3_schema_fail BEFORE INSERT ON {ledger}
                FOR EACH ROW EXECUTE FUNCTION gofree_mctl3_schema_fail()""",
            ]
        )
        restore.extend(
            [
                f"DROP TRIGGER gofree_mctl3_schema_fail ON {ledger}",
                "DROP FUNCTION gofree_mctl3_schema_fail()",
            ]
        )
    setup.append(f"DELETE FROM {ledger} {where}")
    saved = saved.replace("'", "''")
    restore.append(f"""INSERT INTO {ledger}
        SELECT * FROM json_populate_recordset(NULL::{ledger}, '{saved}')
        ON CONFLICT (version) DO UPDATE SET applied_at = EXCLUDED.applied_at""")
    sql("BEGIN; " + "; ".join(setup) + "; COMMIT")
    return "BEGIN; " + "; ".join(restore) + "; COMMIT"


@contextlib.contextmanager
def fixture(case):
    root = tempfile.TemporaryDirectory(prefix="gofree-mctl3-cli-")
    case["root"] = root.name
    for path, content in case.get("files", {}).items():
        target = Path(root.name) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, dict):
            target.write_bytes(base64.b64decode(content["base64"]))
        else:
            target.write_text(content.replace("{ROOT}", root.name))
        target.chmod(0o600)
    backup = None
    if case["args"][0] == "bootstrap-admin":
        assert sql("SELECT count(*) FROM users") == "0", (
            "bootstrap fixture requires an empty assigned database"
        )
        with tempfile.NamedTemporaryFile(
            prefix="gofree-mctl3-bootstrap-", suffix=".dump", delete=False
        ) as saved:
            backup = Path(saved.name)
        try:
            subprocess.run(
                ["pg_dump", DSN, "-Fc", "-f", backup], check=True, capture_output=True
            )
        except BaseException:
            backup.unlink()
            raise
    if case.get("bootstrap_repeat"):
        sql(
            "SELECT ensure_default_admin('operator@gofree-mctl3.test','$2a$10$abcdefghijklmnopqrstuu0123456789012345678901234567890')"
        )
    if case.get("bootstrap_fault"):
        sql(
            "UPDATE admin_role_groups SET name='MCTL3 hidden Super Admin' WHERE name='Super Admin' AND is_builtin"
        )
    if case["args"][0] == "scim":
        sql(
            "INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state) VALUES ('scim:gofree-mctl3','MCTL3 fixture','scim','{\"provision\":true,\"stable_immutable_subject\":true}','active')"
        )
    if case.get("token_seed"):
        sql(
            "INSERT INTO scim_tokens(id,name,source_id,token_hash,token_lookup_hash,created_at,last_used_at,expires_at,revoked_at,deletion_policy,created_by) SELECT 9900000+n, CASE WHEN n=1 THEN 'a-very-long-token-name-for-truncate' ELSE 'token-'||n END, id, '$2a$10$abcdefghijklmnopqrstuu0123456789012345678901234567890', repeat(n::text,64), '2020-01-02T03:04:05Z', CASE WHEN n=2 THEN '2020-02-03T04:05:06Z'::timestamptz END, CASE WHEN n=3 THEN '2000-01-01Z'::timestamptz WHEN n=4 THEN '2100-01-01Z'::timestamptz END, CASE WHEN n=5 THEN '2021-01-01Z'::timestamptz END, CASE WHEN n%2=0 THEN 'hard' ELSE 'soft' END,'mailctl' FROM identity_sources CROSS JOIN generate_series(1,5) n WHERE source_key='scim:gofree-mctl3'"
        )
    if case.get("source_state"):
        sql(
            "UPDATE identity_sources SET state='paused' WHERE source_key='scim:gofree-mctl3'"
        )
    if case.get("users"):
        sql(
            "INSERT INTO domains(id,name) VALUES (9900200,'gofree-mctl3.test'); INSERT INTO users(id,username,email,domain_id,display_name) VALUES (9900201,'alice','alice@gofree-mctl3.test',9900200,'Alice'),(9900202,'bob','bob@gofree-mctl3.test',9900200,'Bob')"
        )
        if case["args"][0] == "smime":
            sql(
                "INSERT INTO user_smime_certs(user_id,label,cert_pem,private_key_enc,is_default) VALUES (9900201,'seed','seed-cert',pgp_sym_encrypt('seed-key','mctl3-fixture-encryption'),true),(9900202,'seed','seed-cert',pgp_sym_encrypt('seed-key','mctl3-fixture-encryption'),true)"
            )
    if case.get("push_devices"):
        sql(
            "INSERT INTO push_devices(id,user_id,push_provider,push_token_enc,revoked_at) VALUES (9900301,9900201,'hms',pgp_sym_encrypt('fixture-device-alice-hms','mctl3-fixture-encryption'),NULL),(9900302,9900201,'fcm',pgp_sym_encrypt('fixture-device-alice-fcm','mctl3-fixture-encryption'),NULL),(9900303,9900201,'hms',pgp_sym_encrypt('fixture-device-revoked','mctl3-fixture-encryption'),now()),(9900304,9900202,'hms',pgp_sym_encrypt('fixture-device-bob','mctl3-fixture-encryption'),NULL)"
        )
    if case.get("extra_fcm"):
        sql(
            "INSERT INTO push_devices(id,user_id,push_provider,push_token_enc) VALUES (9900307,9900201,'fcm',pgp_sym_encrypt('fixture-device-alice-fcm2','mctl3-fixture-encryption'))"
        )
    if case.get("corrupt_device"):
        sql(
            "UPDATE push_devices SET push_token_enc=pgp_sym_encrypt('fixture-device-corrupt','wrong-key') WHERE id=9900301 AND user_id=9900201"
        )
    if case.get("smime_fault"):
        sql(
            "CREATE FUNCTION gofree_mctl3_smime_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture set-default failure'; END $$; CREATE TRIGGER gofree_mctl3_smime_fail BEFORE UPDATE OF is_default ON user_smime_certs FOR EACH ROW EXECUTE FUNCTION gofree_mctl3_smime_fail()"
        )
    config_saved = None
    if case.get("assist"):
        config_saved = sql(
            "SELECT COALESCE(json_agg(t),'[]') FROM system_config t WHERE key LIKE 'assist.%'"
        )
        endpoint = (
            "https://user:secret@assist.example:8443/v1?token=secret"
            if case["assist"] is True
            else "file:///etc/passwd"
        )
        sql(
            "INSERT INTO system_config(key,value) VALUES ('assist.provider_url',to_jsonb('"
            + endpoint
            + "'::text)),('assist.model','\"fixture-model\"'),('assist.api_key','\"synthetic-secret\"') ON CONFLICT(key) DO UPDATE SET value=excluded.value"
        )
    v314_preimage = case.get("schema") == "behind" and SCHEMA_LATEST == 314
    restore_schema = None
    try:
        if case.get("schema"):
            restore_schema = prepare_schema(case, v314_preimage)
        if v314_preimage:
            old_shims = office_shims()
            assert_worker_shims(old_shims)
        with contextlib.ExitStack() as stack:
            service = (
                stack.enter_context(Service(case)) if case.get("service") else None
            )
            case["service_object"] = service
            if service:
                for path, content in case.get("files", {}).items():
                    if isinstance(content, str):
                        target = Path(root.name) / path
                        target.write_text(
                            target.read_text().replace("{HTTP}", service.url)
                        )
            if service and case.get("webpush_device"):
                subscription = json.dumps(
                    {
                        "endpoint": service.url + "/webpush/capability?token=synthetic",
                        "keys": {
                            "p256dh": base64.urlsafe_b64encode(
                                (HERE / "fixtures/push-web-public.der").read_bytes()[
                                    -65:
                                ]
                            )
                            .decode()
                            .rstrip("="),
                            "auth": base64.urlsafe_b64encode(b"\x01" * 16)
                            .decode()
                            .rstrip("="),
                        },
                    }
                )
                sql(
                    "INSERT INTO push_devices(id,user_id,push_provider,push_token_enc) VALUES (9900305,9900201,'webpush',pgp_sym_encrypt('"
                    + subscription.replace("'", "''")
                    + "','mctl3-fixture-encryption'))"
                )
            if service and case.get("apns_loopback"):
                sql(
                    "INSERT INTO push_devices(id,user_id,push_provider,push_token_enc) VALUES (9900306,9900201,'apns',pgp_sym_encrypt('fixture-device-apns','mctl3-fixture-encryption'))"
                )
            if service and case.get("extra_apns"):
                sql(
                    "INSERT INTO push_devices(id,user_id,push_provider,push_token_enc) VALUES (9900308,9900201,'apns',pgp_sym_encrypt('fixture-device-apns2','mctl3-fixture-encryption'))"
                )
            yield
            if v314_preimage:
                expected = (
                    [] if case["name"] in ("schema-apply", "schema-yes") else old_shims
                )
                actual = office_shims()
                assert actual == expected, (
                    f"{case['name']}: expected Office shims {expected}, got {actual}"
                )
    finally:
        # Finish restoring the disposable DB before delivering another stop signal.
        pending = signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM}
        )
        try:
            root.cleanup()
            if restore_schema:
                sql(restore_schema)
            if case.get("smime_fault"):
                sql(
                    "DROP TRIGGER gofree_mctl3_smime_fail ON user_smime_certs; DROP FUNCTION gofree_mctl3_smime_fail()"
                )
            if case.get("users"):
                sql(
                    "DELETE FROM push_devices WHERE user_id IN (9900201,9900202); DELETE FROM user_smime_certs WHERE user_id IN (9900201,9900202); DELETE FROM users WHERE id IN (9900201,9900202); DELETE FROM domains WHERE id=9900200"
                )
            if config_saved:
                sql(
                    "DELETE FROM system_config WHERE key LIKE 'assist.%'; INSERT INTO system_config SELECT * FROM json_populate_recordset(NULL::system_config,'"
                    + config_saved.replace("'", "''")
                    + "')"
                )
            if backup and (
                case.get("bootstrap") or sql("SELECT count(*) FROM users") != "0"
            ):
                try:
                    reset_public_fixture(DSN)
                    restored = subprocess.run(
                        ["pg_restore", "--exit-on-error", "-d", DSN, backup],
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    assert restored.returncode == 0, restored.stderr
                except BaseException:
                    print(
                        "MCTL3_RETAINED_SNAPSHOT=" + str(backup),
                        file=sys.stderr,
                        flush=True,
                    )
                    raise
                else:
                    backup.unlink()
            elif backup:
                backup.unlink()
            if case["args"][0] == "scim":
                sql(
                    "DELETE FROM scim_tokens WHERE source_id IN (SELECT id FROM identity_sources WHERE source_key='scim:gofree-mctl3'); DELETE FROM identity_sources WHERE source_key='scim:gofree-mctl3'"
                )
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, pending)


def run(binary, case):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(
            (
                "DB_",
                "MAILCTL_",
                "VAPID_",
                "APNS_",
                "HMS_",
                "FCM_",
                "CRYPTO_PROFILE",
                "NETWORK_MODE",
                "SETJOIN_CONNECTIVITY_PROFILE",
                "COLLABORA_",
                "SAFEBROWSING_API_KEY",
            )
        )
    }
    env.update(DB_DSN=DSN, DB_DIRECT_DSN=DSN)
    if case.get("service_object"):
        proxy = case["service_object"].url
        if case.get("apns_loopback"):
            env["MAILCTL_TEST_APNS_ADDR"] = proxy.removeprefix("http://")
        env.update(
            HTTP_PROXY=proxy,
            HTTPS_PROXY=proxy,
            http_proxy=proxy,
            https_proxy=proxy,
            NO_PROXY="127.0.0.1,localhost",
            no_proxy="127.0.0.1,localhost",
            SSL_CERT_FILE=str(HERE / "fixtures/push-ca.pem"),
        )
    env.update(
        {
            k: v.replace("{DSN}", DSN).replace("{ROOT}", case["root"])
            for k, v in case.get("env", {}).items()
        }
    )
    host_before = {
        str(p.relative_to(case["root"])): (p.stat().st_mode, p.read_bytes())
        for p in Path(case["root"]).rglob("*")
        if p.is_file()
    }
    all_before = (
        snapshot(sql)
        if case["args"][0] not in ("schema", "scim") or case.get("snapshot")
        else None
    )
    before = sql(
        "SELECT COALESCE(json_agg(version ORDER BY version),'[]') FROM schema_migrations"
    )
    proc = subprocess.run(
        [
            str(Path(binary).resolve()),
            *[arg.replace("{ROOT}", case["root"]) for arg in case["args"]],
        ],
        env=env,
        input=case.get("stdin", ""),
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if SCHEMA_LATEST >= 318 and case["args"][:2] in (
        ["schema", "check"],
        ["schema", "apply"],
    ):
        expected_column = (
            SCHEMA_LATEST == 318
            and case.get("schema") == "behind"
            and case["name"] not in ("schema-apply", "schema-yes")
        )
        column = sql("""SELECT EXISTS (
            SELECT 1 FROM pg_catalog.pg_attribute
            WHERE attrelid = 'public.users'::regclass
              AND attname = 'webauthn_credentials' AND NOT attisdropped
        )""")
        assert column == ("t" if expected_column else "f"), (
            f"{case['name']}: expected public.users.webauthn_credentials "
            f"{'present' if expected_column else 'absent'}, got catalog result {column!r}"
        )
    proc.stdout = proc.stdout.replace(case["root"], "{ROOT}")
    proc.stderr = proc.stderr.replace(case["root"], "{ROOT}")
    if case.get("service_object"):
        proc.stdout = proc.stdout.replace(case["service_object"].url, "{HTTP}")
        proc.stderr = proc.stderr.replace(case["service_object"].url, "{HTTP}")
    proc.stderr = re.sub(
        r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d ",
        "{LOG_TIME} ",
        proc.stderr,
        flags=re.MULTILINE,
    )
    after = sql(
        "SELECT COALESCE(json_agg(version ORDER BY version),'[]') FROM schema_migrations"
    )
    effects = {}
    if case.get("service_object"):
        service = case["service_object"]
        service.finish()
        assert not service.errors, service.errors
        effects["outbound"] = service.requests
    if "files" in case:
        effects["host_unchanged"] = host_before == {
            str(p.relative_to(case["root"])): (p.stat().st_mode, p.read_bytes())
            for p in Path(case["root"]).rglob("*")
            if p.is_file()
        }
    if all_before is not None:
        if case["name"] in ("bootstrap-smx", "bootstrap-create"):
            assert "First administrator created:" in proc.stdout
            assert (
                sql(
                    "SELECT bool_and(sending_quota_reset_at=CURRENT_DATE) FROM mailboxes WHERE user_id=(SELECT id FROM users WHERE email='operator@gofree-mctl3.test')"
                )
                == "t"
            ), "initial quota date must equal database CURRENT_DATE"
            stored = sql(
                "SELECT password_hash FROM users WHERE email='operator@gofree-mctl3.test'"
            )
            if case.get("env", {}).get("CRYPTO_PROFILE") in ("smx", "hybrid"):
                _, algorithm, iterations, salt, digest = stored.split("$")
                assert algorithm == "sm3" and iterations == "100000"
                derived = hashlib.pbkdf2_hmac(
                    "sm3",
                    b"Strong-Synthetic-123!",
                    base64.b64decode(salt + "=="),
                    int(iterations),
                    32,
                )
                assert derived == base64.b64decode(digest + "=="), (
                    "SM3 password must verify"
                )
            else:
                assert stored.startswith("$2a$10$")
                assert (
                    sql(
                        "SELECT password_hash = crypt('Strong-Synthetic-123!',password_hash) FROM users WHERE email='operator@gofree-mctl3.test'"
                    )
                    == "t"
                )
            effects["quota_date"] = sql("SELECT CURRENT_DATE")
            effects["super_admin_role"] = int(
                sql(
                    "SELECT id FROM admin_role_groups WHERE name='Super Admin' AND is_builtin"
                )
            )
        if case["args"][0] == "smime":
            for label, key in json.loads(
                sql(
                    "SELECT COALESCE(json_agg(json_build_array(label,pgp_sym_decrypt(private_key_enc::bytea,'mctl3-fixture-encryption'))),'[]') FROM user_smime_certs WHERE user_id IN (9900201,9900202)"
                )
            ):
                assert key == (
                    "seed-key"
                    if label == "seed"
                    else (HERE / "fixtures/smime-key.pem").read_text()
                ), "private key must decrypt byte-exactly"
        effects["tables"] = diff(all_before, snapshot(sql))
    if case["args"][0] == "scim":
        tokens = re.findall(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", proc.stdout)
        if tokens:
            assert len(tokens) == 2 and tokens[0] == tokens[1], (
                "token must appear twice and match"
            )
            token = tokens[0]
            assert (
                sql(
                    "SELECT token_hash = crypt('"
                    + token
                    + "',token_hash) AND token_lookup_hash = encode(digest('"
                    + token
                    + "','sha256'),'hex') FROM scim_tokens WHERE name='fixture'"
                )
                == "t"
            ), "stored token must verify"
            proc.stdout = proc.stdout.replace(token, "{TOKEN}")
            if case.get("expiry"):
                remaining = float(
                    sql(
                        "SELECT extract(epoch from (expires_at-now())) FROM scim_tokens WHERE name='fixture'"
                    )
                )
                assert abs(remaining - case["expiry"]) < 5, "expiry must match argv"
                reported = re.search(
                    r"Expires:         (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)", proc.stdout
                )
                assert (
                    reported
                    and sql(
                        "SELECT abs(extract(epoch from (expires_at-'"
                        + reported[1]
                        + "'::timestamptz))) <= 1 FROM scim_tokens WHERE name='fixture'"
                    )
                    == "t"
                ), "reported expiry must match stored expiry"
                proc.stdout = re.sub(
                    r"(?<=Expires:         )\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ",
                    "{EXPIRY}",
                    proc.stdout,
                )
        effects["tokens"] = json.loads(
            sql(
                "SELECT COALESCE(json_agg(json_build_object('name',t.name,'source',s.source_key,'policy',t.deletion_policy,'created_by',t.created_by,'expires',t.expires_at IS NOT NULL,'hash_format',left(t.token_hash,7)) ORDER BY t.id),'[]') FROM scim_tokens t JOIN identity_sources s ON s.id=t.source_id WHERE s.source_key='scim:gofree-mctl3'"
            )
        )
    return {
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "exit": proc.returncode,
        "database_effects": effects
        | {
            "schema_added": sorted(set(json.loads(after)) - set(json.loads(before))),
            "schema_removed": sorted(set(json.loads(before)) - set(json.loads(after))),
        },
    }


def self_test(binary):
    case = next(c for c in cases() if c["name"] == "scim-create")
    with fixture(case):
        result = run(binary, case)
    verify(case, result)
    for kind in ("database", "stdout", "stderr", "exit"):
        bad = copy.deepcopy(result)
        if kind == "database":
            bad["database_effects"]["tokens"][0]["policy"] = "hard"
        elif kind == "exit":
            bad["exit"] = 2
        else:
            bad[kind] += "unexpected output\n"
        try:
            verify(case, bad)
        except AssertionError:
            continue
        raise AssertionError(f"accepted changed {kind}")
    print("PASS direct database effect, streams and exit checks", flush=True)


def verify_v314_upgrade(binary, database_name):
    """Run with the V314 mailctl and the owner URL for a disposable, provisioned V313 DB."""
    if sql("SELECT current_database()") != database_name:
        raise SystemExit(
            "connected database differs from the assigned disposable database"
        )
    assert (
        sql("""SELECT current_user, rolsuper, rolbypassrls,
        pg_has_role(current_user, 'setjoin_worker', 'USAGE')
        FROM pg_roles WHERE rolname = current_user""")
        == "setjoin_owner|f|f|t"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("DB_", "MAILCTL_"))}
    env["DB_DIRECT_OWNER_DSN"] = DSN

    def mailctl(*args):
        return subprocess.run(
            [str(Path(binary).resolve()), "schema", *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    check = mailctl("check", "--json")
    # A valid schema check reports a pending migration with exit status 1.
    assert check.returncode == 1, check.stderr
    assert json.loads(check.stdout) == {
        "current": 313,
        "expected": 314,
        "up_to_date": False,
        "pending": ["V314__retire_office_compatibility_shims.sql"],
    }, check.stdout

    ledger = """SELECT version, applied_at FROM public.schema_migrations
        WHERE version >= 313 ORDER BY version"""
    before = sql(ledger).splitlines()
    assert len(before) == 1 and before[0].startswith("313|"), before
    old_shims = office_shims()
    assert_worker_shims(old_shims)

    view = "public.gofree_mctl3_v314_dependency"
    sql(f"""CREATE VIEW {view} AS SELECT public.office_provider_policy_set(
        NULL::bigint, NULL::text, false, false, NULL::text, NULL::text,
        NULL::jsonb, NULL::text) AS retired""")
    try:
        dependency = f"""SELECT v.oid, d.refobjid FROM pg_class v
            JOIN pg_rewrite r ON r.ev_class = v.oid
            JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
            WHERE v.oid = to_regclass('{view}') AND d.refclassid = 'pg_proc'::regclass
              AND d.refobjid = to_regprocedure('{OFFICE_SHIMS[1]}')"""
        old_dependency = sql(dependency)
        assert old_dependency, "fixture view must depend on the V313 policy setter"
        blocked = mailctl("apply", "--yes")
        assert blocked.returncode != 0 and "(SQLSTATE 2BP01)" in blocked.stderr, (
            blocked.stderr
        )
        assert sql(ledger).splitlines() == before
        assert office_shims() == old_shims
        assert sql(dependency) == old_dependency
    finally:
        sql(f"DROP VIEW {view}")

    applied = mailctl("apply", "--yes")
    assert applied.returncode == 0, applied.stderr
    after = sql(ledger).splitlines()
    assert len(after) == 2 and after[:1] == before and after[1].startswith("314|"), (
        after
    )
    assert office_shims() == []
    current = mailctl("apply", "--yes")
    assert current.returncode == 0, current.stderr
    assert current.stdout.strip() == "database schema is up to date (version 314)", (
        current.stdout
    )
    assert sql(ledger).splitlines() == after
    assert office_shims() == []
    print("PASS V313 owner migration dependency rollback and V314 retry", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("process checks require Python assertions")
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["verify", "self-test", "v314-upgrade"])
    ap.add_argument("binary")
    a = ap.parse_args()
    fallback_dsn = "" if a.mode == "v314-upgrade" else os.environ.get("DB_DSN", "")
    DSN = os.environ.get("TEST_DB_DSN", fallback_dsn)
    name = urllib.parse.urlparse(DSN).path.lstrip("/")
    if a.mode == "v314-upgrade":
        name = urllib.parse.unquote(name, errors="strict")
    if not DSN or not (name.startswith("gofree_") or name.endswith("_test")):
        raise SystemExit("explicit disposable TEST_DB_DSN required")
    # Serialize this disposable database across concurrent CLI tests.
    lockfile = Path(tempfile.gettempdir()) / (
        "gofree-mctl3-" + hashlib.sha256(DSN.encode()).hexdigest()[:16] + ".lock"
    )
    with lockfile.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if a.mode == "v314-upgrade":
            verify_v314_upgrade(a.binary, name)
            raise SystemExit(0)
        if a.mode == "self-test":
            self_test(a.binary)
            raise SystemExit(0)

        selected = cases()
        assert len(selected) == len({c["name"] for c in selected}) == 121
        for case in selected:
            try:
                with fixture(case):
                    result = run(a.binary, case)
                verify(case, result)
            except Exception as error:
                raise AssertionError(f"direct database case {case['name']}") from error
            print("PASS " + case["name"], flush=True)

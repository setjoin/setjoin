"""Backup, restore, control, and passfile checks on a disposable database."""

import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import socketserver
import subprocess
import tempfile
import threading
import urllib.parse
from pathlib import Path

from backup_support import (
    ACCESS,
    HMAC_KEY,
    S3,
    SECRET,
    Control,
    assert_private_children,
    audit_pg_tools,
    canonical_snapshot,
    clean_dsn,
    env_for,
    exclusive_database,
    independent_archive,
    preserve_database,
    reset_public_fixture,
    sql,
)
from cli_contract import compact

LATEST = "fixture/db-dump.dump"


def check_sidecar(objects, key):
    e = json.loads(objects[key + ".hmac"])
    assert list(e) == [
        "schema",
        "objectKey",
        "sizeBytes",
        "sha256",
        "algorithm",
        "createdAt",
        "hmacSha256",
    ]
    assert (
        e["schema"] == "setjoin.mailctl.dump-auth/v1"
        and e["algorithm"] == "hmac-sha256"
        and e["objectKey"] == key.split("/", 1)[1]
    )
    assert (
        e["sizeBytes"] == len(objects[key])
        and e["sha256"] == hashlib.sha256(objects[key]).hexdigest()
    )
    signature = e["hmacSha256"]
    e["hmacSha256"] = ""
    canonical = json.dumps(e, separators=(",", ":")).encode()
    assert hmac.compare_digest(
        hmac.new(HMAC_KEY, canonical, hashlib.sha256).hexdigest(), signature
    ), "invalid dump HMAC"
    datetime.datetime.strptime(e["createdAt"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=datetime.timezone.utc
    )


def authenticated_sidecar(raw, locator="db-dump.dump"):
    envelope = {
        "schema": "setjoin.mailctl.dump-auth/v1",
        "objectKey": locator,
        "sizeBytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "algorithm": "hmac-sha256",
        "createdAt": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "hmacSha256": "",
    }
    envelope["hmacSha256"] = hmac.new(
        HMAC_KEY, compact(envelope).encode(), hashlib.sha256
    ).hexdigest()
    return envelope


def keyfile(root):
    key = root / "hmac-key"
    key.write_bytes(HMAC_KEY)
    key.chmod(0o600)
    return key


def publish(binary, dsn, root, s3, env, audit, key):
    result = subprocess.run(
        [
            binary,
            "backup-db",
            "--bucket",
            "fixture",
            "--endpoint",
            s3.url,
            "--region",
            "us-east-1",
            "--dump-hmac-key-file",
            str(key),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    (archive,) = [
        k for k in s3.objects if re.fullmatch(r"fixture/db-dump-\d{8}T\d{6}Z\.dump", k)
    ]
    publications = [LATEST, LATEST + ".hmac", archive, archive + ".hmac"]
    assert set(s3.objects) == set(publications)
    assert [op for op in s3.requests if not op[1].endswith("/")] == [
        ("PUT", file) for file in publications
    ]
    for name in (LATEST, archive):
        check_sidecar(s3.objects, name)
    data = s3.objects[LATEST]
    assert data == s3.objects[archive]
    assert data.startswith(b"PGDMP")
    subprocess.run(
        ["pg_restore", "--list"], input=data, check=True, stdout=subprocess.DEVNULL
    )
    assert_private_children(audit, dsn, "pg_dump")
    children = [json.loads(line) for line in audit.read_text().splitlines()]
    (dump,) = [child for child in children if child["tool"] == "pg_dump"]
    assert dump["argv"][0] == "--format=custom" and dump["argv"][-1] == clean_dsn(dsn)
    assert result.stdout == (
        f"Backup uploaded: s3://{LATEST} (+db-dump.dump.hmac)\n"
        f"Archival copy:   s3://{archive} (+{archive.split('/')[1]}.hmac)\n"
    )
    assert result.stderr == (
        "Running pg_dump (custom format)...\n"
        f"Dump complete ({len(data)} bytes). Uploading to s3://fixture ...\n"
    )
    assert not list(root.glob("mailctl-db-dump-*")), "temporary dump retained"


def backup_db(binary, dsn):
    with tempfile.TemporaryDirectory(prefix="gofree-mctl4-backup-") as tmp, S3() as s3:
        root = Path(tmp)
        env = env_for(dsn, root)
        publish(binary, dsn, root, s3, env, audit_pg_tools(root, env), keyfile(root))


def check_control(control, kind, endpoint="", preview=False):
    body = {
        "provider": "",
        "endpoint": endpoint,
        "region": "us-east-1" if endpoint else "",
        "bucket": "fixture",
        "access_key": ACCESS,
        "secret_key": SECRET,
        "type": kind,
    }
    path = "/setup/preflight" if preview else "/setup/restore"
    assert control.requests == [
        {"path": path, "content-type": "application/json", "body": compact(body)}
    ], "control socket operation, arguments, or duplicate dispatch"


def response(keys=0):
    return {
        "status": "completed",
        "restore_job_id": 17,
        "restored_config_keys": keys,
        "restored_blobs": 2,
        "errors": [],
    }


def completed(reply, full):
    text = f"Restore {reply['status']} (job {reply['restore_job_id']})\n  Blobs restored:       {reply['restored_blobs']}\n"
    if full:
        return text + "  Database + config:    restored via pg_restore\n"
    return text + f"  Config keys restored: {reply['restored_config_keys']}\n"


def restore_preview(binary, dsn):
    reply = {
        "timestamp": "20260823T010000Z",
        "blob_count": 2,
        "blob_total_size_bytes": 17,
        "config_size_bytes": 42,
        "user_count": 3,
        "domain_count": 1,
        "warnings": ["fixture warning"],
    }
    with (
        tempfile.TemporaryDirectory(prefix="gofree-mctl4-preview-", dir="/tmp") as tmp,
        Control(Path(tmp) / "control.sock", reply) as control,
    ):
        result = subprocess.run(
            [
                binary,
                "restore",
                "--bucket",
                "fixture",
                "--dry-run",
                "--control-socket",
                control.path,
            ],
            env=env_for(dsn, tmp),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    check_control(control, "full", preview=True)
    assert result.returncode == 0 and not result.stderr
    lines = ["Backup preview"]
    for label, key, units in [
        ("Timestamp", "timestamp", ""),
        ("Users", "user_count", ""),
        ("Domains", "domain_count", ""),
        ("Config size", "config_size_bytes", " bytes"),
        ("Blobs", "blob_count", f" ({reply['blob_total_size_bytes']} bytes total)"),
    ]:
        lines.append(f"  {label + ':':<14}{reply[key]}{units}")
    lines += ["  Warnings:", *(f"    - {warning}" for warning in reply["warnings"])]
    assert result.stdout == "\n".join(lines) + "\n"


def restore_config(binary, dsn):
    reply = response(keys=3)
    with (
        tempfile.TemporaryDirectory(prefix="gofree-mctl4-config-", dir="/tmp") as tmp,
        Control(Path(tmp) / "control.sock", reply) as control,
    ):
        result = subprocess.run(
            [
                binary,
                "restore",
                "--bucket",
                "fixture",
                "--type",
                "config",
                "--control-socket",
                control.path,
            ],
            input="RESTORE\n",
            env=env_for(dsn, tmp),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    check_control(control, "config")
    assert result.returncode == 0 and not result.stderr
    prompt = "This is a DESTRUCTIVE restore and will overwrite the target system.\nType RESTORE to confirm: "
    assert result.stdout == prompt + completed(reply, False)


RESET = "Re-checking empty target and replacing preloaded public schema...\n"


def restore(binary, dsn, root, s3, env, key, expected_error=None):
    def before(method, _):
        if method == "GET":
            assert sql(dsn, "SELECT to_regclass('public.users') IS NULL") == "t", (
                "schema reset must precede download"
            )

    s3.before = before
    s3.requests.clear()
    reply = response()
    with Control(root / "control.sock", reply) as control:
        result = subprocess.run(
            [
                binary,
                "restore",
                "--bucket",
                "fixture",
                "--endpoint",
                s3.url,
                "--region",
                "us-east-1",
                "--yes",
                "--control-socket",
                control.path,
                "--dump-hmac-key-file",
                str(key),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30 if expected_error else 120,
            check=False,
        )
    # Full restore handles config through pg_restore. The gateway receives only blobs.
    check_control(control, "blobs", endpoint=s3.url)
    downloads = [LATEST, LATEST + ".hmac"]
    assert [op for op in s3.requests if not op[1].endswith("/")] == [
        ("GET", file) for file in downloads
    ]
    status = RESET + "".join(f"Downloading s3://{file} ...\n" for file in downloads)
    if expected_error:
        assert result.returncode == 1 and not result.stdout, (
            "invalid publication accepted"
        )
        assert (
            result.stderr
            == status + "Error: refusing to restore: " + expected_error + "\n"
        ), result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert result.stdout == completed(reply, True)
        assert (
            result.stderr == status + "Running pg_restore (--clean --if-exists)...\n"
        ), result.stderr
    assert not list(root.glob("mailctl-db-restore-*")), "restore retained a local dump"


def seed(dsn):
    assert (
        sql(dsn, "SELECT to_regclass('public.gofree_mctl4_backup_fixture') IS NULL")
        == "t"
    )
    sql(
        dsn,
        "CREATE TABLE public.gofree_mctl4_backup_fixture (id bigserial primary key, payload bytea, document jsonb, note text); INSERT INTO public.gofree_mctl4_backup_fixture(payload,document,note) VALUES(decode('000102fffe80','hex'),'{\"unicode\":\"集合\",\"nested\":[true,null,42]}','synthetic fixture'),(NULL,'null','second row'); GRANT SELECT ON public.gofree_mctl4_backup_fixture TO setjoin_app",
    )


def portable_seed(dsn):
    sql(
        dsn,
        """SET client_min_messages=warning; DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION pg_database_owner;
    CREATE TABLE users(id bigint primary key,email text,password_hash text);
    CREATE TABLE mailboxes(id bigint primary key,user_id bigint references users(id));
    CREATE TABLE messages(id bigserial primary key,mailbox_id bigint references mailboxes(id),raw bytea,received_at timestamptz);
    CREATE TABLE system_config(key text primary key,value jsonb,encrypted boolean);
    CREATE TABLE blobs(sha256 text primary key,size_bytes bigint);
    INSERT INTO users VALUES(7,'fixture@example.test','synthetic-password-hash');
    INSERT INTO mailboxes VALUES(17,7);
    INSERT INTO messages(mailbox_id,raw,received_at) VALUES(17,decode('0001ff','hex'),'2026-08-23T00:00:00Z');
    INSERT INTO system_config VALUES('fixture.secret','\"synthetic ciphertext\"',true);
    INSERT INTO blobs VALUES(repeat('a',64),3);
    ALTER TABLE users OWNER TO setjoin_worker; ALTER TABLE mailboxes OWNER TO setjoin_worker;
    ALTER TABLE messages OWNER TO setjoin_worker; ALTER TABLE system_config OWNER TO setjoin_worker; ALTER TABLE blobs OWNER TO setjoin_worker;
    GRANT SELECT ON ALL TABLES IN SCHEMA public TO setjoin_app;""",
    )
    seed(dsn)
    sql(dsn, "ALTER TABLE gofree_mctl4_backup_fixture OWNER TO setjoin_worker")


def pgpass_auth(binary, dsn):
    import struct

    password = b"mctl4-synthetic-passfile-secret"
    with tempfile.TemporaryDirectory(prefix="gofree-mctl4-pgpass-", dir="/tmp") as tmp:
        root = Path(tmp)
        observed = []

        class Postgres(socketserver.BaseRequestHandler):
            def read_exact(self, count):
                data = b""
                while len(data) < count:
                    chunk = self.request.recv(count - len(data))
                    if not chunk:
                        return None
                    data += chunk
                return data

            def handle(self):
                size = self.read_exact(4)
                if not size:
                    return
                startup = self.read_exact(struct.unpack("!I", size)[0] - 4)
                assert b"fixture\x00" in startup
                self.request.sendall(b"R" + struct.pack("!II", 8, 3))
                tag = self.read_exact(1)
                if tag != b"p":
                    observed.append(False)
                    return
                size = self.read_exact(4)
                value = self.read_exact(struct.unpack("!I", size)[0] - 4)
                observed.append(value == password + b"\x00")
                error = b"SERROR\x00CXX000\x00MMCTL4 auth boundary reached; no SQL executed\x00\x00"
                self.request.sendall(b"E" + struct.pack("!I", len(error) + 4) + error)

        with socketserver.TCPServer(("127.0.0.1", 0), Postgres) as peer:
            thread = threading.Thread(
                target=lambda: peer.serve_forever(poll_interval=0.01),
                name="gofree-mctl4-pgpass",
            )
            thread.start()
            try:
                port = peer.server_address[1]
                conninfo = (
                    f"postgres://fixture@127.0.0.1:{port}/gofree_mctl4?sslmode=disable"
                )
                passfile = root / "pgpass"
                passfile.write_bytes(
                    b"# private synthetic operator credential\n"
                    + f"127.0.0.1:{port}:gofree_mctl4:fixture:".encode()
                    + password
                    + b"\n"
                )
                passfile.chmod(0o600)
                key = root / "hmac-key"
                key.write_bytes(HMAC_KEY)
                key.chmod(0o600)
                env = env_for(conninfo, root)
                env.pop("PGPASSWORD", None)
                env["PGPASSFILE"] = str(passfile)
                with Control(
                    root / "control.sock",
                    {
                        "status": "completed",
                        "restore_job_id": 17,
                        "restored_config_keys": 0,
                        "restored_blobs": 0,
                        "errors": [],
                    },
                ) as control:
                    result = subprocess.run(
                        [
                            binary,
                            "restore",
                            "--bucket",
                            "fixture",
                            "--yes",
                            "--control-socket",
                            control.path,
                            "--dump-hmac-key-file",
                            str(key),
                        ],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                    )
                assert observed == [True], (
                    "operator connection did not authenticate using the selected passfile"
                )
                assert result.returncode == 1 and not result.stdout
                assert "MCTL4 auth boundary reached" in result.stderr
                check_control(control, "blobs")
                assert result.stderr.startswith(RESET)
                assert password.decode() not in result.stderr
            finally:
                peer.shutdown()
                thread.join()


def roundtrip(binary, dsn, *, portable=False, env_password=False):
    with (
        tempfile.TemporaryDirectory(
            prefix="gofree-mctl4-roundtrip-", dir="/tmp"
        ) as tmp,
        S3() as s3,
    ):
        root = Path(tmp)
        with preserve_database(dsn, root):
            env = env_for(dsn, root)
            if env_password:
                env["PGPASSWORD"] = urllib.parse.unquote(
                    urllib.parse.urlsplit(dsn).password or ""
                )
                for name in (
                    "DB_DSN",
                    "DB_DIRECT_DSN",
                    "DB_OWNER_DSN",
                    "DB_DIRECT_OWNER_DSN",
                ):
                    env[name] = clean_dsn(dsn)
            audit = audit_pg_tools(root, env)
            key = keyfile(root)
            if portable:
                portable_seed(dsn)
            else:
                seed(dsn)
            before = canonical_snapshot(dsn)
            if portable:
                data, _ = independent_archive(dsn)
                s3.objects[LATEST] = data
                s3.objects[LATEST + ".hmac"] = compact(
                    authenticated_sidecar(data)
                ).encode()
                # A nonempty install is not a valid restore target.
                reset_public_fixture(dsn)
                sql(dsn, "CREATE TABLE users(id bigint primary key)")
            else:
                publish(binary, dsn, root, s3, env, audit, key)
            restore(binary, dsn, root, s3, env, key)
            assert_private_children(audit, dsn, "pg_restore")
            assert canonical_snapshot(dsn) == before, (
                "row contents changed across dump and restore"
            )
            assert (
                sql(
                    dsn,
                    "SELECT last_value,is_called FROM gofree_mctl4_backup_fixture_id_seq",
                )
                == "2|t"
            )
            assert (
                sql(
                    dsn,
                    "SELECT has_table_privilege('setjoin_app','gofree_mctl4_backup_fixture','SELECT')",
                )
                == "t"
            )
            if portable:
                assert (
                    sql(
                        dsn,
                        "SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tableowner='setjoin_worker'",
                    )
                    == "6"
                )
                assert (
                    sql(
                        dsn,
                        "SELECT count(*) FROM messages m JOIN mailboxes b ON b.id=m.mailbox_id WHERE b.user_id=7 AND m.mailbox_id=17",
                    )
                    == "1"
                )


def restore_auth(binary, dsn):
    with (
        tempfile.TemporaryDirectory(
            prefix="gofree-mctl4-restore-auth-", dir="/tmp"
        ) as tmp,
        S3() as s3,
    ):
        root = Path(tmp)
        with preserve_database(dsn, root):
            env = env_for(dsn, root)
            audit = audit_pg_tools(root, env)
            key = keyfile(root)
            portable_seed(dsn)
            data, _ = independent_archive(dsn)
            mismatch = "dump authentication HMAC mismatch: the sidecar was not sealed under the configured key (wrong key or tampered binding)"
            errors = {
                "dump-substitution": "dump bytes do not match the authenticated publication binding (size/digest mismatch) — the dump was substituted or corrupted after publication",
                "hmac-substitution": mismatch,
                "wrong-locator": 'dump authentication sidecar binds "different.dump", not the requested "db-dump.dump"',
                "wrong-key": mismatch,
            }
            for variant, reason in errors.items():
                reset_public_fixture(dsn)
                sql(dsn, "CREATE TABLE users(id bigint primary key)")
                key.write_bytes(b"X" * 32 if variant == "wrong-key" else HMAC_KEY)
                envelope = authenticated_sidecar(
                    data,
                    "different.dump" if variant == "wrong-locator" else "db-dump.dump",
                )
                if variant == "hmac-substitution":
                    envelope["hmacSha256"] = "0" * 64
                payload = (
                    data[:-1] + bytes([data[-1] ^ 1])
                    if variant == "dump-substitution"
                    else data
                )
                s3.objects = {
                    LATEST: payload,
                    LATEST + ".hmac": compact(envelope).encode(),
                }
                restore(binary, dsn, root, s3, env, key, reason)
                assert not audit.exists() or not audit.read_text(), (
                    "untrusted dump reached a PostgreSQL child"
                )
                assert sql(dsn, "SELECT to_regclass('public.users') IS NULL") == "t"


CASES = {
    "restore-auth": restore_auth,
    "pgpass-auth": pgpass_auth,
    "backup-db": backup_db,
    "restore-preview": restore_preview,
    "restore-config": restore_config,
    "roundtrip-import": lambda binary, dsn: roundtrip(binary, dsn, portable=True),
    "roundtrip-full": roundtrip,
    "roundtrip-env-password": lambda binary, dsn: roundtrip(
        binary, dsn, env_password=True
    ),
}


def run_case(name, binary, dsn):
    if name.startswith("roundtrip-"):
        dsn = os.environ.get("MAILCTL_BACKUP_ROUNDTRIP_DB_DSN") or dsn
        clean_dsn(dsn)
        locks = int(sql(dsn, "SHOW max_locks_per_transaction"))
        assert locks >= 256, (
            "full-schema backup round trip requires "
            f"max_locks_per_transaction >= 256 (got {locks}); "
            "raise this PostgreSQL setting and restart the disposable server"
        )
    if name == "backup-db":
        # Backup-db retains its separate authority. Application snapshots must
        # never borrow it, even when every historical DSN is configured.
        with tempfile.TemporaryDirectory(prefix="mctl-worker-") as tmp:
            env = env_for(dsn, Path(tmp))
            for alias in ([], ["--pre-upgrade"]):
                result = subprocess.run(
                    [binary, "backup", "create", *alias, "--json"],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                    env=env,
                )
                assert result.returncode == 1 and not result.stdout
                assert result.stderr == "Error: direct DB_BACKUP_DSN is required\n"
    CASES[name](binary, dsn)
    print("PASS backup " + name, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with exclusive_database() as test_dsn:
        for case in CASES:
            run_case(case, str(args.binary.resolve()), test_dsn)

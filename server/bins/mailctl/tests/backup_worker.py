"""Start the gateway with a stranded backup and inspect committed rows and objects."""

import argparse
import base64
import datetime
import hashlib
import json
import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from backup_support import (
    ACCESS,
    S3,
    SECRET,
    canonical,
    config_bytes,
    env_for,
    exclusive_database,
    preserve_database,
    sql,
)

BLOB = b"MCTL4 worker blob\x00\xe9\x9b\x86\xe5\x90\x88"
HASH = hashlib.sha256(BLOB).hexdigest()
SEED = bytes(32)


BLOB_KEY = "blobs/" + HASH
OLD_STAMP = "20000101T000000Z"


def run(binary, dsn, variant, *, with_recovery=False):
    with (
        tempfile.TemporaryDirectory(prefix="gofree-mctl4-worker-") as tmp,
        S3(oss_bucket="backup" if variant == "worker-oss" else None) as s3,
    ):
        root = Path(tmp)
        sql(
            dsn,
            "SET client_min_messages=warning; TRUNCATE backup_runs,blobs,system_config CASCADE;",
        )
        sql(
            dsn,
            "INSERT INTO system_config(key,value,encrypted) VALUES('backup.retention_policy','{\"gfs\":\"1d0w0m\"}',false),('fixture.encrypted','{\"ciphertext\":\"synthetic opaque bytes\"}',true),('fixture.escaped','[\"<node>\",\"&\"]',false)",
        )
        # Startup validates the identity connector secrets and needs the deployment ID
        # (#415); the id is a fixture row like the others.
        sql(
            dsn,
            "INSERT INTO system_config(key,value,encrypted) VALUES('identity.deployment_id','\"mctl4-fixture-deployment\"',false)",
        )
        sql(
            dsn,
            f"INSERT INTO blobs(sha256,minio_ref,size_bytes) VALUES('{HASH}','ignored/minio/ref',{len(BLOB)}); "
            f"INSERT INTO chat_link_previews(url_hash,url,status,image_blob_sha256) VALUES('mctl4-backup-worker','https://mctl4.test/b','ok','{HASH}') ON CONFLICT (url_hash) DO UPDATE SET image_blob_sha256=EXCLUDED.image_blob_sha256",
        )
        sql(
            dsn,
            "INSERT INTO backup_runs(id,status,created_at,completed_at,manifest_timestamp) VALUES(9900354,'completed','2000-01-01','2000-01-01','20000101T000000Z'); INSERT INTO backup_runs(id,status,started_at,created_at) VALUES(9900355,'running','2026-01-01','2026-01-01')",
        )
        s3.objects["primary/blobs/" + HASH] = BLOB
        for key in [
            "manifests/incr-20000101T000000Z.json",
            "config-20000101T000000Z.json",
            "backup-manifest-20000101T000000Z.json",
        ]:
            s3.objects["backup/" + key] = b"old index"
        if variant in ("worker-skip", "worker-repair"):
            s3.objects["backup/blobs/" + HASH] = (
                BLOB if variant == "worker-skip" else b"X" * len(BLOB)
            )
        if variant == "worker-corrupt":
            s3.objects["primary/blobs/" + HASH] = b"X" * len(BLOB)
        config = config_bytes(dsn)
        initial = dict(s3.objects)
        key = root / "signing-key"
        key.write_text(SEED.hex())
        key.chmod(0o600)
        env = env_for(dsn, root) | {
            "BACKUP_SIGNING_KEY_FILE": str(key),
            "BACKUP_PROVIDER": "s3",
            "BACKUP_ENDPOINT": s3.url,
            "BACKUP_BUCKET": "backup",
            "BACKUP_REGION": "us-east-1",
            "BACKUP_ACCESS_KEY": ACCESS,
            "BACKUP_SECRET_KEY": SECRET,
            "S3_ENDPOINT": s3.url,
            "S3_BUCKET": "primary",
            "S3_ACCESS_KEY": ACCESS,
            "S3_SECRET_KEY": SECRET,
            "S3_SECURE": "false",
            "RUST_WORKERS_ON": "backup-engine",
        }
        app_dsn = os.environ["DB_APP_DSN"]
        env["DB_DSN"] = app_dsn
        env["DB_DIRECT_DSN"] = app_dsn
        env["DB_WORKER_DSN"] = os.environ["DB_WORKER_DSN"]
        for keyname in (
            "DB_DIRECT_OWNER_DSN",
            "DB_OWNER_DSN",
            "TEST_DB_DSN",
            "PGPASSWORD",
            "LANE_ADMIN_DSN",
        ):
            env.pop(keyname, None)
        if with_recovery:
            env["RUST_WORKERS_ON"] = "backup-engine,mail-recovery-cleanup"
        if variant == "worker-no-spool":
            env["TMPDIR"] = str(root / "unavailable")
        if variant == "worker-replica":
            env.update(
                {
                    "BACKUP_REPLICA_PROVIDER": "s3",
                    "BACKUP_REPLICA_ENDPOINT": s3.url,
                    "BACKUP_REPLICA_BUCKET": "replica",
                    "BACKUP_REPLICA_REGION": "us-east-1",
                    "BACKUP_REPLICA_ACCESS_KEY": ACCESS,
                    "BACKUP_REPLICA_SECRET_KEY": SECRET,
                }
            )
        if variant == "worker-posix":
            bucket = root / "posix"
            bucket.mkdir()
            for name, data in list(s3.objects.items()):
                if name.startswith("backup/"):
                    key = name.removeprefix("backup/")
                    path = bucket / key[:2] / key
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
                    del s3.objects[name]
            env.update(
                {
                    "BACKUP_PROVIDER": "posix",
                    "BACKUP_BUCKET": str(bucket),
                }
            )
        if variant == "worker-oss":
            env["BACKUP_PROVIDER"] = "oss"
        if variant == "worker-backup-s3":
            env.update(
                {
                    "BACKUP_PROVIDER": "backup_s3",
                }
            )
        command = [binary, "--subsystems=workers"]
        log = root / "process.log"
        with log.open("w") as output:
            child = subprocess.Popen(command, env=env, stdout=output, stderr=output)
            try:
                deadline = time.monotonic() + 20
                while True:
                    state = json.loads(
                        sql(
                            dsn,
                            "SELECT row_to_json(t) FROM (SELECT status,blob_count,blobs_copied,blobs_skipped,config_size,blob_total_size,error_log,manifest_timestamp,started_at > created_at AS restarted,completed_at >= started_at AS completed FROM backup_runs WHERE id=9900355) t",
                        )
                    )
                    # Retention follows the terminal row. Observe its external completion.
                    if state["status"] in ("completed", "failed") and (
                        state["status"] == "failed"
                        or (
                            sql(
                                dsn,
                                "SELECT count(*) FROM backup_runs WHERE id=9900354",
                            )
                            == "0"
                            and (
                                variant != "worker-replica"
                                or "replica/backup-manifest.json" in s3.objects
                            )
                        )
                    ):
                        break
                    if child.poll() is not None:
                        break
                    assert time.monotonic() < deadline, log.read_text()
                    time.sleep(0.02)
                if child.poll() is None:
                    child.send_signal(signal.SIGTERM)
                code = child.wait(timeout=10)
            finally:
                if child.poll() is None:
                    child.terminate()
                    child.wait(timeout=10)
        assert code == 0, log.read_text()
        if variant == "worker-posix":
            for path in bucket.rglob("*"):
                if path.is_file():
                    shard, object_name = str(path.relative_to(bucket)).split("/", 1)
                    assert object_name[:2] == shard, "POSIX shard prefix"
                    assert path.stat().st_mode & 0o077 == 0, (
                        "backup file must be private"
                    )
                    s3.objects["backup/" + object_name] = path.read_bytes()
        if variant == "worker-no-spool":
            assert not (root / "unavailable").exists()
        objects = {
            key: data
            for key, data in s3.objects.items()
            if "/" in key and not key.endswith("/")
        }
        requests = [
            (verb, key)
            for verb, key in s3.requests
            if "/" in key and not key.endswith("/")
        ]
        old = sql(dsn, "SELECT count(*) FROM backup_runs WHERE id=9900354")
        assert old == ("1" if variant == "worker-corrupt" else "0"), (
            "retention changed the wrong run"
        )
        check_run(root, variant, initial, state, objects, requests, config)


def verify_index(root, raw, stamp, config):
    """Verify the exact publication, including all deployment settings."""
    public = root / "public.der"
    private = root / "ed25519.der"
    private.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + SEED)
    private.chmod(0o600)
    subprocess.run(
        [
            "openssl",
            "pkey",
            "-inform",
            "DER",
            "-in",
            str(private),
            "-pubout",
            "-outform",
            "DER",
            "-out",
            str(public),
        ],
        check=True,
    )
    key = public.read_bytes()[-32:]
    inventory = {
        "timestamp": stamp,
        "type": "incr",
        "hashes": [HASH],
        "count": 1,
        "total_size": len(BLOB),
    }
    expected = {
        "schema_version": 1,
        "timestamp": stamp,
        "config_size_bytes": len(config),
        "config_sha256": hashlib.sha256(config).hexdigest(),
        "blob_manifest": inventory,
        "blob_count": 1,
        "blob_total_size_bytes": len(BLOB),
        "signing_key_id": hashlib.sha256(key).hexdigest(),
        "signing_public_key": base64.b64encode(key).decode().rstrip("="),
    }
    signature = json.loads(raw)["signature"]
    assert raw == canonical(expected | {"signature": signature}), (
        "index fields, signing identity or config digest"
    )
    signed = root / "signed.json"
    signed.write_bytes(canonical(expected))
    sigfile = root / "signature"
    sigfile.write_bytes(base64.b64decode(signature + "==", validate=True))
    assert len(sigfile.read_bytes()) == 64
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            str(public),
            "-rawin",
            "-in",
            str(signed),
            "-sigfile",
            str(sigfile),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    return canonical(inventory)


def copy_operations(src, dst, *, existing=False, valid=False, prehash=False):
    source = src + "/" + BLOB_KEY
    target = dst + "/" + BLOB_KEY
    ops = [("HEAD", target)]
    read_back = [("HEAD", target), ("GET", target)]
    if existing:
        ops += read_back
    if valid:
        # A verified skip consults the previous index once for the primary layout.
        ops.append(("GET", dst + "/backup-manifest.json"))
    else:
        ops.append(("HEAD", source))
        if prehash:
            # backup_s3 hashes the body first to sign the subsequent streamed PUT.
            ops.append(("GET", source))
        ops += [("GET", source), ("PUT", target), *read_back]
    return ops


def check_run(root, variant, initial, state, objects, requests, config):
    skipped = variant == "worker-skip"
    corrupt = variant == "worker-corrupt"
    stamp = state["manifest_timestamp"]
    bad = b"X" * len(BLOB)
    failures = (
        [
            f"backup integrity check failed for {HASH}: sha-256 mismatch (got {hashlib.sha256(bad).hexdigest()})"
        ]
        if corrupt
        else []
    )
    assert state == {
        "restarted": True,
        "completed": True,
        "status": "failed" if corrupt else "completed",
        "blob_count": 1,
        "blobs_skipped": int(skipped),
        "blobs_copied": int(not corrupt and not skipped),
        "config_size": None if corrupt else len(config),
        "blob_total_size": None if corrupt else len(BLOB),
        "error_log": failures,
        "manifest_timestamp": None if corrupt else stamp,
    }, "terminal row, reclaimed start, counts or failure bookkeeping"
    primary = copy_operations(
        "primary",
        "backup",
        existing=skipped or variant == "worker-repair",
        valid=skipped,
        prehash=variant == "worker-backup-s3",
    )
    if corrupt:
        assert requests == primary, (
            "failed copy must not publish a manifest or run retention"
        )
        assert objects == initial | {"backup/" + BLOB_KEY: bad}, (
            "failure must preserve the previous committed index"
        )
        return

    now = datetime.datetime.now(datetime.timezone.utc)
    published = datetime.datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(
        tzinfo=datetime.timezone.utc
    )
    assert abs((now - published).total_seconds()) < 120
    index = objects["backup/backup-manifest.json"]
    inventory = verify_index(root, index, stamp, config)
    publications = {
        f"manifests/incr-{stamp}.json": inventory,
        f"config-{stamp}.json": config,
        "config.json": config,
        f"backup-manifest-{stamp}.json": index,
        "backup-manifest.json": index,
    }
    expected = {"primary/" + BLOB_KEY: BLOB}
    destinations = ["backup", "replica"] if variant == "worker-replica" else ["backup"]
    for store in destinations:
        expected[store + "/" + BLOB_KEY] = BLOB
        expected.update({store + "/" + key: body for key, body in publications.items()})
    assert objects == expected, (
        "all retained objects, contents and replica copies must match"
    )
    if variant == "worker-posix":
        assert requests == [("GET", "primary/" + BLOB_KEY)]
        return
    primary.extend(("PUT", "backup/" + key) for key in publications)
    assert requests[: len(primary)] == primary, (
        "verified copy, repair, skip or manifest-last ordering"
    )
    # Replica and retention tasks run concurrently after the primary commit.
    later = requests[len(primary) :]
    old = [
        f"manifests/incr-{OLD_STAMP}.json",
        f"config-{OLD_STAMP}.json",
        f"backup-manifest-{OLD_STAMP}.json",
    ]
    assert [op for op in later if op[0] == "DELETE"] == [
        ("DELETE", "backup/" + key) for key in old
    ]
    replica = []
    if variant == "worker-replica":
        replica = copy_operations("backup", "replica")
        for key in publications:
            replica += [("GET", "backup/" + key), ("PUT", "replica/" + key)]
    assert [op for op in later if op[0] != "DELETE"] == replica, (
        "replica order or premature termination"
    )


CASES = (
    "worker",
    "worker-no-spool",
    "worker-replica",
    "worker-posix",
    "worker-oss",
    "worker-skip",
    "worker-repair",
    "worker-corrupt",
    "worker-backup-s3",
)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--with-mail-recovery", action="store_true")
    args = parser.parse_args()
    with (
        exclusive_database() as dsn,
        tempfile.TemporaryDirectory(prefix="gofree-mctl4-worker-suite-") as tmp,
        preserve_database(dsn, Path(tmp)),
    ):
        for name in ("worker",) if args.with_mail_recovery else CASES:
            run(
                str(args.binary.resolve()),
                dsn,
                name,
                with_recovery=args.with_mail_recovery,
            )
            print("PASS backup " + name, flush=True)

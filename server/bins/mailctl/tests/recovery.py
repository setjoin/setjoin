"""Application recovery sets bind the API, exported snapshot and object store."""

import argparse
import datetime
import hashlib
import hmac
import http.server
import json
import os
import socketserver
import subprocess
import tempfile
import threading
import urllib.parse
import uuid
from pathlib import Path

from backup_support import (
    S3,
    assert_private_children,
    audit_pg_tools,
    canonical,
    canonical_snapshot,
    clean_dsn,
    config_bytes,
    env_for,
    exclusive_database,
    independent_archive,
    pg_env,
    preserve_database,
    reset_public_fixture,
    sql,
)
from cli_contract import admin, ordered, pretty
from cli_contract import api as private_request
from direct_checks import CATALOG, SCHEMA_LATEST

INSTALL = "00000000-0000-4000-8000-000000000001"
TIMELINE = "00000000-0000-4000-8000-000000000002"
STAMP = "20260823T010000Z"
KEY = b"gofree-mctl4-recovery-key-00000000"
PROTECTED = b"gofree-mctl4-protected-key-0000000"
BLOB = b"MCTL4 worker blob\x00\xe9\x9b\x86\xe5\x90\x88"
HASH = hashlib.sha256(BLOB).hexdigest()


class API:
    def __enter__(self):
        service = self
        self.requests = []
        self.record = None
        self.status = 200
        self.tmp = tempfile.TemporaryDirectory(prefix="mctl-operator-")
        self.socket = str(Path(self.tmp.name) / "api.sock")

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def respond(self):
                body = self.rfile.read(
                    int(self.headers.get("Content-Length", 0))
                ).decode()
                service.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "body": body,
                        "headers": {
                            k.lower(): v
                            for k, v in self.headers.items()
                            if k.lower()
                            in ("authorization", "content-type", "x-audit-reason")
                        },
                    }
                )
                private = self.path.startswith("/operator/")
                assert private == (self.server is service.operator)
                status = 200
                if self.path == "/operator/backup/context":
                    status = service.status
                    v = {
                        "installationId": INSTALL,
                        "timelineId": TIMELINE,
                        "schemaVersion": SCHEMA_LATEST,
                        "sourceReleaseId": "2026.8.1",
                        "counts": {
                            "users": 1,
                            "mailboxes": 1,
                            "blobs": 1,
                            "blobBytes": len(BLOB),
                        },
                        "representativeIds": ["blob:" + HASH, "user:7", "mailbox:17"],
                    }
                elif self.path.endswith("/backup/list"):
                    v = [{"id": 17, "status": "completed", "manifest_timestamp": STAMP}]
                elif self.path.endswith("/backup"):
                    v = {"run_id": 17}
                elif self.path == "/operator/backup/recovery-sets":
                    assert service.record is None and self.command == "POST"
                    service.record = json.loads(body)
                    v = {
                        k: service.record[k]
                        for k in ("recoverySetId", "manifestDigest", "expiresAt")
                    }
                    v.update(status="verified", replayed=False)
                elif self.path.startswith("/operator/backup/recovery-sets/"):
                    if service.record is None:
                        status = 404
                        v = {"detail": "recovery set missing"}
                    else:
                        v = service.record.copy()
                        v.pop("reason")
                        v.update(
                            installationId=INSTALL,
                            status="verified",
                            fresh=True,
                            restoreProof=None,
                        )
                elif self.path == "/operator/backup/restore-proofs":
                    v = json.loads(body)
                    v.pop("checks")
                    v.pop("reason")
                else:
                    raise AssertionError(self.path)
                data = json.dumps(v).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = respond

        self.operator = socketserver.UnixStreamServer(self.socket, Handler)
        self.peer = threading.Thread(
            target=lambda: self.operator.serve_forever(poll_interval=0.01)
        )
        self.peer.start()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(
            target=lambda: self.server.serve_forever(poll_interval=0.01)
        )
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.operator.shutdown()
        self.operator.server_close()
        self.peer.join()
        self.tmp.cleanup()


def seed(dsn, s3):
    reset_public_fixture(dsn)
    sql(
        dsn,
        f"""CREATE TABLE users(id bigint primary key); CREATE TABLE mailboxes(id bigint primary key,user_id bigint references users(id));
    CREATE TABLE blobs(sha256 text primary key,size_bytes bigint);
    CREATE OR REPLACE FUNCTION public.blob_live_catalog() RETURNS TABLE(sha256 text, minio_ref text, size_bytes bigint) LANGUAGE sql AS $$SELECT sha256, 'blobs/'||sha256, size_bytes FROM public.blobs$$;
    CREATE TABLE system_config(key text primary key,value jsonb,encrypted boolean);
    CREATE TABLE feature_toggles(key text primary key,enabled boolean);
    CREATE TABLE installation_identity(singleton boolean,installation_id uuid,timeline_id uuid);
    CREATE TABLE schema_migrations(version int);
    COMMENT ON TABLE schema_migrations IS 'setjoin.schema.v1.771';
    INSERT INTO users VALUES(7); INSERT INTO mailboxes VALUES(17,7);
    INSERT INTO blobs VALUES('{HASH}',{len(BLOB)});
    INSERT INTO installation_identity VALUES(true,'{INSTALL}','{TIMELINE}');INSERT INTO schema_migrations VALUES
    {",".join(f"({version})" for version, _ in CATALOG)};
    CREATE FUNCTION installation_identity_read() RETURNS TABLE(installation_id uuid,timeline_id uuid)
    LANGUAGE sql AS $$SELECT installation_id,timeline_id FROM installation_identity WHERE singleton$$;
    GRANT USAGE ON SCHEMA public TO setjoin_worker;
    GRANT SELECT ON ALL TABLES IN SCHEMA public TO setjoin_worker;
    INSERT INTO feature_toggles VALUES('feature.fixture',true),('feature.second',false);
    INSERT INTO system_config VALUES('fixture.secret','\"synthetic ciphertext\"',true),('fixture.escaped','[\"<node>\",\"&\"]',false);""",
    )
    s3.objects["fixture/config-" + STAMP + ".json"] = config_bytes(dsn)
    s3.objects["fixture/manifests/incr-" + STAMP + ".json"] = canonical(
        {
            "timestamp": STAMP,
            "type": "incr",
            "hashes": [HASH],
            "count": 1,
            "total_size": len(BLOB),
        }
    )
    s3.objects["fixture/blobs/" + HASH] = BLOB


TOKEN = "fixture-token"
REASON = "create pre-upgrade application recovery point"
BLOBS = f"manifests/incr-{STAMP}.json"
CONFIG = f"config-{STAMP}.json"
SET_ID = "00000000-0000-4000-8000-000000000003"
OTHER_ID = "00000000-0000-4000-8000-000000000004"
CHECK_NAMES = (
    "database",
    "databaseRestoreList",
    "blobs",
    "configuration",
    "featureToggles",
    "protectedKey",
    "hmac",
)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sealed_manifest(
    set_id,
    created,
    expires,
    objects,
    *,
    installation=INSTALL,
    timeline=TIMELINE,
    version=2,
):
    def artifact(key):
        data = objects["fixture/" + key]
        return {"objectKey": key, "size": len(data), "sha256": digest(data)}

    # Field order is part of the authenticated format. Feature and representative
    # evidence comes from the seed, not from the process's manifest.
    features = [
        {"key": "feature.fixture", "enabled": True},
        {"key": "feature.second", "enabled": False},
    ]
    manifest = {
        "version": version,
        "recoverySetId": set_id,
        "installationId": installation,
        "timelineId": timeline,
        "sourceReleaseId": "2026.8.1",
        "schemaVersion": SCHEMA_LATEST,
        "createdAt": created,
        "expiresAt": expires,
        "database": artifact(f"recovery-sets/{set_id}/database.dump"),
        "databaseRestoreList": artifact(f"recovery-sets/{set_id}/database.list"),
        "blobs": artifact(BLOBS),
        "configuration": artifact(CONFIG),
        "protectedKeyEvidence": {
            "mode": "external",
            "keyId": "db-encryption-key",
            "fingerprint": digest(PROTECTED),
        },
        "featureToggleSha256": digest(canonical(features)),
        "counts": {"blobs": 1, "blobBytes": len(BLOB), "users": 1, "mailboxes": 1},
        "representativeIds": ["user:7", "mailbox:17", "blob:" + HASH],
    }
    raw = canonical(manifest)
    return {
        "manifest": manifest,
        "manifestSha256": digest(raw),
        "hmacSha256": hmac.new(KEY, raw, hashlib.sha256).hexdigest(),
    }


def invoke(binary, root, api, s3, *, dsn=None, protected=PROTECTED, create_error=None):
    for name, data in [("recovery-key", KEY), ("protected-key", protected)]:
        path = root / name
        path.write_bytes(data)
        path.chmod(0o600)
    creating = dsn is not None
    env = env_for(dsn or "", root) | {"MAILCTL_SERVER": api.url, "MAILCTL_TOKEN": TOKEN}
    if creating:
        worker = os.environ.get("DB_BACKUP_DSN") or os.environ["DB_WORKER_DSN"]
        src, dst = [urllib.parse.urlsplit(clean_dsn(url)) for url in (dsn, worker)]
        assert (src.hostname, src.port, src.path) == (dst.hostname, dst.port, dst.path)
        assert dst.username == "setjoin_worker"
        env["DB_BACKUP_DSN"] = worker
        audit = audit_pg_tools(root, env)
    else:
        # Recovery eligibility is an object operation. An attempt to execute
        # a PostgreSQL utility here must fail, even on a configured host.
        env = {
            k: v for k, v in env.items() if not k.startswith(("DB_", "PG", "TEST_DB_"))
        }
        env["PATH"] = str(root)
    result = subprocess.run(
        [
            binary,
            "backup",
            "create" if creating else "verify",
            *([] if creating else ["--pre-upgrade"]),
            "--unix-socket",
            api.socket,
            "--json",
            "--bucket",
            "fixture",
            "--endpoint",
            s3.url,
            "--region",
            "us-east-1",
            "--recovery-key-file",
            str(root / "recovery-key"),
            "--protected-key-file",
            str(root / "protected-key"),
            *([] if creating else [SET_ID]),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=120 if creating else 20,
        check=False,
    )
    assert not list(root.glob("mailctl-recovery-set-*")), (
        "retained temporary recovery component"
    )
    if creating and create_error is not None:
        assert result.returncode == 1 and not result.stdout
        assert create_error in result.stderr, result.stderr
        assert not audit.exists(), "refused backup started PostgreSQL tools"
    elif creating:
        assert result.returncode == 0, result.stderr
        assert_private_children(audit, worker, "pg_dump")
    return result


def validate_output(result, api, envelope, *, creating=False, error=None):
    def request(path, *, write=False, data=None):
        return admin(
            "POST" if write else "GET",
            "system/" + path,
            data,
            token=TOKEN,
            headers={"x-audit-reason": REASON} if write else None,
        )

    base = "/operator/backup/"
    expected = [private_request("GET", base + "context", token=TOKEN)]
    if creating:
        expected.extend([request("backup", write=True), request("backup/list")])
    if error is not None:
        assert result.returncode == 2 and not result.stdout, (
            "invalid recovery set accepted"
        )
        assert result.stderr == (
            "mailctl backup create && setjoinctl upgrade\nError: " + error + "\n"
        ), result.stderr
    else:
        assert result.returncode == 0 and not result.stderr, result.stderr
        m = envelope["manifest"]
        summary = {key: m[key] for key in ("recoverySetId", "createdAt", "expiresAt")}
        summary["manifestDigest"] = envelope["manifestSha256"]
        registration = {
            **summary,
            "timelineId": TIMELINE,
            "sourceReleaseId": "2026.8.1",
            "schemaVersion": SCHEMA_LATEST,
            "checks": dict.fromkeys(CHECK_NAMES, True),
            "reason": REASON,
        }
        read = private_request(
            "GET", base + "recovery-sets/" + m["recoverySetId"], token=TOKEN
        )
        if not creating:
            expected.append(read)  # missing registration after publication
        expected.append(
            private_request(
                "POST",
                base + "recovery-sets",
                ordered(registration),
                token=TOKEN,
                headers={"x-audit-reason": REASON},
            )
        )
        expected.append(read)
        summary["status"] = "verified"
        if not creating:
            summary["fresh"] = True
        assert result.stdout == pretty(ordered(summary)), (
            "recovery output, digest and lifetime"
        )
    assert api.requests == expected, (
        "authenticated calls, audit reason, registration fields or order"
    )


def validate_objects(
    s3, set_id, *, creating=False, metadata_only=False, bad_component=False
):
    def reads(*keys):
        return [(verb, key) for key in keys for verb in ("HEAD", "GET")]

    base = f"recovery-sets/{set_id}/"
    manifest = base + "manifest.json"
    db = base + "database.dump"
    listing = base + "database.list"
    components = reads(db, listing, BLOBS, CONFIG)
    if creating:
        # Compare the snapshot against the gateway, upload, hash, verify
        # again, then publish the manifest as the final commit point.
        expected = reads(BLOBS, CONFIG) + [("PUT", db), ("PUT", listing)] + components
    else:
        expected = [("GET", manifest)]
    if not metadata_only:
        expected += components
        if not bad_component:
            expected += reads("blobs/" + HASH)
    if creating:
        expected.append(("PUT", manifest))
    assert [op for op in s3.requests if not op[1].endswith("/")] == [
        (verb, "fixture/" + key) for verb, key in expected
    ], "object operation order or incomplete verification"


def restore_export(dsn, root, original, data, listing):
    dump = root / "database.dump"
    dump.write_bytes(data)
    assert subprocess.check_output(["pg_restore", "--list", str(dump)]) == listing
    reset_public_fixture(dsn)
    subprocess.run(
        ["pg_restore", "--exit-on-error", "--dbname=" + clean_dsn(dsn), str(dump)],
        env=pg_env(dsn),
        check=True,
        capture_output=True,
    )
    assert canonical_snapshot(dsn) == original, (
        "dump does not contain the exported snapshot"
    )
    assert (
        sql(
            dsn,
            "SELECT pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')",
        )
        == "setjoin.schema.v1.771"
    )


def create(binary, dsn):
    with (
        tempfile.TemporaryDirectory(prefix="gofree-mctl4-create-") as tmp,
        S3() as s3,
        API() as api,
    ):
        root = Path(tmp)
        with preserve_database(dsn, root):
            seed(dsn, s3)
            original = canonical_snapshot(dsn)
            gateway = dict(s3.objects)
            standalone = independent_archive(dsn)
            sql(dsn, "COMMENT ON TABLE public.schema_migrations IS NULL")
            rejected = root / "markerless"
            rejected.mkdir()
            invoke(
                binary,
                rejected,
                api,
                s3,
                dsn=dsn,
                create_error="unsupported database schema generation",
            )
            assert api.requests == [
                private_request("GET", "/operator/backup/context", token=TOKEN)
            ]
            assert s3.objects == gateway and not s3.requests
            api.requests.clear()
            sql(
                dsn,
                "COMMENT ON TABLE public.schema_migrations IS 'setjoin.schema.v1.771'",
            )
            result = invoke(binary, root, api, s3, dsn=dsn)
            (key,) = [k for k in s3.objects if k.endswith("/manifest.json")]
            manifest = json.loads(s3.objects[key])["manifest"]
            set_id = manifest["recoverySetId"]
            parsed = uuid.UUID(set_id)
            assert parsed.version == 4 and set_id == str(parsed)
            base = f"fixture/recovery-sets/{set_id}/"
            assert key == base + "manifest.json"
            assert s3.objects.keys() == gateway.keys() | {
                key,
                base + "database.dump",
                base + "database.list",
            }
            assert all(s3.objects[k] == v for k, v in gateway.items())
            created = datetime.datetime.fromisoformat(
                manifest["createdAt"].replace("Z", "+00:00")
            )
            expires = datetime.datetime.fromisoformat(
                manifest["expiresAt"].replace("Z", "+00:00")
            )
            assert expires - created == datetime.timedelta(hours=24)
            assert (
                abs(
                    (
                        datetime.datetime.now(datetime.timezone.utc) - created
                    ).total_seconds()
                )
                < 120
            )
            envelope = sealed_manifest(
                set_id, manifest["createdAt"], manifest["expiresAt"], s3.objects
            )
            assert s3.objects[key] == canonical(envelope), (
                "artifact digests, identities, feature toggles, counts or signature"
            )
            validate_objects(s3, set_id, creating=True)
            validate_output(result, api, envelope, creating=True)
            restore_export(
                dsn,
                root,
                original,
                s3.objects[base + "database.dump"],
                s3.objects[base + "database.list"],
            )
    print("PASS recovery-create", flush=True)
    return gateway, standalone


def verify(binary, gateway, standalone, variant, error):
    with (
        tempfile.TemporaryDirectory(prefix="gofree-mctl4-verify-") as tmp,
        S3() as s3,
        API() as api,
    ):
        s3.objects.update(gateway)
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        if variant == "verify-expired":
            now -= datetime.timedelta(hours=25)

        def stamp(hours):
            return (
                (now + datetime.timedelta(hours=hours))
                .isoformat()
                .replace("+00:00", "Z")
            )

        set_id = OTHER_ID if variant == "verify-locator" else SET_ID
        base = f"fixture/recovery-sets/{set_id}/"
        s3.objects[base + "database.dump"], s3.objects[base + "database.list"] = (
            standalone
        )
        envelope = sealed_manifest(
            set_id,
            stamp(0),
            stamp(24),
            s3.objects,
            installation=OTHER_ID if variant == "verify-installation" else INSTALL,
            timeline=OTHER_ID if variant == "verify-timeline" else TIMELINE,
            version=1 if variant == "verify-legacy-generation" else 2,
        )
        if variant == "verify-hmac":
            envelope["hmacSha256"] = "0" * 64
        if variant == "verify-component":
            data = s3.objects["fixture/" + CONFIG]
            s3.objects["fixture/" + CONFIG] = b" " * len(data)
        if variant == "verify-blob":
            s3.objects["fixture/blobs/" + HASH] = b" " * len(BLOB)
        s3.objects[f"fixture/recovery-sets/{SET_ID}/manifest.json"] = canonical(
            envelope
        )
        before = dict(s3.objects)
        result = invoke(
            binary,
            Path(tmp),
            api,
            s3,
            protected=b"X" * 32 if variant == "verify-protected" else PROTECTED,
        )
        assert s3.objects == before, "verification must not modify backup objects"
        if error:
            error = "pre-upgrade recovery set is not eligible: " + error
        validate_output(result, api, envelope, error=error)
        validate_objects(
            s3,
            SET_ID,
            metadata_only=variant
            in {
                "verify-hmac",
                "verify-legacy-generation",
                "verify-protected",
                "verify-timeline",
                "verify-expired",
                "verify-installation",
                "verify-locator",
            },
            bad_component=variant == "verify-component",
        )
        if variant == "verify":
            api.requests.clear()
            api.record["manifestDigest"] = "0" * 64
            rejected = invoke(binary, Path(tmp), api, s3)
            assert rejected.returncode == 2 and not rejected.stdout
            assert [r["method"] for r in api.requests] == ["GET", "GET"]
            for status in (302, 403):
                api.requests.clear()
                api.status = status
                denied = invoke(binary, Path(tmp), api, s3)
                assert denied.returncode != 0 and not denied.stdout
                assert api.requests == [
                    private_request("GET", "/operator/backup/context", token=TOKEN)
                ]
    print("PASS " + variant, flush=True)


def record_proof(binary):
    with tempfile.TemporaryDirectory(prefix="mctl-proof-") as tmp, API() as api:
        path = Path(tmp) / "proof.json"
        proof = {
            "proofId": OTHER_ID,
            "recoverySetId": SET_ID,
            "targetId": "isolated-rehearsal",
            "checks": dict.fromkeys(
                [
                    "isolated",
                    "schema",
                    "login",
                    "mail",
                    "blob",
                    "protectedConfig",
                    "productionEndpointsAbsent",
                ],
                True,
            ),
            "provedAt": "2026-08-25T00:00:00Z",
            "reason": "independent restore rehearsal",
        }

        def submit():
            path.write_text(json.dumps(proof))
            return subprocess.run(
                [
                    binary,
                    "backup",
                    "record-restore-proof",
                    "--json",
                    "--file",
                    str(path),
                ],
                env={
                    "MAILCTL_TOKEN": TOKEN,
                    "SETJOIN_CONTROL_SOCKET": api.socket,
                    "HOME": tmp,
                    "PATH": tmp,
                },
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

        result = submit()
        assert result.returncode == 0 and not result.stderr, result.stderr
        assert json.loads(result.stdout) == {
            k: v for k, v in proof.items() if k not in ("reason", "checks")
        }
        assert api.requests == [
            private_request("GET", "/operator/backup/context", token=TOKEN),
            private_request(
                "POST",
                "/operator/backup/restore-proofs",
                ordered(proof),
                token=TOKEN,
                headers={"x-audit-reason": proof["reason"]},
            ),
        ]
        api.requests.clear()
        proof["checks"]["isolated"] = False
        assert submit().returncode == 1 and not api.requests


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    binary = str(parser.parse_args().binary.resolve())
    record_proof(binary)
    with exclusive_database() as dsn:
        gateway, standalone = create(binary, dsn)
        for variant, error in {
            "verify": None,
            "verify-hmac": "recovery set HMAC mismatch",
            "verify-legacy-generation": "unsupported recovery set manifest version",
            "verify-expired": "recovery set is stale",
            "verify-protected": "protected configuration key does not match recovery-set evidence",
            "verify-timeline": "recovery set timeline mismatch",
            "verify-component": f"verify {CONFIG}: artifact digest mismatch",
            "verify-installation": "recovery set installation mismatch",
            "verify-locator": "recovery set manifest does not match the requested recovery set id",
            "verify-blob": f"verify blob inventory: blob {HASH} failed content verification",
        }.items():
            verify(binary, gateway, standalone, variant, error)

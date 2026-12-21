#!/usr/bin/env python3
"""Check server startup and all its external effects in an isolated PG17 database."""

import argparse
import hashlib
import http.server
import json
import os
import stat
import subprocess
import tempfile
import threading
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEY = "0123456789abcdef" * 4


def sql(statement):
    result = subprocess.run(
        [
            "psql",
            os.environ["TEST_DB_DSN"],
            "-XAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            statement,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(result.stderr)
    return result.stdout.strip()


class Storage(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.handle_request()

    def do_GET(self):
        self.handle_request()

    def do_PUT(self):
        self.handle_request()

    def do_DELETE(self):
        self.handle_request()

    def handle_request(self):
        uri = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(uri.query, keep_blank_values=True)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        # S3 signing belongs to the maintained client. Record the external
        # operation, creation-time Object Lock flag and policy, not clock/signature.
        operation = (
            "location"
            if "location" in query
            else "uploads"
            if "uploads" in query
            else "object-lock"
            if "object-lock" in query
            else "abort"
            if "uploadId" in query
            else "bucket"
        )
        self.server.calls.append(
            {
                "method": self.command,
                "path": uri.path.rstrip("/"),
                "operation": operation,
                "lock": self.headers.get("x-amz-bucket-object-lock-enabled", ""),
                "body": body.decode() if operation == "object-lock" else "",
            }
        )
        if query.get("prefix", [""])[0]:
            self.server.calls[-1]["prefix"] = query["prefix"][0]
        if operation == "abort":
            self.server.calls[-1]["upload_id"] = query["uploadId"][0]
        if self.server.options.get("region") and operation != "location":
            credential = self.headers.get("authorization", "").split("Credential=", 1)
            self.server.calls[-1]["region"] = (
                credential[1].split(",", 1)[0].split("/")[2]
                if len(credential) == 2
                else "unsigned"
            )
        opts = self.server.options
        code = 200
        payload = b""
        if opts.get("fault") == operation or (
            opts.get("fault") == "bucket-create"
            and operation == "bucket"
            and self.command == "PUT"
        ):
            code = 403
            payload = b"<Error><Code>AccessDenied</Code><Message>boot fixture denied</Message></Error>"
        elif operation == "location":
            payload = (
                '<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                + opts.get("region", "")
                + "</LocationConstraint>"
            ).encode()
        elif operation == "uploads":
            uploads = ""
            for key, initiated in opts.get("uploads", []):
                if not key.startswith(query.get("prefix", [""])[0]):
                    continue
                upload_id = f"id-{key}-{initiated[:4]}"
                uploads += f"<Upload><Key>{key}</Key><UploadId>{upload_id}</UploadId><Initiated>{initiated}</Initiated><StorageClass>STANDARD</StorageClass><Owner><ID>fixture</ID><DisplayName>fixture</DisplayName></Owner><Initiator><ID>fixture</ID><DisplayName>fixture</DisplayName></Initiator></Upload>"
            payload = (
                f'<ListMultipartUploadsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>boot-bucket</Bucket><KeyMarker/><UploadIdMarker/><NextKeyMarker/><NextUploadIdMarker/><MaxUploads>1000</MaxUploads><IsTruncated>false</IsTruncated>{uploads}</ListMultipartUploadsResult>'
            ).encode()
        elif (
            operation == "bucket" and self.command == "HEAD" and not self.server.exists
        ):
            code = 404
        elif operation == "bucket" and self.command == "PUT":
            self.server.exists = True
        elif operation == "abort":
            code = 204
        self.send_response(code)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)


def observe(case, binary):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Storage)
    server.daemon_threads = True
    server.calls = []
    server.options = case.get("storage", {})
    server.exists = not server.options.get("missing", False)
    thread = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.02), daemon=True
    )
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix="setjoin-boot-") as directory:
            path = Path(directory)
            config = path / "config.env"
            state = case.get("file", "existing")
            if state == "existing":
                config.write_text("operator content\n")
                config.chmod(0o600)
            elif state == "symlink":
                (path / "victim").write_text("victim\n")
                config.symlink_to(path / "victim")
                if hasattr(os, "lchmod"):
                    os.lchmod(config, 0o777)
            elif state == "directory":
                config.mkdir()
                config.chmod(0o755)
            elif state in ("empty-wide", "content-wide", "empty-private"):
                config.write_text("preserved\n" if state == "content-wide" else "")
                config.chmod(0o600 if state == "empty-private" else 0o644)
            geo = path / "geo.mmdb"
            geo.write_bytes(
                (HERE.parents[3] / "tests/conformance/authzgates/us.mmdb").read_bytes()
                if case.get("geo") == "valid"
                else b"hostile database payload"
            )
            default_app = os.environ["DB_APP_DSN"]
            default_worker = os.environ["DB_WORKER_DSN"]
            env = {
                "PATH": os.environ["PATH"],
                "BOOT_PROBE_CHILD": "1",
                "DB_DSN": default_app,
                "DB_DIRECT_DSN": default_app,
                "DB_OWNER_DSN": os.environ["TEST_DB_DSN"],
                "DB_WORKER_DSN": default_worker,
                "DB_ENCRYPTION_KEY": KEY,
                "JWT_SECRET": KEY,
                "INTERNAL_API_KEY": KEY,
                "MINIO_ENDPOINT": f"127.0.0.1:{server.server_port}",
                "MINIO_BUCKET": "boot-bucket",
                "MINIO_ACCESS_KEY": "test-access",
                "MINIO_SECRET_KEY": "test-secret",
                "MINIO_SECURE": "false",
                "CONFIG_PATH": str(config),
                "GEOIP_DB_PATH": str(geo),
                "NETWORK_MODE": "airgap",
                "GATEWAY_LISTEN": "127.0.0.1:0",
                "IMAP_ADDR": "127.0.0.1:0",
                "SMTP_ADDR": "127.0.0.1:0",
                "SMTP_SUBMISSION_ADDR": "127.0.0.1:0",
                "LDAP_ADDR": "127.0.0.1:0",
            }
            if "LLVM_PROFILE_FILE" in os.environ:
                env["LLVM_PROFILE_FILE"] = os.environ["LLVM_PROFILE_FILE"]
            env.update(case.get("env", {}))
            if case.get("storage_http_scheme"):
                env["S3_ENDPOINT"] = "http://" + env["MINIO_ENDPOINT"]
            if case.get("invalid_storage_path"):
                env["S3_ENDPOINT"] = env["MINIO_ENDPOINT"] + "/qualified/path"
            if case.get("request_app"):
                env["DB_DSN"] = os.environ["DB_APP_DSN"]
            if case.get("superuser_app"):
                env["DB_DSN"] = os.environ["TEST_DB_DSN"]
            if case.get("worker_app"):
                env["DB_DSN"] = os.environ["DB_WORKER_DSN"]
            if case.get("owner_app"):
                env["DB_OWNER_DSN"] = os.environ["DB_APP_DSN"]
            if case.get("unset_worker_dsn"):
                env.pop("DB_WORKER_DSN", None)
            if case.get("unset_owner_dsn"):
                env.pop("DB_OWNER_DSN", None)
            if case.get("credential_tags"):
                for key, tag in [
                    ("DB_DSN", "request"),
                    ("DB_OWNER_DSN", "owner"),
                    ("DB_WORKER_DSN", "worker"),
                ]:
                    env[key] += (
                        "&" if "?" in env[key] else "?"
                    ) + f"application_name=setjoin-boot-{tag}"
            before = case.get("before", "SELECT 1")
            after = case.get("after", "SELECT 1")
            health_before = int(sql("SELECT coalesce(max(id),0) FROM health_history"))
            sql(
                "CREATE TABLE boot_base_secret AS SELECT * FROM system_config WHERE key='ad_sync_password_enc'; UPDATE system_config SET value='\"\"'::jsonb,encrypted=false WHERE key='ad_sync_password_enc'"
            )
            try:
                sql(before)
                args = [binary, "--exact", "boot_probe_process", "--nocapture"]
                results = []
                first_file = None
                repeat = case.get("repeat_boot", 1)
                for index in range(repeat):
                    results.append(
                        subprocess.run(
                            args,
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=75,
                            check=False,
                        )
                    )
                    if index == 0 and config.is_file() and not config.is_symlink():
                        first_file = config.read_bytes()
                    if results[-1].returncode != 0:
                        break
                    if index + 1 < repeat and case.get("between"):
                        sql(case["between"])
                    if index + 1 < repeat and case.get("reload_generated_env"):
                        env.update(
                            dict(
                                line.split("=", 1)
                                for line in config.read_text().splitlines()
                                if line and not line.startswith("#")
                            )
                        )
                from types import SimpleNamespace

                result = SimpleNamespace(
                    returncode=results[-1].returncode,
                    stderr="\n".join(r.stderr for r in results),
                    stdout="\n".join(r.stdout for r in results),
                )
                events = []
                for line in result.stderr.splitlines():
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if "level" in event and "msg" in event:
                        events.append([event["level"], event["msg"]])
                # Location discovery is transport setup, not an S3 effect. The
                # order and contents of all storage operations remain compared.
                calls = [c for c in server.calls if c["operation"] != "location"]
                for call in calls:
                    if call["operation"] == "object-lock" and call["body"]:
                        import xml.etree.ElementTree as ET

                        root = ET.fromstring(call["body"])
                        call["body"] = {
                            e.tag.split("}")[-1]: e.text
                            for e in root.iter()
                            if len(e) == 0
                        }
                raw_effects = sql(case.get("effects", "SELECT '{}'::jsonb"))
                effects = json.loads(raw_effects) if raw_effects else None
                table = (
                    "boot_health"
                    if case["id"] == "minio-health-write-fault"
                    else "health_history"
                )
                health = json.loads(
                    sql(
                        f"SELECT coalesce(json_agg(status ORDER BY id),'[]') FROM {table} WHERE check_name='minio_connectivity' AND id>{health_before}"
                    )
                )
                mode = stat.S_IMODE(config.lstat().st_mode) if config.exists() else None
                file_effect = {"mode": mode}
                if repeat > 1 and first_file is not None:
                    file_effect["idempotent"] = first_file == config.read_bytes()
                if config.is_file() and not config.is_symlink():
                    contents = config.read_text()
                    if contents.startswith("# Auto-generated on first boot."):
                        import base64
                        import re

                        fields = dict(
                            line.split("=", 1)
                            for line in contents.splitlines()
                            if line and not line.startswith("#")
                        )
                        assert set(fields) == {
                            "JWT_SECRET",
                            "DB_ENCRYPTION_KEY",
                            "INTERNAL_API_KEY",
                            "VAPID_PRIVATE_KEY",
                            "MINIO_ACCESS_KEY",
                            "MINIO_SECRET_KEY",
                        }
                        for key, size in [
                            ("JWT_SECRET", 64),
                            ("DB_ENCRYPTION_KEY", 64),
                            ("INTERNAL_API_KEY", 64),
                            ("MINIO_ACCESS_KEY", 40),
                            ("MINIO_SECRET_KEY", 80),
                        ]:
                            assert re.fullmatch(f"[0-9a-f]{{{size}}}", fields[key]), (
                                f"invalid generated {key}"
                            )
                        assert fields["DB_ENCRYPTION_KEY"] == KEY, (
                            "the active encryption key must survive a reload"
                        )
                        assert (
                            len(
                                {
                                    fields[k]
                                    for k in [
                                        "JWT_SECRET",
                                        "DB_ENCRYPTION_KEY",
                                        "INTERNAL_API_KEY",
                                    ]
                                }
                            )
                            == 3
                        )
                        der = base64.urlsafe_b64decode(
                            fields["VAPID_PRIVATE_KEY"] + "=="
                        )
                        assert len(der) == 121, "VAPID requires SEC1 format"
                        checked = subprocess.run(
                            ["openssl", "ec", "-inform", "DER", "-check", "-noout"],
                            input=der,
                            capture_output=True,
                            timeout=5,
                            check=False,
                        )
                        if checked.returncode != 0 and (
                            b"unknown option" in checked.stderr
                            or b"usage: ec" in checked.stderr
                        ):
                            checked = subprocess.run(
                                ["openssl", "ec", "-inform", "DER", "-noout"],
                                input=der,
                                capture_output=True,
                                timeout=5,
                                check=False,
                            )
                        assert checked.returncode == 0, "generated VAPID key is invalid"
                        params = subprocess.run(
                            [
                                "openssl",
                                "ec",
                                "-inform",
                                "DER",
                                "-param_out",
                                "-outform",
                                "DER",
                            ],
                            input=der,
                            capture_output=True,
                            timeout=5,
                            check=False,
                        )
                        assert (
                            params.returncode == 0
                            and params.stdout.hex() == "06082a8648ce3d030107"
                        ), "VAPID curve must be P-256"
                    file_effect["content"] = (
                        "generated"
                        if contents.startswith("# Auto-generated on first boot.")
                        else contents
                    )
                if state == "symlink":
                    file_effect["victim"] = (path / "victim").read_text()
                observed = {
                    "exit": result.returncode,
                    "boots": [r.returncode for r in results],
                    "health": health,
                    "events": events,
                    "storage": calls,
                    "database": effects,
                    "file": file_effect,
                }
                if env.get("BOOT_INSPECT_SECRETS") == "1":
                    decrypted = [
                        line.removeprefix("BOOT_DECRYPT ")
                        for line in result.stdout.splitlines()
                        if line.startswith("BOOT_DECRYPT ")
                    ]
                    observed["secrets"] = (
                        json.loads(decrypted[-1]) if decrypted else None
                    )
                if env.get("BOOT_PRINT_POSTURE") == "1":
                    postures = [
                        line.removeprefix("BOOT_POSTURE ")
                        for line in result.stdout.splitlines()
                        if line.startswith("BOOT_POSTURE ")
                    ]
                    observed["posture"] = json.loads(postures[-1]) if postures else None
                if not events:
                    raise AssertionError(
                        f"{case['id']}: no boot events: {result.stderr}\n{result.stdout}"
                    )
                return observed
            finally:
                try:
                    sql(after)
                finally:
                    sql(
                        "DELETE FROM system_config WHERE key='ad_sync_password_enc'; INSERT INTO system_config SELECT * FROM boot_base_secret; DROP TABLE boot_base_secret"
                    )
                    sql(f"DELETE FROM health_history WHERE id>{health_before}")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


# The boot order and the distinction between warnings and refusals are
# specified by boot/DOX.md, DEPLOY-004, #297 and #547.
POOL_AND_SCHEMA_REFUSALS = {
    "request-pool-invalid": "database pool failed",
    "worker-pool-invalid": "worker database pool failed",
    "owner-pool-invalid": "owner database pool failed",
    "schema-absent": "database has no schema — refusing to start",
    "schema-legacy-generation": "unsupported database schema generation — refusing to start",
    "schema-probe-fault": "schema-version probe failed — cannot verify the database schema",
}
RLS_REFUSALS = {
    "shared-owner-refused": "DB_DSN and DB_OWNER_DSN share role",
    "rls-owned-forced": "owns FORCE-RLS table",
    "rls-disabled": "missing ENABLE or FORCE ROW LEVEL SECURITY",
}
UPGRADE_REFUSALS = {
    "upgrade-key-unavailable",
    "connector-envelope-tampered",
    "named-envelope-tampered",
    "upgrade-write-fault",
    "secret-missing-deployment-id",
}
SECRET_FIXTURES = {
    "ad_sync_password_enc": ("connector-plain", "legacy:ad"),
    "ldap_sync_boot_enc": ("ldap-plain", "legacy:ldap"),
    "assist.api_key": ("assist-plain", "legacy:system"),
}


class Boot:
    """Consume ordered external events. A refusal must be terminal."""

    def __init__(self, case, observation):
        self.case = case
        self.name = case["id"]
        self.env = case.get("env", {})
        self.opts = case.get("storage", {})
        self.observation = observation
        self.logs = iter(observation["events"])
        self.requests = iter(observation["storage"])
        self.health = iter(observation["health"])

    def log(self, level, message):
        actual = next(self.logs, None)
        assert actual == [level, message], (actual, [level, message])

    def info(self, message):
        self.log("INFO", message)

    def call(self, method, operation, *, lock="", body="", key="", **extra):
        want = {
            "method": method,
            "operation": operation,
            "path": "/boot-bucket" + key,
            "lock": lock,
            "body": body,
            **extra,
        }
        if region := self.opts.get("region"):
            want["region"] = region
        call = next(self.requests, None)
        assert call == want, (call, want)

    def geo(self):
        cache = self.env.get("BOOT_GEOIP_SOURCE") == "cache"
        pinned = self.env.get("GEOIP_DB_SHA256")
        if not pinned:
            self.log(
                "WARN",
                "geoip: no trusted digest authority configured (GEOIP_DB_SHA256 unset) — the download-cache path refuses to arm, and a file already at the default cache path is remote-channel input that does NOT arm without a pinned digest either; to supply a database under operator authority, configure GEOIP_DB_PATH explicitly"
                if cache
                else "geoip: operator-provided database accepted without a digest pin (GEOIP_DB_SHA256 unset) — structural validation only, on the operator's own authority (residual risk recorded)",
            )
        mmdb = HERE.parents[3] / "tests/conformance/authzgates/us.mmdb"
        valid = self.case.get("geo") == "valid" and (
            pinned == hashlib.sha256(mmdb.read_bytes()).hexdigest()
            or not pinned
            and not cache
        )
        if valid:
            self.info(
                "geoip: cached database file present and matching the pinned digest"
                if cache
                else "geoip: operator database file present"
            )
            self.info("geoip: country resolution armed")
        else:
            self.log(
                "ERROR",
                "geoip: database unavailable — country resolution cannot arm (geo-block and country conditional-access conditions will not fire)",
            )
            self.log(
                "ERROR",
                "geoip: country resolution NOT armed — GEO_BLOCK_COUNTRIES and country conditional-access conditions cannot fire",
            )
            if self.env.get("GEO_BLOCK_COUNTRIES"):
                self.log(
                    "ERROR",
                    "geoip: GEO_BLOCK_COUNTRIES is configured but non-enforcing without a valid database — supply a validated database at the path above or unset GEO_BLOCK_COUNTRIES to acknowledge the gap",
                )
        return cache

    def storage(self):
        mode = self.env.get("WORM_MODE")
        missing = self.opts.get("missing")
        fault = self.opts.get("fault")
        if mode:
            self.call("HEAD", "bucket")
            if missing:
                self.info(
                    "WORM-configured first boot: creating blob bucket with Object Lock enabled"
                )
                self.call("PUT", "bucket", lock="true")
            if fault in ("bucket", "bucket-create"):
                return "WORM bucket bootstrap failed — refusing to start"
        self.call("GET", "uploads")
        if fault == "uploads":
            self.log("WARN", "startup: stale multipart abort encountered errors")
        for key, initiated in self.opts.get("uploads", []):
            # The fixture has one stale upload (year 2000) plus fresh uploads,
            # sometimes sharing the same key. Never re-list or delete a fresh ID.
            if initiated.startswith("2000-"):
                self.call("DELETE", "abort", key="/" + key, upload_id=f"id-{key}-2000")
                if fault == "abort":
                    self.log("WARN", "failed to abort stale multipart upload")
                else:
                    self.info("aborted stale multipart upload")
                    self.info("startup: aborted stale MinIO multipart uploads")
        self.call("HEAD", "bucket")
        if missing and not mode:
            self.info("blob bucket missing, creating")
            self.call("PUT", "bucket")
        healthy = fault not in ("bucket", "bucket-create")
        if self.name == "minio-health-write-fault":
            self.log("WARN", "failed to record MinIO health check in health_history")
        else:
            assert next(self.health, None) == ("ok" if healthy else "error")
        if healthy:
            self.info("MinIO startup check passed")
        else:
            self.log(
                "WARN",
                "startup: MinIO ping failed — blobs unavailable until MinIO is reachable",
            )
        if not mode:
            self.info("WORM immutability: disabled (WORM_MODE not set)")
            return None
        days = self.env["WORM_RETENTION_DAYS"]
        if mode not in ("governance", "compliance") or int(days) <= 0:
            return "WORM configuration invalid"
        self.call(
            "PUT",
            "object-lock",
            body={"Mode": mode.upper(), "Days": days, "ObjectLockEnabled": "Enabled"},
        )
        if fault == "object-lock":
            return "WORM startup check failed — gateway cannot start without compliant storage"
        self.info("WORM immutability: active")
        return None

    def run(self, index):
        name = self.name
        if self.geo():
            return None
        if name in POOL_AND_SCHEMA_REFUSALS:
            return POOL_AND_SCHEMA_REFUSALS[name]
        self.info("database schema version verified")
        if self.case.get("invalid_storage_path"):
            return "object storage client init failed"
        if name in RLS_REFUSALS:
            finding = next(self.logs)
            assert (
                finding[0] == "ERROR"
                and finding[1].startswith("native-RLS boot check: ")
                and RLS_REFUSALS[name] in finding[1]
            ), finding
            return "native-RLS boot check FAILED — refusing to start"
        self.info("native-RLS boot check: passed")
        if name == "partition-missing":
            self.log(
                "ERROR",
                "startup: create_monthly_partitions failed — audit/auth inserts will hard-fail once a month boundary passes without its partition",
            )
            return "monthly partition ensure failed — refusing to start"
        self.info("monthly partitions ready (current + next month, catalog-derived)")
        if name == "recovery-function-missing":
            return "database startup recovery failed — refusing to start"
        self.info("database startup recovery completed")
        if name == "recovery-no-admin":
            self.log("WARN", "startup recovery report: no admin user found")
        if refusal := self.storage():
            return refusal
        if self.case.get("file") in ("symlink", "directory", "empty-wide"):
            return "secret bootstrap failed"
        if name in ("toggle-table-missing", "toggle-registry-state-missing"):
            return "toggle init failed"
        if name == "security-seed-missing":
            return "security toggle seed check failed"
        if name in UPGRADE_REFUSALS:
            return "identity connector secret startup validation failed"
        # Each case seeds an unencrypted AD connector entry, including the empty string.
        if index == 0:
            self.info("legacy identity connector secrets encrypted at rest")
        self.info("server boot checks completed")
        return None

    def verify(self):
        boots = self.observation["boots"]
        assert len(boots) == self.case.get("repeat_boot", 1)
        for index, status in enumerate(boots):
            refusal = self.run(index)
            if refusal:
                self.log("ERROR", refusal)
                assert status == 1 and index == len(boots) - 1
            else:
                assert status == 0
        assert self.observation["exit"] == boots[-1]
        assert list(self.logs) == [], "extra startup events"
        assert list(self.requests) == [], "unexpected S3 effects"
        assert list(self.health) == [], "unexpected health records"
        self.check_file()
        self.check_database()

    def check_file(self):
        state = self.case.get("file", "existing")
        file = self.observation["file"]
        if state == "directory":
            assert set(file) == {"mode"} and file["mode"] == 0o755
        elif state == "symlink":
            assert file == {"mode": 0o777, "victim": "victim\n"}
        elif state == "empty-wide":
            assert file == {"mode": 0o644, "content": ""}
        else:
            contents = {
                "existing": "operator content\n",
                "content-wide": "preserved\n",
                "missing": "generated",
                "empty-private": "generated",
            }[state]
            assert file["mode"] == 0o600 and file["content"] == contents
            if self.case.get("repeat_boot", 1) > 1:
                assert file["idempotent"] is True

    def check_database(self):
        db = self.observation["database"]
        name = self.name
        if "effects" not in self.case:
            assert db == {}
        elif name in (
            "worm-policy-denied",
            "stale-list-denied",
            "minio-probe-denied",
            "minio-create-denied",
        ):
            assert db == {"minio": "error" if name.startswith("minio-") else "ok"}
        elif name == "recovery-no-admin":
            assert db == {
                "status": "pending",
                "error": "reset by startup_recovery after crash",
            }
        elif name == "generated-file-key-reload":
            assert db == {"encrypted": True, "format": "setjoin-config-secret"}
        elif name == "shared-owner-refused":
            assert db == {
                "partition": False,
                "partition_owner": None,
                "credentials": None,
            }
        elif name == "credential-split-and-partition-create":
            owner = urllib.parse.urlsplit(os.environ["TEST_DB_DSN"]).username
            assert db["partition"] is True and db["partition_owner"] == owner
            roles = {
                "owner": owner,
                "request": "setjoin_app",
                "worker": "setjoin_worker",
            }
            assert db["credentials"] == [
                [step, role, "setjoin-boot-" + step] for step, role in roles.items()
            ]
        elif name == "upgrade-flag-repair-and-repeat":
            assert db == {"flags": True, "unchanged": True}
        else:
            assert name in UPGRADE_REFUSALS | {"legacy-secret-upgrade"}
            assert db.keys() == SECRET_FIXTURES.keys()
            for key, (_, source) in SECRET_FIXTURES.items():
                # Connector and named batches commit separately. The injected
                # corrupt envelope is intentionally still marked unencrypted.
                named = key == "assist.api_key"
                committed = (
                    name == "legacy-secret-upgrade"
                    or name == "named-envelope-tampered"
                    and not named
                )
                tampered = (name == "named-envelope-tampered" and named) or (
                    name == "connector-envelope-tampered"
                    and key == "ad_sync_password_enc"
                )
                envelope = committed or tampered
                assert db[key] == {
                    "encrypted": committed,
                    "format": "setjoin-config-secret" if envelope else None,
                    "source": "legacy:ad"
                    if tampered
                    else source
                    if committed
                    else None,
                    "keyVersion": 1 if envelope else None,
                }, key
        if "BOOT_INSPECT_SECRETS" in self.env:
            assert self.observation["secrets"] == {
                key: value[0] for key, value in SECRET_FIXTURES.items()
            }


def main():
    if not __debug__:
        raise SystemExit("boot tests require Python assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    args = parser.parse_args()
    cases = json.loads((HERE / "cases.json").read_text())
    names = {c["id"] for c in cases}
    assert len(names) == len(cases) == 58
    completed = set()
    for case in cases:
        try:
            Boot(case, observe(case, args.binary)).verify()
        except Exception as exc:
            raise AssertionError(f"boot case {case['id']} failed") from exc
        completed.add(case["id"])
    assert completed == names
    print(f"Boot: {len(completed)} process cases passed")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Isolated package, external delivery and GitHub provenance contract tests."""

import base64
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deploy/packages"))

import build
import delivery
import formats
import inventory
import provenance
import sign
import trust

SHA = "a" * 40
FIRST = "2027.8.2"
LAST = "2027.10.1"
IMAGES = {"candidate": "1" * 64, "runtime": "2" * 64}
DEB_MEMBERS = ["debian-binary", "control.tar.xz", "data.tar.xz"]


def timestamp(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def write(path, body, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body if isinstance(body, bytes) else json.dumps(body).encode())
    path.chmod(mode)


def elf(arch, name, version):
    machines = {"amd64": 62, "arm64": 183, "loong64": 258}
    return (
        b"\x7fELF\x02\x01\x01"
        + bytes(9)
        + struct.pack("<HHI", 2, machines[arch], 1)
        + bytes(40)
        + (name + version).encode()
    )


def webmail(root, version):
    web = root / "webmail"
    write(web / "_app/version.json", {"version": version})
    write(web / "index.html", b"webmail")
    assets = []
    for name in ["index.html", "_app/version.json"]:
        data = (web / name).read_bytes()
        assets.append(
            {
                "path": "/" + name,
                "identityBytes": len(data),
                "identitySha256": hashlib.sha256(data).hexdigest(),
                "representations": {},
            }
        )
    write(
        web / "static-representations.v1.json",
        {
            "schemaVersion": 1,
            "buildId": version,
            "parameters": {"gzip": {"level": 9, "mtime": 0}, "brotli": {"quality": 5}},
            "assets": assets,
        },
    )


def fixture(
    root,
    version=LAST,
    arch="amd64",
    asr=True,
    *,
    channel="community",
    schema_version=None,
):
    for name in inventory.ASSETS:
        path = ROOT / name
        body = path.read_bytes() if path.exists() else b"#!/bin/bash\nexit 99\n"
        write(root / name, body, 0o755 if name in inventory.SCRIPTS else 0o644)
    for name in ("setjoind", "mailctl", "asrbotd"):
        if asr or name != "asrbotd":
            write(root / name, elf(arch, name, version), 0o755)
    webmail(root, version)
    write(root / "sql/reducers/example.sql", b"SELECT 1;\n")
    reviews = {}
    impacts = ("bootstrap", "additive", "destructive", "major", "additive")
    if schema_version is None:
        schema_version = 1 if version == FIRST else len(impacts)
    for i, impact in enumerate(impacts[:schema_version], 1):
        name = inventory.BASELINE if i == 1 else f"V{i:03d}__reviewed.sql"
        body = f"SELECT {i};\n".encode()
        write(root / "sql/dbschema" / name, body)
        if i > 1:
            reviews[name] = {
                "sha256": hashlib.sha256(body).hexdigest(),
                "impact": impact,
            }
    return {
        "schemaFloor": 1,
        "channels": [channel],
        "advisoryChannel": channel,
        "publishedAt": timestamp(-1),
        "expiresAt": timestamp(1),
        "minimumFreeBytes": 100,
        "majorBoundaries": [] if version == FIRST else ["2027.9.0"],
        "migrations": reviews,
    }


def package(root, version=LAST, arch="amd64", asr=True, **options):
    review = fixture(root, version, arch, asr, **options)
    release, advisory = build.manifest(root, arch, SHA, version, "a" * 64, review)
    write(root / "release.json", release)
    write(root / "advisory.json", advisory)
    return release


def keyring(root):
    private = {}
    records = []
    for name in ("first", "second"):
        pem = root / (name + ".pem")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", pem], check=True
        )
        pem.chmod(0o600)
        der = subprocess.check_output(
            ["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"]
        )
        records.append(
            {
                "id": name,
                "algorithm": "ed25519",
                "public_key": base64.b64encode(der[-32:]).decode().rstrip("="),
                "test_only": True,
            }
        )
        private[name] = pem
    return {"purpose": "release", "schema_version": 1, "keys": records}, private


class Provenance(unittest.TestCase):
    def test_api(self):
        repo = "setjoin/setjoin"
        run = {
            "id": 123,
            "path": ".github/workflows/server-build.yml",
            "event": "push",
            "head_branch": "v" + LAST,
            "head_sha": SHA,
            "head_repository": {"full_name": repo},
            "repository": {"full_name": repo},
            "status": "completed",
            "conclusion": "success",
        }
        ref = {"ref": "refs/tags/v" + LAST, "object": {"type": "commit", "sha": SHA}}
        annotated = dict(ref, object={"type": "tag", "sha": "b" * 40})

        def check(*responses, run_id="123"):
            with patch.object(provenance, "api", side_effect=responses) as api:
                provenance.check(repo, run_id, LAST, SHA)
                self.assertEqual(api.call_args_list[0].args, ("actions/runs/123",))
                self.assertEqual(api.call_args_list[1].args, ("git/ref/tags/v" + LAST,))

        check(run, ref)
        check(run, annotated, ref)
        for field, value in (
            ("id", 42),
            ("path", "other.yml"),
            ("event", "pull_request"),
            ("event", "workflow_dispatch"),
            ("head_branch", "main"),
            ("head_branch", "v2027.01.0"),
            ("head_sha", "c" * 40),
            ("repository", {"full_name": "fork/fork"}),
            ("head_repository", {"full_name": "fork/fork"}),
            ("status", "queued"),
            ("conclusion", None),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                check({**run, field: value}, ref)
        for invalid in ("", "123/../456", "123;exit 0", "-1"):
            with self.assertRaises(ValueError):
                check(run, ref, run_id=invalid)
        with self.assertRaises(ValueError):
            check(run, dict(ref, object={"type": "commit", "sha": "b" * 40}))
        with self.assertRaises(ValueError):
            check(run, *([annotated] * 8))
        with self.assertRaises(OSError):
            check(run, OSError("missing tag"))

    def test_workflow(self):
        raw = (ROOT / provenance.WORKFLOW).read_text()
        for expected in (
            "runs-on: ubuntu-24.04",
            "GITHUB_EVENT_NAME",
            "GITHUB_REF_TYPE",
            "git rev-parse HEAD",
            "GITHUB_SHA",
            "--locked",
            "npm --prefix webmail ci",
            "package-server-release.sh",
            "manifest-linux-amd64-",
        ):
            self.assertIn(expected, raw)
        self.assertNotIn("secrets.", raw)

    def test_compose_separates_runtime_and_owner(self):
        compose = (ROOT / "deploy/oci/compose.yml").read_text()
        runtime, owner = compose.split("  migrate:\n")
        self.assertIn('entrypoint: ["/sbin/init"]', runtime)
        self.assertIn("runtime@sha256:${RUNTIME_SHA256:?", runtime)
        self.assertIn("/opt/setjoin:/opt/setjoin:ro", runtime)
        self.assertNotIn("depends_on:", runtime)
        self.assertNotIn("db-credentials", runtime)
        self.assertNotIn("/oci/owner", runtime)
        self.assertNotIn("/oci/recovery", runtime)
        self.assertNotIn("docker.sock", compose)
        self.assertIn('profiles: ["upgrade"]', owner)
        self.assertIn('entrypoint: ["/candidate/mailctl"]', owner)
        self.assertIn('"schema", "apply", "--yes", "--handoff"', owner)
        self.assertIn("candidate@sha256:${CANDIDATE_SHA256:?", owner)
        self.assertIn("tty: false", owner)
        self.assertIn("/etc/setjoin/db-credentials.d:ro", owner)
        self.assertIn("/run/recovery:ro", owner)


class ServerRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="sj-778d-keys-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.roots, cls.private = keyring(Path(cls.temp.name))
        cls.keys = trust.public_keys(json.dumps(cls.roots).encode(), test_only=True)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="sj-778d-payload-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "draft"

    def test_version_and_committed_catalog(self):
        for value in (
            "0.0.0",
            "2027.09.1",
            "2027.0.1",
            "2027.13.0",
            "2027.1.01",
            "2027.1.65536",
            "v2027.1.0",
            "2027.1.0-beta",
            "2027.1.0+1",
        ):
            with self.assertRaises(ValueError):
                inventory.calver(value)
        self.assertLess(inventory.calver(FIRST), inventory.calver(LAST))
        with (
            patch.object(
                build,
                "git",
                side_effect=[SHA.encode(), b'[workspace.package]\nversion="0.0.0"'],
            ),
            self.assertRaisesRegex(ValueError, "CalVer"),
        ):
            build.source()
        for path in (ROOT / "sql/dbschema").glob("V*__*.sql"):
            self.assertRegex("sql/dbschema/" + path.name, inventory.MIGRATION)

    def test_architecture_optional_binary_and_skipped_boundary(self):
        for arch in ("amd64", "arm64", "loong64"):
            root = self.tmp / arch
            doc = package(root, arch=arch, asr=arch == "arm64")
            self.assertEqual(formats.verify(root), doc)
            files = {f["path"] for f in doc["files"]}
            self.assertEqual("asrbotd" in files, arch == "arm64")
            self.assertFalse(
                any("roots.json" in f or f.endswith(".pem") for f in files)
            )
            self.assertEqual(doc["majorBoundaries"], ["2027.9.0"])
            self.assertEqual([m["version"] for m in doc["migrations"]], [2, 3, 4, 5])
            self.assertEqual(doc["migrations"][1]["impact"], "destructive")
            wrong = "arm64" if arch == "amd64" else "amd64"
            write(root / "mailctl", elf(wrong, "mailctl", LAST), 0o755)
            with self.assertRaisesRegex(ValueError, "machine"):
                formats.verify(root)

    def test_missing_and_changed_reviews(self):
        review = fixture(self.root)
        name = "V003__reviewed.sql"
        records = review["migrations"]
        for row in (
            None,
            {"impact": "unknown"},
            {"sha256": "0" * 64},
            {"impact": None},
        ):
            changed = records.copy()
            if row is None:
                del changed[name]
            else:
                changed[name] = changed[name] | row
            with self.assertRaises(ValueError):
                build.manifest(
                    self.root,
                    "amd64",
                    SHA,
                    LAST,
                    "a" * 64,
                    dict(review, migrations=changed),
                )
        for override in (
            {"majorBoundaries": [LAST, FIRST]},
            {"majorBoundaries": [LAST, LAST]},
            {"publishedAt": timestamp(1)},
            {"expiresAt": timestamp(-1)},
            {"minimumFreeBytes": True},
        ):
            with self.assertRaises(ValueError):
                build.manifest(
                    self.root, "amd64", SHA, LAST, "a" * 64, review | override
                )

    def test_roots_and_exact_bytes(self):
        raw = json.dumps(self.roots).encode()
        with self.assertRaises(ValueError):
            trust.public_keys(raw)
        with self.assertRaises(ValueError):
            trust.public_keys(
                raw.replace(b"release", b"offline_update"), test_only=True
            )
        with self.assertRaises(ValueError):
            trust.public_keys(raw.replace(b'"second"', b'"first"'), test_only=True)
        colon_roots = json.loads(raw)
        colon_roots["keys"][0]["id"] = "release:key-1"
        colon_keys = trust.public_keys(json.dumps(colon_roots).encode(), test_only=True)
        self.assertIn("release:key-1", colon_keys)
        for bad_id in ("release/key-1", "release key-1"):
            bad_roots = json.loads(raw)
            bad_roots["keys"][0]["id"] = bad_id
            with self.assertRaises(ValueError):
                trust.public_keys(json.dumps(bad_roots).encode(), test_only=True)
        with self.assertRaises(ValueError):
            trust.parse(b'{"keys":[{"id":"one","id":"two"}]}')
        with (
            patch.dict(os.environ, SETJOIN_RELEASE_TRUST_ROOTS="inline"),
            self.assertRaisesRegex(ValueError, "inline"),
        ):
            trust.host_keys()
        package(self.root)
        path = self.root / "release.json"
        with self.assertRaises(FileNotFoundError):
            formats.verify(self.root, self.keys)
        trust.sign(path, self.keys, self.private)
        sig = json.loads((self.root / "release.json.sig").read_bytes())
        for bad in (sig[:1], [sig[0]] * 2, [sig[0], dict(sig[1], keyId="unknown")]):
            with self.assertRaises(ValueError):
                trust.authenticate(
                    self.keys, path.read_bytes(), json.dumps(bad).encode()
                )
        with self.assertRaises(ValueError):
            trust.authenticate(
                self.keys, path.read_bytes() + b" ", json.dumps(sig).encode()
            )

    def test_config_preflight_preserves_signed_package(self):
        release = package(self.root)
        config = self.tmp / "installer config.env"
        sentinel = "private-preflight-value"
        permitted = (
            'ACME_EMAIL=""\n'
            "TLS_DNS_CONFIG=''\n"
            "TLS_AUTOCERT_CACHE_DIR=/var/cache/setjoin\n"
        )
        for name, settings, environment, trigger in (
            ("allowed", permitted, {}, None),
            ("file", f'TLS_DNS_TSIG_SECRET="{sentinel}"\n', {}, "TLS_DNS_TSIG_SECRET"),
            ("environment", permitted, {"ACME_EMAIL": sentinel}, "ACME_EMAIL"),
        ):
            with self.subTest(source=name):
                signed = self.tmp / name
                sign.sign_payload(self.root, signed, self.keys, self.private)
                config.write_text(settings, encoding="utf-8")
                # Use normal Python cache settings even if the outer suite disables them.
                result = subprocess.run(
                    [
                        "bash",
                        "-ec",
                        'source "$1"; check_no_retired_acme_config "$2"',
                        "preflight",
                        signed / "deploy/scripts/lib-livekit.sh",
                        config,
                    ],
                    cwd=self.tmp,
                    env={"PATH": os.environ["PATH"], **environment},
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotIn(sentinel, result.stdout + result.stderr)
                self.assertEqual(result.returncode, 1 if trigger else 0, result.stderr)
                if trigger:
                    self.assertIn(f"triggers=[{trigger}]", result.stderr)
                self.assertEqual(formats.verify(signed, self.keys), release)

    def test_mixed_and_altered_payload(self):
        package(self.root)
        root = self.tmp / "signed"
        sign.sign_payload(self.root, root, self.keys, self.private)
        for name in (
            "setjoind",
            "mailctl",
            "sql/dbschema/V003__reviewed.sql",
            "webmail/_app/version.json",
            "advisory.json",
            "release.json.sig",
        ):
            path = root / name
            original = path.read_bytes()
            path.write_bytes(original[:-1] + b"x")
            with self.subTest(name=name), self.assertRaises(ValueError):
                formats.verify(root, self.keys)
            path.write_bytes(original)
        extra = root / "webmail/extra"
        extra.write_bytes(b"extra")
        with self.assertRaises(ValueError):
            formats.verify(root, self.keys)
        extra.unlink()
        os.link(root / "mailctl", extra)
        with self.assertRaises(ValueError):
            formats.verify(root, self.keys)
        extra.unlink()
        if os.name == "posix":
            extra.symlink_to(root / "mailctl")
            with self.assertRaises(ValueError):
                formats.verify(root, self.keys)
            extra.unlink()
            (root / "setjoind").chmod(0o644)
            with self.assertRaises(ValueError):
                formats.verify(root, self.keys)

    def test_reject_inconsistent_metadata_before_signing(self):
        doc = package(self.root)
        for override in (
            {"format": "setjoin.advisory.v1"},
            {"channels": ["community", "community"]},
            {"migrations": doc["migrations"][1:]},
            {"files": [*doc["files"], doc["files"][0]]},
            {"files": [dict(doc["files"][0], size=0), *doc["files"][1:]]},
            {"minimumFreeBytes": 2**64 - 1},
            {"unexpected": True},
        ):
            write(self.root / "release.json", doc | override)
            with self.assertRaises(ValueError):
                formats.verify(self.root)
        write(self.root / "release.json", doc)
        write(self.root / "webmail/_app/version.json", {"version": FIRST})
        files = inventory.inventory(self.root, "amd64")
        with self.assertRaisesRegex(ValueError, "identity"):
            inventory.webmail(self.root, files)

    def test_initial_and_patch_catalogs(self):
        initial_root = self.tmp / "initial"
        initial = package(initial_root, FIRST)
        self.assertEqual(initial["schemaVersion"], 1)
        self.assertEqual(initial["migrations"], [])
        self.assertEqual(initial["legacySources"], [])
        self.assertEqual(formats.verify(initial_root), initial)
        baseline_path = "sql/dbschema/" + inventory.BASELINE
        (baseline,) = [row for row in initial["files"] if row["path"] == baseline_path]
        self.assertEqual(
            baseline["sha256"],
            hashlib.sha256((initial_root / baseline_path).read_bytes()).hexdigest(),
        )

        patch_root = self.tmp / "patch"
        review = fixture(patch_root, schema_version=2)
        patch, _ = build.manifest(patch_root, "amd64", SHA, LAST, "a" * 64, review)
        self.assertEqual(patch["schemaVersion"], 2)
        self.assertEqual(
            patch["migrations"],
            [
                {
                    "version": 2,
                    "file": "V002__reviewed.sql",
                    **review["migrations"]["V002__reviewed.sql"],
                }
            ],
        )
        self.assertIn(baseline, patch["files"])

    def test_rejects_retired_sources_and_stale_baselines(self):
        review = fixture(self.root)
        release, advisory = build.manifest(
            self.root, "amd64", SHA, LAST, "a" * 64, review
        )
        write(self.root / "advisory.json", advisory)
        for bad_sources in (
            {},
            None,
            "[]",
            [{"sourceReleaseId": "old", "schemaVersion": 1, "treeSha256": "b" * 64}],
        ):
            with self.subTest(sources=bad_sources):
                with self.assertRaisesRegex(ValueError, "legacy sources"):
                    build.manifest(
                        self.root,
                        "amd64",
                        SHA,
                        LAST,
                        "a" * 64,
                        review | {"legacySources": bad_sources},
                    )
                write(
                    self.root / "release.json", release | {"legacySources": bad_sources}
                )
                with self.assertRaisesRegex(ValueError, "legacy sources"):
                    formats.verify(self.root)
        for change, message in (
            ({"schemaFloor": 335, "schemaVersion": 340}, "bad schema floor"),
            (
                {
                    "files": [
                        r
                        for r in release["files"]
                        if r["path"] != "sql/dbschema/" + inventory.BASELINE
                    ]
                },
                "missing canonical baseline",
            ),
            (
                {
                    "files": [
                        r
                        for r in release["files"]
                        if r["path"] != "sql/dbschema/V002__reviewed.sql"
                    ]
                },
                "not contiguous",
            ),
        ):
            write(self.root / "release.json", release | change)
            with (
                self.subTest(change=message),
                self.assertRaisesRegex(ValueError, message),
            ):
                formats.verify(self.root)
        write(self.root / "release.json", release)
        write(self.root / "sql/dbschema" / inventory.BASELINE, b"old V001")
        with self.assertRaisesRegex(ValueError, "inventory mismatch"):
            formats.verify(self.root)

    def signed_delivery(self, version, *, channel="community", schema_version=None):
        root = self.tmp / version
        release = package(root, version, channel=channel, schema_version=schema_version)
        signed = self.tmp / (version + "-signed")
        sign.sign_payload(root, signed, self.keys, self.private)
        artifacts = self.tmp / (version + "-artifacts")
        formats.build(signed, artifacts, [], self.keys)
        for kind in ("deb", "rpm"):
            write(
                artifacts / delivery.filename(release, kind),
                (version + kind).encode(),
            )
        sign.sign_index(signed, artifacts, IMAGES, self.keys, self.private)
        return artifacts

    def test_pair_delivery_and_replay(self):
        state = self.tmp / "state"
        state.mkdir()
        deliveries = []
        for version in (FIRST, LAST):
            artifacts = self.signed_delivery(version)
            deliveries.append(artifacts)
            index = delivery.admit(
                artifacts, self.keys, "amd64", "community", "tar.gz", None, state
            )
            self.assertEqual(index["version"], version)
        first, last = deliveries
        delivery.admit(last, self.keys, "amd64", "community", "deb", None, state)
        delivery.verify(
            last,
            self.keys,
            "amd64",
            "community",
            "candidate",
            "sha256:" + IMAGES["candidate"],
        )
        mark = state / "delivery-high-water.json"
        accepted = mark.read_bytes()
        with self.assertRaisesRegex(ValueError, "downgrade"):
            delivery.admit(first, self.keys, "amd64", "community", "rpm", None, state)
        with self.assertRaisesRegex(ValueError, "equivocation"):
            delivery.advance(state, dict(index, manifestSha256="b" * 64))
        for arch, channel, kind, image in (
            ("arm64", "community", "deb", None),
            ("amd64", "enterprise", "deb", None),
            ("amd64", "community", "candidate", "sha256:" + IMAGES["runtime"]),
        ):
            with self.assertRaises(ValueError):
                delivery.admit(last, self.keys, arch, channel, kind, image, state)
        for kind in delivery.TRANSPORTS:
            with (last / delivery.filename(index, kind)).open("ab") as f:
                f.write(b"tampered")
            with self.assertRaisesRegex(ValueError, "transport mismatch"):
                delivery.admit(last, self.keys, "amd64", "community", kind, None, state)
        self.assertEqual(mark.read_bytes(), accepted)
        self.assertEqual(len(list(state.glob("quarantine-*/rejection.json"))), 7)

    def test_enterprise_offline_patch(self):
        # ARCH-042, #772 story 6 and TRANSACTIONAL_RELEASE.md. Only the selected
        # archive and its signed metadata travel to the offline host.
        state = self.tmp / "state"
        state.mkdir()
        mark = state / "delivery-high-water.json"

        def offline(version, schema_version):
            artifacts = self.signed_delivery(
                version, channel="enterprise", schema_version=schema_version
            )
            incoming = self.tmp / (version + "-offline")
            incoming.mkdir(mode=0o700)
            for name in ("release.json", "advisory.json", "delivery.json"):
                for suffix in ("", ".sig"):
                    path = name + suffix
                    write(incoming / path, (artifacts / path).read_bytes(), 0o600)
            archive = f"setjoin-{version}-amd64.tar.gz"
            write(incoming / archive, (artifacts / archive).read_bytes(), 0o600)
            return incoming

        def admit(incoming, channel="enterprise"):
            return delivery.admit(
                incoming,
                self.keys,
                "amd64",
                channel,
                "tar.gz",
                None,
                state,
                pending_path=self.tmp / ".package-pending",
            )

        def accept(incoming, version, schema_version):
            index = admit(incoming)
            manifest = (incoming / "release.json").read_bytes()
            archive = (incoming / f"setjoin-{version}-amd64.tar.gz").read_bytes()
            self.assertEqual(json.loads(manifest)["schemaVersion"], schema_version)
            self.assertEqual(index["channel"], "enterprise")
            self.assertEqual(index["version"], version)
            self.assertEqual(
                index["manifestSha256"], hashlib.sha256(manifest).hexdigest()
            )
            self.assertEqual(
                index["sha256"]["tar.gz"], hashlib.sha256(archive).hexdigest()
            )
            self.assertEqual(
                index, json.loads((incoming / "delivery.json").read_bytes())
            )
            self.assertEqual(json.loads(mark.read_bytes()), index)
            return index

        def reject(incoming, reason, channel="enterprise"):
            before = mark.read_bytes()
            receipts = set(state.glob("quarantine-*/rejection.json"))
            with self.assertRaisesRegex(ValueError, f"^{reason}$"):
                admit(incoming, channel)
            self.assertEqual(mark.read_bytes(), before)
            (receipt,) = set(state.glob("quarantine-*/rejection.json")) - receipts
            self.assertEqual(
                json.loads(receipt.read_bytes()),
                {
                    "reason": "delivery verification failed",
                    "deliverySha256": hashlib.sha256(
                        (incoming / "delivery.json").read_bytes()
                    ).hexdigest(),
                },
            )

        # Crossing 9 -> 10 distinguishes numeric patch ordering from string order.
        initial = offline("2027.10.9", 1)
        update = offline("2027.10.10", 2)
        accept(initial, "2027.10.9", 1)
        reject(update, "package identity mismatch", "community")

        incomplete = shutil.copytree(update, self.tmp / "incomplete")
        signatures = incomplete / "delivery.json.sig"
        write(signatures, json.loads(signatures.read_bytes())[:1], 0o600)
        reject(incomplete, "signer count")

        stale = shutil.copytree(update, self.tmp / "stale")
        for name in ("advisory.json", "advisory.json.sig"):
            shutil.copyfile(initial / name, stale / name)
        reject(stale, "advisory identity mismatch")

        mixed = shutil.copytree(update, self.tmp / "mixed")
        shutil.copyfile(
            initial / "setjoin-2027.10.9-amd64.tar.gz",
            mixed / "setjoin-2027.10.10-amd64.tar.gz",
        )
        reject(mixed, "transport mismatch")

        accepted = accept(update, "2027.10.10", 2)
        saved = mark.read_bytes()
        self.assertEqual(admit(update), accepted)
        self.assertEqual(mark.read_bytes(), saved)
        reject(initial, "downgrade or same-version equivocation")

    def test_delivery_state_under_private_umask(self):
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        state = self.tmp / "state"
        delivery.prepare_state(state, owner_uid=os.getuid(), check_parent=False)
        self.assertEqual(state.stat().st_mode & 0o7777, 0o755)
        self.assertEqual(os.umask(0o077), 0o077)

        state.chmod(0o700)
        child = state / "backups"
        child.mkdir()
        receipt = child / "receipt"
        receipt.write_bytes(b"private")
        delivery.prepare_state(state, owner_uid=os.getuid(), check_parent=False)
        self.assertEqual(state.stat().st_mode & 0o7777, 0o700)
        self.assertEqual(child.stat().st_mode & 0o7777, 0o700)
        self.assertEqual(receipt.stat().st_mode & 0o7777, 0o600)
        self.assertEqual(receipt.read_bytes(), b"private")
        self.assertEqual(os.umask(0o077), 0o077)

    def test_delivery_state_creation_collision_preserves_other_creator(self):
        state = self.tmp / "state"
        mkdir = os.mkdir

        def concurrent_create(path, mode):
            mkdir(path, 0o700)
            (state / "delivery-high-water.json").write_bytes(b"other writer")
            mkdir(path, mode)

        with (
            patch.object(os, "mkdir", side_effect=concurrent_create),
            self.assertRaises(FileExistsError),
        ):
            delivery.prepare_state(state, owner_uid=os.getuid(), check_parent=False)
        self.assertEqual(state.stat().st_mode & 0o7777, 0o700)
        self.assertEqual(
            (state / "delivery-high-water.json").read_bytes(), b"other writer"
        )

    def test_failed_delivery_state_chmod_leaves_private_state(self):
        state = self.tmp / "state"
        with (
            patch.object(os, "chmod", side_effect=PermissionError("read-only fixture")),
            self.assertRaises(PermissionError),
        ):
            delivery.prepare_state(state, owner_uid=os.getuid(), check_parent=False)
        self.assertEqual(state.stat().st_mode & 0o7777, 0o700)
        delivery.prepare_state(state, owner_uid=os.getuid(), check_parent=False)
        self.assertEqual(state.stat().st_mode & 0o7777, 0o700)
        self.assertEqual(list(state.iterdir()), [])

    def test_delivery_prepare_state_and_activation_coordination(self):
        import fcntl

        parent = self.tmp / "var-lib"
        parent.mkdir()
        pristine = parent / "setjoin"
        delivery.prepare_state(pristine, owner_uid=os.getuid(), check_parent=False)
        self.assertTrue(pristine.is_dir())
        self.assertEqual(pristine.stat().st_mode & 0o777, 0o755)

        legacy = self.tmp / "v335-state"
        legacy.mkdir(mode=0o775)
        sub = legacy / "backups"
        sub.mkdir(mode=0o700)
        (sub / "keep").write_text("ok")
        with patch.object(os, "chown") as chown_mock:
            delivery.prepare_state(
                legacy,
                setjoin_uid=os.getuid(),
                owner_uid=os.getuid() + 1,
                check_parent=False,
            )
            chown_mock.assert_called_once_with(legacy, os.getuid() + 1, os.getuid() + 1)
        self.assertEqual(legacy.stat().st_mode & 0o777, 0o755)
        self.assertEqual((sub / "keep").read_text(), "ok")

        with self.assertRaisesRegex(ValueError, "unexpected state owner"):
            delivery.prepare_state(
                legacy,
                setjoin_uid=os.getuid() + 2,
                owner_uid=os.getuid() + 1,
                check_parent=False,
            )
        symlink_state = parent / "symlink-state"
        symlink_state.symlink_to(pristine)
        with self.assertRaisesRegex(ValueError, "invalid state directory"):
            delivery.prepare_state(
                symlink_state, owner_uid=os.getuid(), check_parent=False
            )

        state = self.tmp / "state-coord"
        state.mkdir()
        pending_file = self.tmp / ".package-pending"
        other_index = {
            "format": "setjoin.delivery.v1",
            "version": LAST,
            "sourceCommit": SHA,
            "arch": "amd64",
            "channel": "community",
            "manifestSha256": "c" * 64,
            "publishedAt": timestamp(-1),
            "expiresAt": timestamp(1),
            "sha256": {
                k: "1" * 64 for k in ("deb", "rpm", "tar.gz", "candidate", "runtime")
            },
        }
        receipt = {
            "format": "setjoin.package-pending.v1",
            "phase": "applying",
            "fromReleaseId": FIRST,
            "fromSchema": 1,
            "toReleaseId": "2027.9.0",
            "manifestSha256": "d" * 64,
            "recoverySetId": None,
        }
        write(pending_file, receipt, 0o600)
        with self.assertRaisesRegex(ValueError, "incomplete package activation"):
            delivery.advance(state, other_index, pending_path=pending_file)

        write(pending_file, receipt | {"phase": "staged"}, 0o600)
        lock_file = state / ".activation-lock"
        fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError, "activation is in progress"):
                delivery.advance(state, other_index, pending_path=pending_file)
        finally:
            os.close(fd)

        delivery.advance(state, other_index, pending_path=pending_file)
        self.assertEqual(
            json.loads((state / "delivery-high-water.json").read_text()), other_index
        )

    def test_unreadable_staged_directory_stops_debian_publication(self):
        package(self.root)
        source = self.root / "webmail"
        source.chmod(0o700)
        output = self.tmp / "artifacts"
        scandir = os.scandir
        failed = False

        def scan_once(path):
            nonlocal failed
            if not failed and not isinstance(path, int):
                directory = Path(path)
                if directory.name == "webmail" and directory != source:
                    failed = True
                    raise PermissionError("cannot scan staged webmail")
            return scandir(path)

        with (
            patch.object(os, "scandir", side_effect=scan_once),
            self.assertRaisesRegex(PermissionError, "cannot scan staged webmail"),
        ):
            formats.build(self.root, output, ["deb"], None)
        self.assertEqual(set(self.tmp.iterdir()), {self.root})
        self.assertEqual(source.stat().st_mode & 0o7777, 0o700)
        formats.verify(self.root)

    def test_debian_directory_failure_does_not_publish(self):
        package(self.root)
        output = self.tmp / "rejected"
        chmod = os.chmod

        def read_only_control(path, mode, **kwargs):
            if Path(path).name == "DEBIAN":
                raise PermissionError("read-only control directory")
            chmod(path, mode, **kwargs)

        with (
            patch.object(os, "chmod", side_effect=read_only_control),
            self.assertRaisesRegex(PermissionError, "read-only control directory"),
        ):
            formats.build(self.root, output, ["deb"], None)
        self.assertFalse(output.exists())
        self.assertEqual(set(self.tmp.iterdir()), {self.root})

    def verify_private_umask_deb(self, signed):
        prefix = Path(f"usr/lib/setjoin/packages/{LAST}-amd64")
        payload = {
            prefix / path.relative_to(signed): (
                path.stat().st_mode & 0o7777,
                path.read_bytes(),
            )
            for path in signed.rglob("*")
            if path.is_file()
        }
        output = self.tmp / "private-build"
        work_modes = []
        run = subprocess.run

        def observe_build(args, **kwargs):
            if args[0] == "dpkg-deb" and "--build" in args:
                staged = Path(args[args.index("--build") + 1])
                work_modes.append(staged.parent.stat().st_mode & 0o7777)
            return run(args, **kwargs)

        previous = os.umask(0o077)
        try:
            with patch.object(subprocess, "run", observe_build):
                formats.build(signed, output, ["deb"], self.keys)
        finally:
            observed = os.umask(previous)
        self.assertEqual(work_modes, [0o700])
        self.assertEqual(output.stat().st_mode & 0o7777, 0o700)
        self.assertEqual(observed, 0o077)
        self.assertEqual(self.tmp.stat().st_mode & 0o7777, 0o700)
        self.assertEqual((signed / "webmail").stat().st_mode & 0o7777, 0o700)

        (deb,) = output.glob("*.deb")
        metadata = {}
        for name, mode in (("control", 0o644), ("postinst", 0o755)):
            template = (ROOT / "deploy/packages/debian" / name).read_bytes()
            metadata[Path(name)] = (
                mode,
                template.replace(b"@VERSION@", LAST.encode()).replace(
                    b"@ARCH@", b"amd64"
                ),
            )
        for option, files in (
            ("--ctrl-tarfile", metadata),
            ("--fsys-tarfile", payload),
        ):
            dirs = {parent for name in files for parent in name.parents}
            stream = subprocess.check_output(["dpkg-deb", option, deb])
            with tarfile.open(fileobj=io.BytesIO(stream)) as archive:
                for item in archive:
                    name = Path(item.name)
                    if item.isdir():
                        dirs.remove(name)
                        self.assertEqual(item.mode, 0o755, name)
                    else:
                        self.assertTrue(item.isfile(), name)
                        mode, data = files.pop(name)
                        self.assertEqual(item.mode, mode, name)
                        self.assertEqual(archive.extractfile(item).read(), data, name)
            self.assertFalse(dirs, dirs)
            self.assertFalse(files, list(files))

    def test_native_packages(self):
        kinds = [
            k
            for k, cmd in (("deb", "dpkg-deb"), ("rpm", "rpmbuild"))
            if shutil.which(cmd)
        ]
        if os.getenv("REQUIRE_NATIVE_PACKAGES") == "1":
            self.assertEqual(kinds, ["deb", "rpm"])
        if len(kinds) != 2:
            print(
                f"Native package builders available: {kinds}. Linux qualification incomplete.",
                file=sys.stderr,
            )
        if not kinds:
            self.skipTest("requires dpkg-deb or rpmbuild")
        package(self.root)
        signed = self.tmp / "signed"
        sign.sign_payload(self.root, signed, self.keys, self.private)
        if "deb" in kinds:
            (signed / "webmail").chmod(0o700)
            self.verify_private_umask_deb(signed)
        for root, keys in ((self.root, None), (signed, self.keys)):
            output = self.tmp / (root.name + "-artifacts")
            formats.build(root, output, kinds, keys)
            if "deb" in kinds:
                (deb,) = output.glob("*.deb")
                listing = subprocess.check_output(["ar", "t", deb], text=True)
                self.assertEqual(listing.splitlines(), DEB_MEMBERS)
            if keys and len(kinds) == 2:
                if os.getenv("REQUIRE_NATIVE_PACKAGES") == "1":
                    self.native_signatures(output)
                formats.verify_native(root, output, formats.verify(root, keys), keys)
            expected = f"/usr/lib/setjoin/packages/{LAST}-amd64"
            for kind in kinds:
                (artifact,) = output.glob("*." + kind)
                if kind == "deb":
                    unpacked = self.tmp / (root.name + "-unpacked")
                    subprocess.run(["dpkg-deb", "-R", artifact, unpacked], check=True)
                    hook = (unpacked / "DEBIAN/postinst").read_text()
                    formats.verify(unpacked / expected.lstrip("/"), keys)
                else:
                    hook = subprocess.check_output(
                        ["rpm", "-qp", "--scripts", artifact], text=True
                    )
                    listing = subprocess.check_output(
                        ["rpm", "-qpl", artifact], text=True
                    )
                    self.assertIn(expected + "/mailctl\n", listing)
                self.assertIn(
                    "/usr/local/lib/setjoin/package-postinstall.sh " + expected, hook
                )
                self.assertNotIn("systemctl", hook)
                self.assertNotIn("deb-systemd-invoke", hook)

    def native_signatures(self, output):
        home = self.tmp / "gnupg"
        home.mkdir(mode=0o700)
        with patch.dict(os.environ, GNUPGHOME=str(home)):
            try:
                subprocess.run(
                    [
                        "gpg",
                        "--batch",
                        "--passphrase",
                        "",
                        "--quick-generate-key",
                        "Setjoin Fixture <fixture@example.invalid>",
                        "rsa2048",
                        "sign",
                        "0",
                    ],
                    check=True,
                )
                keys = subprocess.check_output(
                    ["gpg", "--batch", "--with-colons", "--list-secret-keys"], text=True
                )
                fingerprint = next(
                    row.split(":")[9]
                    for row in keys.splitlines()
                    if row.startswith("fpr:")
                )
                for kind in ("deb", "rpm"):
                    (path,) = output.glob("*." + kind)
                    before = trust.digest(path)
                    formats.native_sign(path, fingerprint)
                    self.assertNotEqual(trust.digest(path), before)
                    if kind == "deb":
                        self.verify_debian_origin(path, fingerprint)
            finally:
                subprocess.run(["gpgconf", "--kill", "all"], check=True)

    def verify_debian_origin(self, path, fingerprint):
        members = subprocess.check_output(["ar", "t", path], text=True).splitlines()
        self.assertEqual(members, [*DEB_MEMBERS, "_gpgorigin"])
        parts = [subprocess.check_output(["ar", "p", path, name]) for name in members]
        self.assertTrue(all(parts))
        signature = self.tmp / "origin.sig"
        signature.write_bytes(parts.pop())

        def verify(payload):
            return subprocess.run(
                [
                    "gpg",
                    "--batch",
                    "--no-auto-key-retrieve",
                    "--status-fd=1",
                    "--verify",
                    signature,
                    "-",
                ],
                input=b"".join(payload),
                capture_output=True,
                check=False,
            )

        valid = verify(parts)
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertIn(f"[GNUPG:] VALIDSIG {fingerprint} ".encode(), valid.stdout)
        for index in (1, 2):
            with self.subTest(member=members[index]):
                changed = parts.copy()
                changed[index] += b"!"
                invalid = verify(changed)
                self.assertEqual(invalid.returncode, 1, invalid.stderr)
                self.assertIn(
                    f"[GNUPG:] BADSIG {fingerprint[-16:]} ".encode(), invalid.stdout
                )


if __name__ == "__main__":
    unittest.main()

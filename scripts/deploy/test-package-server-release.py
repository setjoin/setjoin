#!/usr/bin/env python3
"""Isolated package, external delivery and GitHub provenance contract tests."""

import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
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
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def fixture(root, version=LAST, arch="amd64", asr=True):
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
    for i, impact in enumerate(("bootstrap", "additive", "destructive", "major", "additive"), 1):
        if version == FIRST and i > 2:
            break
        name = f"V{i:03d}__reviewed.sql"
        body = f"SELECT {i};\n".encode()
        write(root / "sql/dbschema" / name, body)
        if i > 1:
            reviews[name] = {"sha256": hashlib.sha256(body).hexdigest(), "impact": impact}
    return {
        "schemaFloor": 1,
        "channels": ["community"],
        "advisoryChannel": "community",
        "publishedAt": timestamp(-1),
        "expiresAt": timestamp(1),
        "minimumFreeBytes": 100,
        "majorBoundaries": [] if version == FIRST else ["2027.9.0"],
        "migrations": reviews,
    }


def package(root, version=LAST, arch="amd64", asr=True):
    review = fixture(root, version, arch, asr)
    release, advisory = build.manifest(root, arch, SHA, version, "a" * 64, review)
    write(root / "release.json", release)
    write(root / "advisory.json", advisory)
    return release


def keyring(root):
    private = {}
    records = []
    for name in ("first", "second"):
        pem = root / (name + ".pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", pem], check=True)
        pem.chmod(0o600)
        der = subprocess.check_output(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"])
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
        for value in ("0.0.0", "2027.09.1", "2027.0.1", "2027.13.0", "2027.1.01",
                      "2027.1.65536", "v2027.1.0", "2027.1.0-beta", "2027.1.0+1"):
            with self.assertRaises(ValueError):
                inventory.calver(value)
        self.assertLess(inventory.calver(FIRST), inventory.calver(LAST))
        with patch.object(build, "git", side_effect=[SHA.encode(), b'[workspace.package]\nversion="0.0.0"']):
            with self.assertRaisesRegex(ValueError, "CalVer"):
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
            self.assertFalse(any("roots.json" in f or f.endswith(".pem") for f in files))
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
        for row in (None, {"impact": "unknown"}, {"sha256": "0" * 64}, {"impact": None}):
            changed = records.copy()
            if row is None:
                del changed[name]
            else:
                changed[name] = changed[name] | row
            with self.assertRaises(ValueError):
                build.manifest(self.root, "amd64", SHA, LAST, "a" * 64, dict(review, migrations=changed))
        for override in (
            {"majorBoundaries": [LAST, FIRST]},
            {"majorBoundaries": [LAST, LAST]},
            {"publishedAt": timestamp(1)},
            {"expiresAt": timestamp(-1)},
            {"minimumFreeBytes": True},
        ):
            with self.assertRaises(ValueError):
                build.manifest(self.root, "amd64", SHA, LAST, "a" * 64, review | override)

    def test_roots_and_exact_bytes(self):
        raw = json.dumps(self.roots).encode()
        with self.assertRaises(ValueError):
            trust.public_keys(raw)
        with self.assertRaises(ValueError):
            trust.public_keys(raw.replace(b"release", b"offline_update"), test_only=True)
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
        with patch.dict(os.environ, SETJOIN_RELEASE_TRUST_ROOTS="inline"):
            with self.assertRaisesRegex(ValueError, "inline"):
                trust.host_keys()
        package(self.root)
        path = self.root / "release.json"
        with self.assertRaises(FileNotFoundError):
            formats.verify(self.root, self.keys)
        trust.sign(path, self.keys, self.private)
        sig = json.loads((self.root / "release.json.sig").read_bytes())
        for bad in (sig[:1], [sig[0]] * 2, [sig[0], dict(sig[1], keyId="unknown")]):
            with self.assertRaises(ValueError):
                trust.authenticate(self.keys, path.read_bytes(), json.dumps(bad).encode())
        with self.assertRaises(ValueError):
            trust.authenticate(self.keys, path.read_bytes() + b" ", json.dumps(sig).encode())

    def test_mixed_and_altered_payload(self):
        package(self.root)
        root = self.tmp / "signed"
        sign.sign_payload(self.root, root, self.keys, self.private)
        for name in (
            "setjoind", "mailctl", "sql/dbschema/V003__reviewed.sql",
            "webmail/_app/version.json", "advisory.json", "release.json.sig",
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

    def test_legacy_sources_admission_and_validation(self):
        review = fixture(self.root)
        for number, impact in ((335, "additive"), (336, "additive"), (337, "additive")):
            name = f"V{number}__legacy_cutover.sql"
            body = f"SELECT {number};\n".encode()
            write(self.root / "sql/dbschema" / name, body)
            review["migrations"][name] = {
                "sha256": hashlib.sha256(body).hexdigest(),
                "impact": impact,
            }
        review["schemaFloor"] = 335
        review["migrations"] = {
            name: meta
            for name, meta in review["migrations"].items()
            if int(name[1:].split("__", 1)[0]) > 335
        }
        valid_entries = [
            {
                "sourceReleaseId": "2027.7.0-legacy_1.rc",
                "schemaVersion": 335,
                "treeSha256": "b" * 64,
            },
            {
                "sourceReleaseId": "2027.8.0-bootstrap",
                "schemaVersion": 336,
                "treeSha256": "c" * 64,
            },
        ]
        release, advisory = build.manifest(
            self.root, "amd64", SHA, LAST, "a" * 64, review | {"legacySources": valid_entries}
        )
        self.assertEqual(release["legacySources"], valid_entries)
        write(self.root / "release.json", release)
        write(self.root / "advisory.json", advisory)
        signed = self.tmp / "legacy-signed"
        sign.sign_payload(self.root, signed, self.keys, self.private)
        self.assertEqual(formats.verify(signed, self.keys)["legacySources"], valid_entries)

        for bad_sources in (
            {},
            None,
            [{"sourceReleaseId": "legacy-1", "schemaVersion": 335}],
            [{**valid_entries[0], "extra": True}],
            [{**valid_entries[0], "sourceReleaseId": ""}],
            [{**valid_entries[0], "sourceReleaseId": "-bad"}],
            [{**valid_entries[0], "sourceReleaseId": "2027.7.0-legacy_1:rc"}],
            [{**valid_entries[0], "sourceReleaseId": "bad/path"}],
            [{**valid_entries[0], "sourceReleaseId": "a" * 129}],
            [{**valid_entries[0], "schemaVersion": True}],
            [{**valid_entries[0], "schemaVersion": "335"}],
            [{**valid_entries[0], "schemaVersion": 334}],
            [{**valid_entries[0], "schemaVersion": 337}],
            [{**valid_entries[0], "treeSha256": "B" * 64}],
            [{**valid_entries[0], "treeSha256": "b" * 63}],
            [valid_entries[0], {**valid_entries[0], "sourceReleaseId": "other"}],
        ):
            with self.subTest(bad=bad_sources):
                with self.assertRaises(ValueError):
                    build.manifest(
                        self.root, "amd64", SHA, LAST, "a" * 64, review | {"legacySources": bad_sources}
                    )
                write(self.root / "release.json", release | {"legacySources": bad_sources})
                with self.assertRaises(ValueError):
                    formats.verify(self.root)
        with self.assertRaises(ValueError):
            inventory.validate_legacy_sources(
                release | {"legacySources": [{**valid_entries[0], "sourceReleaseId": "2027.7.0-legacy_1:rc"}]}
            )

    def test_pair_delivery_and_replay(self):
        state = self.tmp / "state"
        state.mkdir()
        deliveries = []
        for version in (FIRST, LAST):
            root = self.tmp / version
            release = package(root, version)
            signed = self.tmp / (version + "-signed")
            sign.sign_payload(root, signed, self.keys, self.private)
            artifacts = self.tmp / (version + "-artifacts")
            formats.build(signed, artifacts, [], self.keys)
            for kind in ("deb", "rpm"):
                write(artifacts / delivery.filename(release, kind), (version + kind).encode())
            sign.sign_index(signed, artifacts, IMAGES, self.keys, self.private)
            deliveries.append(artifacts)
            index = delivery.admit(artifacts, self.keys, "amd64", "community", "tar.gz", None, state)
            self.assertEqual(index["version"], version)
        first, last = deliveries
        delivery.admit(last, self.keys, "amd64", "community", "deb", None, state)
        delivery.verify(last, self.keys, "amd64", "community", "candidate", "sha256:" + IMAGES["candidate"])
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
                legacy, setjoin_uid=os.getuid(), owner_uid=os.getuid() + 1, check_parent=False
            )
            chown_mock.assert_called_once_with(legacy, os.getuid() + 1, os.getuid() + 1)
        self.assertEqual(legacy.stat().st_mode & 0o777, 0o755)
        self.assertEqual((sub / "keep").read_text(), "ok")

        with self.assertRaisesRegex(ValueError, "unexpected state owner"):
            delivery.prepare_state(
                legacy, setjoin_uid=os.getuid() + 2, owner_uid=os.getuid() + 1, check_parent=False
            )
        symlink_state = parent / "symlink-state"
        symlink_state.symlink_to(pristine)
        with self.assertRaisesRegex(ValueError, "invalid state directory"):
            delivery.prepare_state(symlink_state, owner_uid=os.getuid(), check_parent=False)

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
            "sha256": {k: "1" * 64 for k in ("deb", "rpm", "tar.gz", "candidate", "runtime")},
        }
        receipt = {
            "format": "setjoin.package-pending.v1",
            "phase": "applying",
            "fromReleaseId": FIRST,
            "fromSchema": 336,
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
        self.assertEqual(json.loads((state / "delivery-high-water.json").read_text()), other_index)

    def test_native_packages(self):
        kinds = [k for k, cmd in (("deb", "dpkg-deb"), ("rpm", "rpmbuild")) if shutil.which(cmd)]
        if os.getenv("REQUIRE_NATIVE_PACKAGES") == "1":
            self.assertEqual(kinds, ["deb", "rpm"])
        if len(kinds) != 2:
            print(f"Native package builders available: {kinds}. Linux qualification incomplete.", file=sys.stderr)
        if not kinds:
            self.skipTest("requires dpkg-deb or rpmbuild")
        package(self.root)
        signed = self.tmp / "signed"
        sign.sign_payload(self.root, signed, self.keys, self.private)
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
                    hook = subprocess.check_output(["rpm", "-qp", "--scripts", artifact], text=True)
                    listing = subprocess.check_output(["rpm", "-qpl", artifact], text=True)
                    self.assertIn(expected + "/mailctl\n", listing)
                self.assertIn("/usr/local/lib/setjoin/package-postinstall.sh " + expected, hook)
                self.assertNotIn("systemctl", hook)
                self.assertNotIn("deb-systemd-invoke", hook)

    def native_signatures(self, output):
        home = self.tmp / "gnupg"
        home.mkdir(mode=0o700)
        with patch.dict(os.environ, GNUPGHOME=str(home)):
            try:
                subprocess.run(
                    [
                        "gpg", "--batch", "--passphrase", "", "--quick-generate-key",
                        "Setjoin Fixture <fixture@example.invalid>", "rsa2048", "sign", "0",
                    ],
                    check=True,
                )
                keys = subprocess.check_output(
                    ["gpg", "--batch", "--with-colons", "--list-secret-keys"], text=True
                )
                fingerprint = next(
                    row.split(":")[9] for row in keys.splitlines() if row.startswith("fpr:")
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

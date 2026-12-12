#!/usr/bin/env python3
"""Stage an isolated test pair for transactional-updater-rehearsal.sh.

Each run generates a disposable test-only signer. No publisher credentials,
production roots or systemd registrations are used by this fixture.
"""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

TEMPLATE = (
    Path(__file__).resolve().parents[3]
    / "crates/release-format/tests/fixtures/updater-manifests.json"
)
KEY_ID = "setjoin-updater-fixture-v1"
SIGNER = """#!/bin/sh
set -eu
test "$*" = "sign --key-id setjoin-updater-fixture-v1"
cd "$(dirname "$0")"
cat > canonical
openssl pkeyutl -sign -rawin -inkey ephemeral.pem -in canonical -out signature
openssl base64 -A -in signature | tr -d '='
"""


def command(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE).stdout


def stage_pair(publisher, source, stage, success, rollback, schema, digest):
    if (
        not re.fullmatch(r"[a-z0-9][a-z0-9.-]*-u4-success-v3", success)
        or rollback != success.replace("-success-v3", "-rollback-v3")
        or not re.fullmatch("[a-f0-9]{64}", digest)
        or schema < 183
    ):
        raise ValueError("invalid rehearsal identities")
    for name in (
        "setjoind",
        "mailctl",
        "webmail/index.html",
        "webmail/static-representations.v1.json",
    ):
        path = source / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"missing staged input {name}")
    if (source / "webmail").is_symlink():
        raise ValueError("expected an owned webmail build")
    stage.mkdir(mode=0o700)
    with TemporaryDirectory(dir=stage) as work:
        work = Path(work)
        signer = work / "sign"
        signer.write_text(SIGNER)
        signer.chmod(0o700)
        command(
            "openssl",
            "genpkey",
            "-algorithm",
            "ED25519",
            "-out",
            work / "ephemeral.pem",
        )
        command(
            "openssl",
            "pkey",
            "-in",
            work / "ephemeral.pem",
            "-pubout",
            "-out",
            work / "public.pem",
        )
        now = datetime.now(timezone.utc).replace(microsecond=0)
        for case, release_id in enumerate((success, rollback)):
            target = stage / release_id
            target.mkdir(mode=0o700)
            manifest = json.loads(TEMPLATE.read_text())["samples"][0]["manifest"]
            published = now - timedelta(seconds=2 - case)
            manifest.update(
                release_id=release_id,
                version=f"9.4.{case}",
                schema_from=schema,
                schema_to=schema,
                previous_version_floor="0.0.1",
                signatures=[],
                migrations=None,
                published_at=published.strftime("%Y-%m-%dT%H:%M:%SZ"),
                expires_at=(now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                feature_registry={
                    "catalog_digest": digest,
                    "compatible_modes": ["enforce", "observe"],
                    "compatible_rollback_digests": [digest],
                },
            )
            manifest["compatibility"]["source_version_range"] = f">=0.0.1 <9.4.{case}"
            for art in manifest["artifacts"]:
                art.update(size=0, sha256="")
                path = target / art["id"]
                if art["id"] == "setjoind":
                    # Valid signed metadata, failed service startup on the second upgrade.
                    shutil.copyfile("/bin/false" if case else source / "setjoind", path)
                elif art["id"] == "mailctl":
                    shutil.copyfile(source / "mailctl", path)
                elif art["id"] == "webmail":
                    art["media_type"] = "application/vnd.setjoin.webmail.tar"
                    web = source / "webmail"
                    with tarfile.open(path, "w") as archive:
                        for asset in sorted(web.rglob("*")):
                            if asset.is_symlink() or not (
                                asset.is_file() or asset.is_dir()
                            ):
                                raise ValueError("unexpected webmail asset")
                            if asset.is_file():
                                archive.add(
                                    asset,
                                    arcname=str(asset.relative_to(web)),
                                    recursive=False,
                                )
                elif art["id"] == "recovery-guide":
                    path.write_text(
                        "Restore the previous unified rehearsal generation.\n"
                    )
                elif art["class"] in ("provenance", "sbom"):
                    path.write_text(
                        json.dumps({"fixture": release_id, "class": art["class"]})
                    )
                else:
                    raise ValueError(f"unexpected test artifact {art['id']}")
                path.chmod(0o400)
            (work / "draft").write_text(json.dumps(manifest))
            command(
                publisher,
                "manifest",
                "build",
                "--draft",
                work / "draft",
                "--artifacts-dir",
                target,
                "--output",
                work / "unsigned",
            )
            final = target / "manifest.json"
            command(
                publisher,
                "manifest",
                "sign",
                "--manifest",
                work / "unsigned",
                "--signer-helper",
                signer,
                "--key-id",
                KEY_ID,
                "--output",
                final,
            )
            command(
                "openssl",
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                work / "public.pem",
                "-in",
                work / "canonical",
                "-sigfile",
                work / "signature",
            )
            inspection = json.loads(
                command(publisher, "manifest", "inspect", "--manifest", final)
            )
            if (
                inspection["signatureKeyIds"] != [KEY_ID]
                or inspection["releaseId"] != release_id
            ):
                raise ValueError("unexpected signer or release identity")
            inspection["manifestDigest"] = hashlib.sha256(
                (work / "canonical").read_bytes()
            ).hexdigest()
            (stage / f"{release_id}.json").write_text(json.dumps(inspection))
            final.chmod(0o400)


def self_test(publisher):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "source"
        (source / "webmail/_app").mkdir(parents=True)
        for file in (
            "setjoind",
            "mailctl",
            "webmail/index.html",
            "webmail/_app/version.json",
            "webmail/static-representations.v1.json",
        ):
            (source / file).write_text("fixture " + file)
        success = "check-u4-success-v3"
        rollback = "check-u4-rollback-v3"
        stage = root / "pair"
        args = (publisher, source, stage, success, rollback, 325, "b" * 64)
        stage_pair(*args)
        for release in (success, rollback):
            directory = stage / release
            doc = json.loads((directory / "manifest.json").read_text())
            assert {art["class"] for art in doc["artifacts"]} == {
                "mailctl",
                "setjoind",
                "webmail",
                "recovery_guide",
                "sbom",
                "provenance",
            }
            for art in doc["artifacts"]:
                assert (
                    hashlib.sha256((directory / art["id"]).read_bytes()).hexdigest()
                    == art["sha256"]
                )
            assert not list(stage.rglob("*.pem"))
            with tarfile.open(directory / "webmail") as archive:
                assert set(archive.getnames()) == {
                    "index.html",
                    "_app/version.json",
                    "static-representations.v1.json",
                }
        assert (stage / success / "setjoind").read_bytes() == (
            source / "setjoind"
        ).read_bytes()
        assert (stage / rollback / "setjoind").read_bytes() == Path(
            "/bin/false"
        ).read_bytes()
        try:
            stage_pair(*args)
        except FileExistsError:
            pass
        else:
            raise AssertionError("rehearsal overwrote existing output")
        print("Signed unified installer and failed-start rehearsal fixtures passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publisher", required=True, type=Path)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--source", type=Path)
    parser.add_argument("--stage", type=Path)
    parser.add_argument("--success")
    parser.add_argument("--rollback")
    parser.add_argument("--schema", type=int)
    parser.add_argument("--registry-digest")
    args = parser.parse_args()
    if args.self_test:
        self_test(args.publisher)
    else:
        if any(value is None for value in vars(args).values()):
            parser.error("provide all fixture inputs, or use --self-test")
        stage_pair(
            args.publisher,
            args.source,
            args.stage,
            args.success,
            args.rollback,
            args.schema,
            args.registry_digest,
        )

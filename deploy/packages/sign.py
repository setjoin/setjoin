"""Owner-side signing. Only use a trusted checkout, independent of the incoming payload."""

import argparse
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import build
import formats
from delivery import TRANSPORTS, check_archive, filename, index_for
from inventory import META, SIGNED
from provenance import REPO
from trust import digest, encode, host_keys, read, require, sign, signed


def check_build_artifact(payload, doc):
    # Download only the manifest after the run gate. It covers every byte and
    # file mode of the independently supplied build, including its executables.
    name = f"manifest-linux-{doc['arch']}-{doc['sourceCommit']}"
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(
            [
                "gh",
                "run",
                "download",
                os.environ["BUILD_RUN_ID"],
                "--repo",
                REPO,
                "--name",
                name,
                "--dir",
                tmp,
            ],
            check=True,
        )
        require(
            read(Path(tmp) / "release.json") == read(payload / "release.json"),
            "manifest differs from the selected GitHub build",
        )


def sign_payload(payload, output, keys, private):
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        formats.verify(payload)
        root = Path(tmp) / "payload"
        shutil.copytree(payload, root)
        formats.verify(root)
        for name in sorted(META):
            sign(root / name, keys, private)
        formats.verify(root, keys)
        root.rename(output)


def sign_index(payload, artifacts, images, keys, private):
    doc = formats.verify(payload, keys)
    advisory = signed(payload / "advisory.json", keys)
    check_archive(artifacts / filename(doc, "tar.gz"), payload, doc)
    hashes = {kind: digest(artifacts / filename(doc, kind)) for kind in TRANSPORTS}
    index = index_for(
        doc, advisory["channel"], digest(payload / "release.json"), hashes | images
    )
    with tempfile.TemporaryDirectory(dir=artifacts) as tmp:
        path = Path(tmp) / "delivery.json"
        path.write_bytes(encode(index))
        sign(path, keys, private)
        for name in (*sorted(SIGNED), "delivery.json", "delivery.json.sig"):
            src = payload / name if name in SIGNED else Path(tmp) / name
            with (artifacts / name).open("xb") as out:
                out.write(read(src))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("payload", "index"))
    parser.add_argument("payload", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--key", nargs=2, action="append", required=True, metavar=("ID", "PEM")
    )
    parser.add_argument("--candidate-sha256")
    parser.add_argument("--runtime-sha256")
    args = parser.parse_args()
    private = {name: Path(pem) for name, pem in args.key}
    require(len(private) == len(args.key), "duplicate signer")
    keys = host_keys()
    commit, version, registry, review = build.source()
    guard = build.ROOT / "scripts/guards/check-server-release-build.sh"
    subprocess.run(["bash", guard, version, commit], check=True)
    release = formats.verify(args.payload, keys if args.action == "index" else None)
    check_build_artifact(args.payload, release)
    expected, advisory = build.manifest(
        args.payload, release["arch"], commit, version, registry, review
    )
    require(
        read(args.payload / "release.json") == encode(expected)
        and read(args.payload / "advisory.json") == encode(advisory),
        "different source or review",
    )
    if args.action == "payload":
        require(not args.output.exists(), "output already exists")
        sign_payload(args.payload, args.output, keys, private)
    else:
        formats.verify_native(args.payload, args.output, release, keys)
        images = {"candidate": args.candidate_sha256, "runtime": args.runtime_sha256}
        sign_index(args.payload, args.output, images, keys, private)


if __name__ == "__main__":
    main()

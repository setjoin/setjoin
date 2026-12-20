"""Assemble a named Linux release using only reviewed files from the tagged commit."""

import argparse
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path

from inventory import (
    ASSETS,
    MACHINES,
    advisory_for,
    allowed,
    calver,
    inventory,
    migrations,
    mode,
    paths,
    validate,
    webmail,
)
from trust import encode, fields, parse, regular, require

ROOT = Path(__file__).resolve().parents[2]


def git(*args):
    return subprocess.check_output(["git", "-C", ROOT, *args])


def source():
    commit = git("rev-parse", "HEAD").decode().strip()
    cargo = tomllib.loads(git("show", commit + ":server/Cargo.toml").decode())
    version = cargo["workspace"]["package"]["version"]
    calver(version)
    tag = f"refs/tags/v{version}^{{commit}}"
    require(git("rev-parse", tag).decode().strip() == commit, "tag differs from HEAD")
    registry = git("show", commit + ":server/crates/schema/src/feature_registry.rs")
    (digest,) = re.findall(
        rb'pub const COMPILED_REGISTRY_DIGEST: &str =\s*"([0-9a-f]{64})";', registry
    )
    review = parse(git("show", f"{commit}:deploy/packages/releases/{version}.json"))
    return commit, version, digest.decode(), review


def install(root, name, stream):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as out:
        shutil.copyfileobj(stream, out)
    path.chmod(int(mode(name), 8))


def committed_assets(root, commit):
    with tempfile.TemporaryFile() as data:
        subprocess.run(
            [
                "git",
                "-C",
                ROOT,
                "archive",
                "--format=tar",
                commit,
                "--",
                *sorted(ASSETS),
                "sql/dbschema",
                "sql/reducers",
            ],
            stdout=data,
            check=True,
        )
        data.seek(0)
        with tarfile.open(fileobj=data, mode="r|") as archive:
            for item in archive:
                if item.isdir() or item.name.endswith(".md"):
                    continue
                require(item.isfile() and allowed(item.name), "unexpected source asset")
                install(root, item.name, archive.extractfile(item))


def manifest(root, arch, commit, version, registry, review):
    require(type(review) is dict, "expected review object")
    review = dict(review)
    require(review.pop("legacySources", []) == [], "legacy sources are unsupported")
    fields(
        review,
        "channels advisoryChannel publishedAt expiresAt schemaFloor minimumFreeBytes "
        "majorBoundaries migrations",
    )
    files = inventory(root, arch)
    require(type(review["migrations"]) is dict, "expected migration reviews")
    require(type(review["advisoryChannel"]) is str, "missing advisory channel")
    head, rows = migrations(files, review["schemaFloor"], review["migrations"])
    release = {
        **review,
        "format": "setjoin.package.v1",
        "version": version,
        "sourceCommit": commit,
        "os": "linux",
        "arch": arch,
        "schemaVersion": head,
        "registrySha256": registry,
        "migrations": rows,
        "webmailBuildId": webmail(root, files),
        "files": list(files.values()),
        "legacySources": [],
    }
    channel = release.pop("advisoryChannel")
    advisory = advisory_for(release, channel)
    validate(release, advisory, arch, channel)
    return release, advisory


def stage(args):
    commit, version, registry, review = source()
    require(not args.output.exists(), "output already exists")
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        root = Path(tmp) / "payload"
        committed_assets(root, commit)
        for name in ("setjoind", "mailctl", "asrbotd"):
            binary = getattr(args, name)
            if binary is not None:
                regular(binary)
                with binary.open("rb") as stream:
                    install(root, name, stream)
        for path in paths(args.webmail):
            with path.open("rb") as stream:
                install(
                    root, "webmail/" + path.relative_to(args.webmail).as_posix(), stream
                )
        release, advisory = manifest(root, args.arch, commit, version, registry, review)
        # Only run native outputs on the isolated build host. Never probe a download.
        for name, flag in (("setjoind", "--version"), ("mailctl", "version")):
            value = subprocess.check_output([root / name, flag], timeout=30)
            require(value == f"{name} {version}\n".encode(), "binary version mismatch")
        for name, data in (("release.json", release), ("advisory.json", advisory)):
            install_path = root / name
            install_path.write_bytes(encode(data))
            install_path.chmod(0o644)
        root.rename(args.output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=MACHINES)
    for option in ("setjoind", "mailctl", "webmail", "output"):
        parser.add_argument(option, type=Path)
    parser.add_argument("--asrbotd", type=Path)
    stage(parser.parse_args())

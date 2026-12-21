"""Build immutable transport artifacts. No maintainer scripts run on this host."""

import argparse
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from inventory import META, SIGNED, check_tree, mode, paths, validate
from trust import digest, host_keys, parse, read, require, signed

HERE = Path(__file__).resolve().parent
RPM_ARCH = {"amd64": "x86_64", "arm64": "aarch64", "loong64": "loongarch64"}


def verify(root, keys=None):
    def document(name):
        path = root / name
        return signed(path, keys) if keys is not None else parse(read(path))

    release = document("release.json")
    advisory = document("advisory.json")
    validate(release, advisory, release["arch"], advisory["channel"])
    check_tree(root, release)
    found = {p.name for p in root.iterdir() if p.name in SIGNED}
    require(found == (SIGNED if keys is not None else META), "partial signature set")
    return release


def archive(root, output):
    with tarfile.open(output, "x:gz") as tar:
        for path in sorted(paths(root)):
            name = path.relative_to(root).as_posix()
            info = tar.gettarinfo(str(path), name)
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = "root"
            info.mode = int(mode(name), 8)
            with path.open("rb") as stream:
                tar.addfile(info, stream)


def debian_file(name, version, arch):
    template = (HERE / "debian" / name).read_text()
    return template.replace("@VERSION@", version).replace("@ARCH@", arch)


def prepare_deb_directories(package):
    # Normalize only the staging copy. A failed scan must abort publication.
    pending = [package]
    while pending:
        directory = pending.pop()
        os.chmod(directory, 0o755, follow_symlinks=False)
        with os.scandir(directory) as entries:
            pending.extend(e.path for e in entries if e.is_dir(follow_symlinks=False))


def deb(root, version, arch, output, work):
    package = work / "deb"
    destination = package / "usr/lib/setjoin/packages" / f"{version}-{arch}"
    shutil.copytree(root, destination)
    control = package / "DEBIAN"
    control.mkdir()
    prepare_deb_directories(package)
    for name in ("control", "postinst"):
        path = control / name
        path.write_text(debian_file(name, version, arch))
        path.chmod(0o755 if name == "postinst" else 0o644)
    subprocess.run(
        [
            "dpkg-deb",
            "--root-owner-group",
            "--uniform-compression",
            "-Zxz",
            "--build",
            package,
            output,
        ],
        check=True,
    )


def rpm(offline, version, arch, output, work):
    sources = work / "SOURCES"
    sources.mkdir()
    shutil.copyfile(offline, sources / "payload.tar.gz")
    subprocess.run(
        [
            "rpmbuild",
            "-bb",
            "--target",
            RPM_ARCH[arch],
            "--define",
            f"_topdir {work}",
            "--define",
            f"product_version {version}",
            "--define",
            f"product_arch {arch}",
            HERE / "setjoin.spec",
        ],
        check=True,
    )
    (built,) = (work / "RPMS").glob("*/*.rpm")
    shutil.copyfile(built, output)


def native_sign(path, fingerprint):
    require(re.fullmatch("[A-F0-9]{40}", fingerprint), "expected signing fingerprint")
    if path.suffix == ".deb":
        subprocess.run(
            ["debsigs", "--sign=origin", "--default-key=" + fingerprint, path],
            check=True,
        )
    else:
        subprocess.run(
            [
                "rpmsign",
                "--addsign",
                "--define",
                "_gpg_name " + fingerprint,
                "--define",
                "__gpg /usr/bin/gpg",
                path,
            ],
            check=True,
        )


def verify_native(payload, artifacts, doc, keys):
    version, arch = doc["version"], doc["arch"]
    base = artifacts / f"setjoin-{version}-{arch}"
    prefix = f"/usr/lib/setjoin/packages/{version}-{arch}"
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["dpkg-deb", "-R", str(base) + ".deb", tmp], check=True)
        control = Path(tmp) / "DEBIAN"
        require(
            {p.name for p in control.iterdir()} == {"control", "postinst"},
            "unexpected Debian control files",
        )
        for name in ("control", "postinst"):
            require(
                read(control / name).decode() == debian_file(name, version, arch),
                "Debian metadata mismatch",
            )
        unpacked = Path(tmp) / prefix.lstrip("/")
        require(verify(unpacked, keys) == doc, "different Debian payload")
        for name in SIGNED:
            require(read(unpacked / name) == read(payload / name), "different metadata")
        require(
            all(
                p.is_relative_to(unpacked) or p.is_relative_to(control)
                for p in paths(Path(tmp))
            ),
            "extra Debian files",
        )

    def query(fmt):
        return subprocess.check_output(
            ["rpm", "-qp", "--qf", fmt, str(base) + ".rpm"], text=True
        )

    require(
        query("%{NAME} %{VERSION} %{RELEASE} %{ARCH}")
        == f"setjoin {version} 1 {RPM_ARCH[arch]}",
        "RPM identity mismatch",
    )
    require(
        query("%{POSTIN}").strip()
        == "exec /usr/local/lib/setjoin/package-postinstall.sh " + prefix
        and query("%{POSTINPROG}") == "/bin/sh",
        "RPM hook mismatch",
    )
    for script in (
        "PREIN",
        "PREUN",
        "POSTUN",
        "PRETRANS",
        "POSTTRANS",
        "TRIGGERSCRIPTS",
        "FILETRIGGERSCRIPTS",
        "TRANSFILETRIGGERSCRIPTS",
    ):
        require(query("%{" + script + "}") == "(none)", "unexpected RPM script")
    remaining = {
        prefix + "/" + p.relative_to(payload).as_posix(): p for p in paths(payload)
    }
    for line in query(
        "[%{FILEMODES:octal} %{FILEDIGESTS} %{FILENAMES}\\n]"
    ).splitlines():
        permissions, sha, name = line.split(" ", 2)
        if int(permissions, 8) & 0o170000 == 0o040000:
            require(
                name == prefix or name.startswith(prefix + "/"), "extra RPM directory"
            )
            continue
        file = remaining.pop(name)
        require(
            int(permissions, 8) == 0o100000 | int(mode(name[len(prefix) + 1 :]), 8)
            and sha == digest(file),
            "RPM file mismatch",
        )
    require(not remaining, "incomplete RPM")


def build(root, output, kinds, keys, fingerprint=None):
    release = verify(root, keys)
    version, arch = release["version"], release["arch"]
    require(not output.exists(), "output already exists")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        work = Path(tmp).resolve()
        artifacts = work / "artifacts"
        artifacts.mkdir()
        base = artifacts / f"setjoin-{version}-{arch}"
        offline = Path(str(base) + ".tar.gz")
        archive(root, offline)
        if "deb" in kinds:
            deb(root, version, arch, Path(str(base) + ".deb"), work)
        if "rpm" in kinds:
            rpm(offline, version, arch, Path(str(base) + ".rpm"), work)
        if fingerprint:
            require(keys is not None, "sign the inner release first")
            for kind in kinds:
                native_sign(Path(str(base) + "." + kind), fingerprint)
        artifacts.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--unsigned", action="store_true", help="fixture builds only")
    parser.add_argument(
        "--gpg-key", help="fingerprint for native DEB and RPM signatures"
    )
    parser.add_argument(
        "--native", choices=["deb", "rpm"], nargs="*", default=["deb", "rpm"]
    )
    args = parser.parse_args()
    build(
        args.payload,
        args.output,
        args.native,
        None if args.unsigned else host_keys(),
        args.gpg_key,
    )

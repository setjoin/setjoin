"""Independent host admission. This module never executes a delivered file."""

import argparse
import contextlib
import errno
import hashlib
import os
import platform
import re
import stat
import tarfile
import tempfile
from pathlib import Path

from inventory import SIGNED, allowed, calver, mode, validate
from trust import (
    controlled,
    digest,
    encode,
    fields,
    host_keys,
    parse,
    read,
    regular,
    require,
    signed,
)

STATE = Path("/var/lib/setjoin")
PENDING = Path("/opt/setjoin/.package-pending")
TRANSPORTS = ("deb", "rpm", "tar.gz")
IMAGES = ("candidate", "runtime")


def filename(doc, kind):
    return f"setjoin-{doc['version']}-{doc['arch']}.{kind}"


def index_for(doc, channel, manifest, hashes):
    fields(hashes, "deb rpm tar.gz candidate runtime")
    for value in hashes.values():
        require(re.fullmatch("[0-9a-f]{64}", value), "bad artifact digest")
    return {
        "format": "setjoin.delivery.v1",
        "version": doc["version"],
        "sourceCommit": doc["sourceCommit"],
        "arch": doc["arch"],
        "channel": channel,
        "manifestSha256": manifest,
        "publishedAt": doc["publishedAt"],
        "expiresAt": doc["expiresAt"],
        "sha256": hashes,
    }


def check_archive(path, root, release):
    remaining = {p["path"]: p for p in release["files"]}
    require(len(remaining) == len(release["files"]), "duplicate paths")
    for name in SIGNED:
        remaining[name] = {
            "size": regular(root / name).st_size,
            "sha256": digest(root / name),
        }
    with tarfile.open(path, mode="r|gz") as archive:
        for member in archive:
            name = member.name
            record = remaining.pop(name, None)
            require(
                record
                and (name in SIGNED or allowed(name))
                and not set(name.split("/")) & {"", ".", ".."}
                and "\\" not in name
                and member.isfile()
                and member.mode == int(mode(name), 8)
                and member.uid == member.gid == 0
                and member.size == record["size"],
                "unexpected archive member",
            )
            h = hashlib.sha256()
            with archive.extractfile(member) as stream:
                while block := stream.read(1 << 20):
                    h.update(block)
            require(h.hexdigest() == record["sha256"], "archive member mismatch")
    require(not remaining, "incomplete archive")


def verify(root, keys, arch, channel, kind, image=None):
    index = signed(root / "delivery.json", keys)
    doc = signed(root / "release.json", keys)
    advisory = signed(root / "advisory.json", keys)
    validate(doc, advisory, arch, channel)
    manifest = digest(root / "release.json")
    hashes = index["sha256"]
    require(
        index == index_for(doc, channel, manifest, hashes), "delivery lineage mismatch"
    )
    if kind in IMAGES:
        require(image == "sha256:" + hashes[kind], "wrong OCI digest")
    else:
        require(kind in TRANSPORTS and image is None, "unknown transport")
        path = root / filename(doc, kind)
        require(digest(path) == hashes[kind], "transport mismatch")
        if kind == "tar.gz":
            check_archive(path, root, doc)
    return index


def prepare_state(state=STATE, *, setjoin_uid=None, owner_uid=0, check_parent=True):
    if check_parent:
        controlled(state.parent)
    if os.path.lexists(state):
        s = state.lstat()
        require(stat.S_ISDIR(s.st_mode), "invalid state directory")
        if s.st_uid != owner_uid or s.st_mode & 0o022:
            if setjoin_uid is None:
                import pwd

                setjoin_uid = pwd.getpwnam("setjoin").pw_uid
            require(s.st_uid == setjoin_uid, "unexpected state owner")
            os.chown(state, owner_uid, owner_uid)
            os.chmod(state, 0o755)
    else:
        state.mkdir(mode=0o700)
        state.chmod(0o755, follow_symlinks=False)


@contextlib.contextmanager
def _activation_lock(state):
    import fcntl

    lock_path = state / ".activation-lock"
    expected_uid = 0 if os.geteuid() == 0 else os.geteuid()
    if os.path.lexists(lock_path):
        s = regular(lock_path)
        require(
            s.st_uid == expected_uid and stat.S_IMODE(s.st_mode) == 0o600,
            "unsafe activation lock",
        )
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    try:
        st = os.fstat(fd)
        require(
            stat.S_ISREG(st.st_mode)
            and st.st_nlink == 1
            and st.st_uid == expected_uid
            and stat.S_IMODE(st.st_mode) == 0o600,
            "unsafe activation lock",
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                raise ValueError("package activation is in progress") from exc
            raise
        yield
    finally:
        os.close(fd)


def _check_pending(pending_path, index):
    if not os.path.lexists(pending_path):
        return
    s = regular(pending_path)
    if os.geteuid() == 0:
        require(s.st_uid == 0, "unsafe package receipt")
    require(stat.S_IMODE(s.st_mode) == 0o600, "expected mode 0600 on package receipt")
    pending = parse(read(pending_path, 16384))
    fields(
        pending,
        "format phase fromReleaseId fromSchema toReleaseId manifestSha256 recoverySetId",
    )
    require(
        pending["phase"]
        in ("staged", "draining", "applying", "activating", "confirming"),
        "invalid package receipt",
    )
    same = (pending["toReleaseId"], pending["manifestSha256"]) == (
        index["version"],
        index["manifestSha256"],
    )
    require(
        same or pending["phase"] == "staged",
        "incomplete package activation blocks delivery",
    )


def advance(state, index, *, pending_path=None):
    pending_file = PENDING if pending_path is None else pending_path
    with _activation_lock(state):
        _check_pending(pending_file, index)
        mark = state / "delivery-high-water.json"
        for path in (state / "release-high-water.json", mark):
            if not os.path.lexists(path):
                continue
            old = parse(read(path, 4096))
            current = calver(index["version"])
            prior = calver(old["version"])
            require(
                current > prior
                or (
                    current == prior
                    and old["manifestSha256"] == index["manifestSha256"]
                    and (path != mark or old == index)
                ),
                "downgrade or same-version equivocation",
            )
        with tempfile.TemporaryDirectory(dir=state) as tmp:
            pending = Path(tmp) / "mark"
            with pending.open("xb") as f:
                pending.chmod(0o600)
                f.write(encode(index))
                f.flush()
                os.fsync(f)
            os.replace(pending, mark)


def admit(root, keys, arch, channel, kind, image, state, *, pending_path=None):
    try:
        index = verify(root, keys, arch, channel, kind, image)
        advance(state, index, pending_path=pending_path)
        return index
    except Exception:
        # Downloads stay non-executable in the original private incoming directory.
        rejected = Path(tempfile.mkdtemp(prefix="quarantine-", dir=state))
        receipt = {"reason": "delivery verification failed"}
        try:
            receipt["deliverySha256"] = digest(root / "delivery.json")
        except (ValueError, OSError):
            pass
        (rejected / "rejection.json").write_bytes(encode(receipt))
        raise


def main():
    import fcntl

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("incoming", type=Path)
    parser.add_argument("channel", choices=("community", "enterprise"))
    parser.add_argument("kind", choices=TRANSPORTS + IMAGES)
    parser.add_argument("--image-digest")
    args = parser.parse_args()
    arch = {"x86_64": "amd64", "aarch64": "arm64", "loongarch64": "loong64"}[
        platform.machine()
    ]
    prepare_state(STATE)
    controlled(STATE)
    controlled(args.incoming)
    require(
        args.incoming.stat().st_mode & 0o077 == 0, "private incoming directory required"
    )
    for path in args.incoming.iterdir():
        s = regular(path)
        require(s.st_uid == 0 and not s.st_mode & 0o7177, "unsafe download")
    fd = os.open(STATE, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = admit(
            args.incoming,
            host_keys(),
            arch,
            args.channel,
            args.kind,
            args.image_digest,
            STATE,
        )
        os.fsync(fd)
        print(encode(result).decode(), end="")
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()

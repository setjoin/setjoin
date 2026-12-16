"""The signed on-disk contract, shared by packaging and pre-install verification."""

import os
import re
import stat
import struct
from datetime import datetime, timezone

from trust import digest, encode, fields, parse, read, regular, require

MACHINES = {"amd64": 62, "arm64": 183, "loong64": 258}
CHANNELS = {"community", "enterprise"}
META = {"release.json", "advisory.json"}
SIGNED = META | {name + ".sig" for name in META}
BINARIES = {"setjoind", "mailctl", "asrbotd"}
SCRIPTS = {
    "deploy/scripts/" + name
    for name in (
        "install.sh", "upgrade.sh", "setjoin-lifecycle.sh", "package-postinstall.sh",
        "lib-activation.py", "lib-livekit.sh", "lib-release-roots.sh", "lib-s3-identity.sh",
        "yaml-config.py", "export-edge-pem.sh",
    )
} | {"deploy/generated/unit-catalog.sh", "scripts/reload-reducers.sh"}
ASSETS = SCRIPTS | {
    "scripts/provision-roles.sql",
    "deploy/setjoind.service.template",
    "deploy/setjoind.socket.template",
    "deploy/config.env.sample",
    "deploy/asrbot.env.template",
    "deploy/livekit.yaml.template",
    "deploy/egress.yaml.template",
    "deploy/failover.sh.template",
    "deploy/certbot-deploy-hook.sh.template",
} | {
    f"deploy/setjoin-{name}.socket.template"
    for name in ("https", "imap", "imaps", "smtp", "smtps", "submission", "federation")
} | {
    f"deploy/setjoin-{name}.service.template"
    for name in ("asr-bot", "sfu", "valkey", "egress", "funasr", "tls-export")
} | {"deploy/setjoin-tls-export.path.template"}
MIGRATION = re.compile(r"sql/dbschema/V([0-9]+)__[A-Za-z0-9_]+\.sql")
STATIC = "static-representations.v1.json"


def calver(value):
    require(
        re.fullmatch(r"[0-9]{4}\.(?:[1-9]|1[0-2])\.(?:0|[1-9][0-9]{0,4})", value)
        and int(value.split(".")[2]) <= 65535,
        "invalid release CalVer",
    )
    return tuple(map(int, value.split(".")))


def fresh(obj):
    def timestamp(value):
        require(
            re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value),
            "expected UTC timestamp",
        )
        return datetime.fromisoformat(value)

    require(
        timestamp(obj["publishedAt"]) <= datetime.now(timezone.utc) < timestamp(obj["expiresAt"]),
        "outside validity interval",
    )


def paths(root):
    require(stat.S_ISDIR(root.lstat().st_mode), "invalid directory")
    for item in root.iterdir():
        require(not re.search(r"[\x00-\x1f\\]", item.name), "unsafe filename")
        if stat.S_ISDIR(item.lstat().st_mode):
            yield from paths(item)
        else:
            regular(item)
            yield item


def allowed(name):
    return (
        name in BINARIES | ASSETS
        or MIGRATION.fullmatch(name)
        or re.fullmatch(r"sql/reducers/[A-Za-z0-9_.-]+\.sql", name)
        or name.startswith("webmail/")
    )


def mode(name):
    return "0755" if name in BINARIES | SCRIPTS else "0644"


def executable(path, arch):
    with path.open("rb") as f:
        header = f.read(64)
    require(
        len(header) == 64
        and header[:7] == b"\x7fELF\x02\x01\x01"
        and struct.unpack_from("<HHI", header, 16)
        in ((2, MACHINES[arch], 1), (3, MACHINES[arch], 1)),
        "wrong ELF machine",
    )


def inventory(root, arch):
    result = {}
    for path in paths(root):
        name = path.relative_to(root).as_posix()
        if name in SIGNED:
            continue
        require(allowed(name) and len(name.encode()) <= 4096, "unexpected package file")
        if name in BINARIES:
            executable(path, arch)
        s = regular(path)
        if os.name == "posix":
            require(stat.S_IMODE(s.st_mode) == int(mode(name), 8), "wrong mode")
        result[name] = {
            "path": name,
            "size": s.st_size,
            "mode": mode(name),
            "sha256": digest(path),
        }
        require(len(result) < 99996, "too many files")
    return dict(sorted(result.items()))


def validate_files(release):
    records = release["files"]
    require(type(records) is list and 0 < len(records) < 99996, "invalid inventory")
    reserve = release["minimumFreeBytes"]
    files = {}
    for item in records:
        fields(item, "path mode size sha256")
        name = item["path"]
        require(
            name not in files
            and not set(name.split("/")) & {"", ".", ".."}
            and not re.search(r"[\x00-\x1f\\]", name)
            and len(name.encode()) <= 4096
            and allowed(name)
            and item["mode"] == mode(name)
            and type(item["size"]) is int
            and item["size"] >= 0
            and re.fullmatch("[a-f0-9]{64}", item["sha256"]),
            "invalid inventory record",
        )
        reserve += item["size"]
        files[name] = item
    require(reserve < 2**64, "space overflow")
    required = ASSETS | {
        "setjoind",
        "mailctl",
        "webmail/" + STATIC,
        "webmail/_app/version.json",
        "webmail/index.html",
    }
    require(
        required <= files.keys()
        and any(p.startswith("sql/reducers/") for p in files),
        "incomplete package",
    )
    reviews = {}
    require(type(release["migrations"]) is list, "invalid migration list")
    for row in release["migrations"]:
        fields(row, "version file sha256 impact")
        require(type(row["version"]) is int, "invalid migration version")
        reviews[row["file"]] = {"sha256": row["sha256"], "impact": row["impact"]}
    head, rows = migrations(files, release["schemaFloor"], reviews)
    require(
        type(release["schemaVersion"]) is int
        and head == release["schemaVersion"]
        and rows == release["migrations"],
        "SQL mismatch",
    )


def webmail(root, files):
    web = root / "webmail"
    version = parse(read(web / "_app/version.json", 4096))
    fields(version, "version")
    index = parse(read(web / STATIC))
    fields(index, "schemaVersion buildId parameters assets")
    require(
        type(index["schemaVersion"]) is int
        and index["schemaVersion"] == 1
        and encode(index["parameters"])
        == encode({"gzip": {"level": 9, "mtime": 0}, "brotli": {"quality": 5}})
        and type(index["buildId"]) is str
        and index["buildId"].strip()
        and index["buildId"] == version["version"],
        "webmail identity mismatch",
    )
    remaining = {p[7:]: f for p, f in files.items() if p.startswith("webmail/")}
    del remaining["/" + STATIC]
    require("/index.html" in remaining and remaining["/index.html"]["size"], "missing index")

    def check(name, size, sha):
        found = remaining.pop(name, None)
        require(
            found and type(size) is int and size == found["size"] and sha == found["sha256"],
            "webmail asset mismatch",
        )

    for item in index["assets"]:
        fields(item, "path identityBytes identitySha256 representations")
        check(item["path"], item["identityBytes"], item["identitySha256"])
        for encoding, record in item["representations"].items():
            fields(record, "path bytes sha256")
            extension = {"br": ".br", "gzip": ".gz"}[encoding]
            require(record["path"] == item["path"] + extension, "wrong representation")
            check(record["path"], record["bytes"], record["sha256"])
    require(not remaining, "unlisted webmail assets")
    return version["version"]


def migrations(files, floor, reviewed):
    catalog = {}
    for name, file in files.items():
        match = MIGRATION.fullmatch(name)
        if match:
            number = int(match[1])
            require(0 < number < 2**31 and number not in catalog, "bad migration number")
            catalog[number] = (name.split("/")[-1], file["sha256"])
    require(type(floor) is int and floor in catalog and 1 in catalog, "bad schema floor")
    records = []
    for number, (name, sha) in sorted(catalog.items()):
        if number <= floor:
            continue
        review = reviewed.get(name)
        fields(review, "sha256 impact")
        require(
            review["sha256"] == sha and review["impact"] in ("additive", "major", "destructive"),
            "unreviewed migration",
        )
        records.append({"version": number, "file": name, **review})
    require(len(records) == len(reviewed), "unexpected migration review")
    return max(catalog), records


def validate_legacy_sources(release):
    sources = release["legacySources"]
    require(type(sources) is list, "invalid legacy sources")
    floor = release["schemaFloor"]
    limit = min(336, release["schemaVersion"])
    trees = set()
    for item in sources:
        fields(item, "sourceReleaseId schemaVersion treeSha256")
        source_id = item["sourceReleaseId"]
        schema = item["schemaVersion"]
        tree = item["treeSha256"]
        require(
            type(source_id) is str
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", source_id)
            and type(schema) is int
            and floor <= schema <= limit
            and type(tree) is str
            and re.fullmatch(r"[a-f0-9]{64}", tree)
            and tree not in trees,
            "invalid legacy source",
        )
        trees.add(tree)


def validate(release, advisory, arch, channel):
    fields(
        release,
        "format version sourceCommit channels os arch publishedAt expiresAt minimumFreeBytes "
        "schemaFloor schemaVersion registrySha256 migrations majorBoundaries webmailBuildId "
        "files legacySources",
    )
    head = calver(release["version"])
    channels = release["channels"]
    require(
        release["format"] == "setjoin.package.v1"
        and release["os"] == "linux"
        and release["arch"] == arch
        and arch in MACHINES
        and type(channels) is list
        and channel in channels
        and set(channels) <= CHANNELS
        and len(channels) == len(set(channels))
        and re.fullmatch("[a-f0-9]{40}", release["sourceCommit"])
        and re.fullmatch("[a-f0-9]{64}", release["registrySha256"])
        and type(release["webmailBuildId"]) is str
        and release["webmailBuildId"].strip(),
        "package identity mismatch",
    )
    fresh(release)
    boundaries = release["majorBoundaries"]
    require(type(boundaries) is list, "invalid major boundaries")
    versions = list(map(calver, boundaries))
    require(versions == sorted(set(versions)) and all(v <= head for v in versions), "bad boundaries")
    reserve = release["minimumFreeBytes"]
    require(type(reserve) is int and 0 <= reserve < 2**64, "bad space reserve")
    validate_files(release)
    validate_legacy_sources(release)
    require(
        advisory == advisory_for(release, channel),
        "advisory identity mismatch",
    )


def advisory_for(release, channel):
    return {
        "format": "setjoin.advisory.v1",
        "channel": channel,
        "latestVersion": release["version"],
        "publishedAt": release["publishedAt"],
        "expiresAt": release["expiresAt"],
    }


def check_tree(root, release):
    files = inventory(root, release["arch"])
    require(list(files.values()) == release["files"], "inventory mismatch")
    require(webmail(root, files) == release["webmailBuildId"], "mixed webmail")

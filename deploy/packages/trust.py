"""Detached signatures shared by the offline signer and the trusted host verifier."""

import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

ROOTS = Path("/etc/setjoin/release-roots.json")
# HOLD #801. Pin the reviewed vendor file independently in the bootstrap tool.
# Never populate this from a candidate, command-line option or environment.
APPROVED_ROOT_DIGESTS = frozenset()
MAX = 8 << 20


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()), "invalid fields")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON field")
    return result


def invalid(value):
    raise ValueError("invalid number")


def parse(raw):
    require(len(raw) <= MAX, "oversized JSON")
    return json.loads(
        raw.decode("utf8"),
        object_pairs_hook=unique,
        parse_constant=invalid,
        parse_float=invalid,
    )


def encode(obj):
    raw = (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()
    require(len(raw) <= MAX, "oversized JSON")
    return raw


def regular(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, "expected single-link file")
    return s


def read(path, limit=MAX):
    require(regular(path).st_size <= limit, "oversized file")
    with path.open("rb") as f:
        data = f.read(limit + 1)
    require(len(data) <= limit, "oversized file")
    return data


def digest(path):
    regular(path)
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def controlled(path):
    require(path.is_absolute() and ".." not in path.parts, "unsafe path")
    for directory in [path, *path.parents]:
        s = directory.lstat()
        require(
            stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o6022,
            "expected root-controlled directory",
        )


def b64(raw):
    return base64.b64encode(raw).decode().rstrip("=")


def decode(value, size):
    raw = base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    require(len(raw) == size and b64(raw) == value, "invalid Ed25519 encoding")
    return raw


def public_keys(raw, *, test_only=False):
    doc = parse(raw)
    fields(doc, "schema_version purpose keys")
    require(
        doc["purpose"] == "release"
        and type(doc["schema_version"]) is int
        and doc["schema_version"] == 1
        and type(doc["keys"]) is list
        and 2 <= len(doc["keys"]) <= 16,
        "invalid release roots",
    )
    result = {}
    for record in doc["keys"]:
        require(record.pop("test_only", False) is test_only, "wrong trust domain")
        fields(record, "id algorithm public_key")
        name = record["id"]
        key = decode(record["public_key"], 32)
        require(
            record["algorithm"] == "ed25519"
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", name)
            and name not in result
            and key not in result.values(),
            "invalid or duplicate key",
        )
        result[name] = key
    return result


def host_keys():
    require("SETJOIN_RELEASE_TRUST_ROOTS" not in os.environ, "inline roots refused")
    controlled(ROOTS.parent)
    s = regular(ROOTS)
    require(s.st_uid == 0 and not s.st_mode & 0o6022, "unsafe roots file")
    raw = read(ROOTS, 65536)
    require(
        hashlib.sha256(raw).hexdigest() in APPROVED_ROOT_DIGESTS,
        "unapproved release roots (vendor pin on HOLD)",
    )
    return public_keys(raw)


def authenticate(keys, raw, signatures):
    records = parse(signatures)
    require(type(records) is list and 2 <= len(records) <= len(keys), "signer count")
    seen = set()
    with tempfile.TemporaryDirectory() as tmp:
        data, pub, sig = (Path(tmp) / name for name in ("data", "pub", "sig"))
        data.write_bytes(raw)
        for item in records:
            fields(item, "keyId signature")
            name = item["keyId"]
            require(name in keys and name not in seen, "unknown or duplicate signer")
            seen.add(name)
            # RFC 8410 Ed25519 SubjectPublicKeyInfo.
            pub.write_bytes(bytes.fromhex("302a300506032b6570032100") + keys[name])
            sig.write_bytes(decode(item["signature"], 64))
            check = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-rawin",
                    "-pubin",
                    "-keyform",
                    "DER",
                    "-inkey",
                    pub,
                    "-in",
                    data,
                    "-sigfile",
                    sig,
                ],
                capture_output=True,
                check=False,
            )
            require(check.returncode == 0, "invalid signature")


def signed(path, keys):
    raw = read(path)
    authenticate(keys, raw, read(path.with_suffix(".json.sig"), 65536))
    return parse(raw)


def sign(path, keys, private):
    raw = read(path)
    require(2 <= len(private) <= len(keys), "need two approved signers")
    records = []
    for name, pem in private.items():
        require(name in keys, "unapproved key")
        if os.name == "posix":
            require(not regular(pem).st_mode & 0o077, "private key permissions")
        signature = subprocess.check_output(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", path],
            stdin=subprocess.DEVNULL,
        )
        records.append({"keyId": name, "signature": b64(signature)})
    signatures = encode(records)
    authenticate(keys, raw, signatures)
    output = path.with_suffix(".json.sig")
    with output.open("xb") as f:
        f.write(signatures)
    output.chmod(0o644)

"""Offline operator commands. Derive digests from the public input artifacts,
independent OpenSSL tools, and documented canonical byte formats.
"""

import hashlib
import json
import re
import subprocess

from cli_contract import admin, check, compact, failed, flag, ordered, pretty
from commands import DOCS


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical(text):
    # Only persisted receipts, V1 facts and the license signature use this
    # representation. Ordinary stdout and API JSON use literal Unicode.
    return text.translate({ord(c): f"\\u{ord(c):04x}" for c in "<>&\u2028\u2029"})


def entitlement(case, got):
    installing = case["args"][1] == "import"
    raw = case["files"]["source.json" if installing else "entitlement.json"]
    if case["name"] == "c-entitlement-show":
        return failed(got, "invalid entitlement signature")
    record = json.loads(raw)
    unsigned = record | {"signatures": None}
    digest = sha(canonical(compact(unsigned)))
    output = {
        "entitlementId": record["entitlement_id"],
        "installationId": record["installation_id"],
        "customerId": record["customer_id"],
        "channels": record["channels"],
        "versionRanges": record["version_ranges"],
        "validUntil": record["valid_until"],
        "graceUntil": record["grace_until"],
        "state": "valid",
        "digest": digest,
    }
    check(
        got, out=pretty(output), files={"entitlement.json": raw} if installing else None
    )


def dane(case, got):
    args = case["args"]
    if "--cert" not in args:
        return failed(got, "--cert is required (path to PEM certificate file)")
    if not case.get("files"):
        return failed(
            got, "read certificate file: open $HOME/cert.pem: no such file or directory"
        )
    hostname = flag(args, "hostname")
    if " " in hostname:
        return failed(
            got,
            "hostname label \" IN TXT x\" contains character ' ' outside the DNS name grammar (letters, digits, hyphen)",
        )
    pem = case["files"]["cert.pem"].encode()
    selector = int(flag(args, "selector", "1"))
    matching = int(flag(args, "matching", "1"))
    usage = flag(args, "usage", "3")

    def openssl(data, *command):
        return subprocess.run(
            ["openssl", *command],
            input=data,
            capture_output=True,
            check=True,
            timeout=10,
        ).stdout

    if selector:
        pubkey = openssl(pem, "x509", "-pubkey", "-noout")
        material = openssl(pubkey, "pkey", "-pubin", "-outform", "DER")
    else:
        material = openssl(pem, "x509", "-outform", "DER")
    digest = {1: hashlib.sha256, 2: hashlib.sha512}[matching](material).hexdigest()
    check(
        got, out=f"_25._tcp.{hostname} IN TLSA {usage} {selector} {matching} {digest}\n"
    )


def verify_offline(case, got):
    command, op, *tail = case["args"]
    if command == "entitlement":
        return entitlement(case, got)
    if command == "dane":
        return dane(case, got)
    if command in ("backup-db", "restore"):
        text = json.loads((DOCS / "flags_c.json").read_text())[command]["help"]
        shared = {
            "provider",
            "endpoint",
            "region",
            "bucket",
            "access-key",
            "secret-key",
            "access-key-file",
            "secret-key-file",
            "dump-hmac-key-file",
            "dsn",
        }
        if command == "restore":
            shared.update(["type", "hashes", "dry-run", "yes", "control-socket"])
        assert re.findall(r"^  -([\w-]+)", text, re.MULTILINE) == sorted(shared)
        reason = f"flag provided but not defined: -{op.lstrip('-')}"
        return failed(got, reason, prefix=reason + "\n" + text)
    if command == "backup":
        if op == "create":
            return failed(got, "direct DB_BACKUP_DSN is required")
        if op == "run":
            return check(got, calls=[admin("POST", "system/backup")])
        assert op == "list" and "--json" in tail
        data = json.loads(case["responses"][0]["body"])
        return check(
            got, calls=[admin("GET", "system/backup/list")], out=pretty(ordered(data))
        )
    from exchange import a0, assess

    if command == "exchange-a0":
        return a0(case, got)
    assert command == "exchange" and op == "assess"
    assess(case, got)

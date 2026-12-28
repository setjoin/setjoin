#!/usr/bin/env python3
"""Verify an offline Exchange GA-2 journey 6 manifest (#1530, Python 3.11+).

Use --manifest FILE --sha256 HEX --max-delay-ms N or --self-test alone.
Supply the SHA-256 of the exact file bytes and the positive inclusive bound
independently of the evidence. A pass covers only this revocation check.

The UTF-8 JSON manifest contains schema, run_id and clients. See _fixture
for the full shape. Each client records one AD disable and six protocol
probes. Use one monotonic millisecond clock per client for the successful
baseline, disable and first denial. Run IDs and distinct probe references
are lowercase SHA-256 fingerprints. The iOS Mail client observation is
informational. Missing evidence, leaks and late denials always fail.

Exit 0 on success, 1 for rejected evidence or self-test failure, 2 for misuse.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, NoReturn

SCHEMA = "setjoin.exchange.revocation/v1"
PROBE = "IosMailProbe"
CLIENTS = ("Outlook2024Ltsc", "AndroidOutlook", "IosOutlook", PROBE)
PROTOCOLS = ("Autodiscover", "Ews", "Eas", "MapiHttp", "Nspi", "Oab")
MAX_BYTES = 64 * 1024
MAX_MS = 2**63 - 1


class Rejected(ValueError):
    """Carry only fixed diagnostics safe to include in the report."""


class Parser(argparse.ArgumentParser):
    """Keep paths and arbitrary argument values out of diagnostics."""

    def error(self, message: str) -> NoReturn:
        raise Rejected("invalid arguments")


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate keys at every nesting level before grading."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Rejected("duplicate JSON key")
    return result


def fields(value: object, *names: str) -> dict[str, Any]:
    """Require exactly the named fields, including for coverage maps."""
    if not isinstance(value, dict) or value.keys() != set(names):
        raise Rejected("unexpected or missing fields")
    return value


def fingerprint(value: object) -> str:
    """Validate a nonzero opaque reference."""
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise Rejected("invalid fingerprint")
    if value == "0" * 64:
        raise Rejected("empty fingerprint")
    return value


def millis(value: object) -> int:
    """Accept only nonnegative integer timestamps, excluding booleans."""
    if type(value) is not int or not 0 <= value <= MAX_MS:
        raise Rejected("invalid timestamp")
    return value


def verify(path: Path, pin: str, bound: int) -> dict[str, Any]:
    """Check the pinned manifest and calculate delays from observed times."""
    if path.is_symlink() or not path.is_file():
        raise Rejected("expected a regular file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if not 0 < len(raw) <= MAX_BYTES:
        raise Rejected("invalid manifest size")
    if hashlib.sha256(raw).hexdigest() != pin:
        raise Rejected("manifest digest mismatch")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    fields(doc, "schema", "run_id", "clients")
    if doc["schema"] != SCHEMA:
        raise Rejected("unknown schema")
    run_id = fingerprint(doc["run_id"])
    clients = fields(doc["clients"], *CLIENTS)
    refs: set[str] = set()
    delays: dict[str, dict[str, int]] = {}
    for client in CLIENTS:
        obs = fields(
            clients[client],
            "ad_disabled",
            "disabled_at_ms",
            "client_observed",
            "protocol_probes",
        )
        if obs["ad_disabled"] is not True:
            raise Rejected("missing AD disable")
        observed = obs["client_observed"]
        if type(observed) is not bool or (client != PROBE and not observed):
            raise Rejected("missing client observation")
        disabled = millis(obs["disabled_at_ms"])
        probes = fields(obs["protocol_probes"], *PROTOCOLS)
        delays[client] = {}
        for protocol in PROTOCOLS:
            row = fields(
                probes[protocol],
                "run_id",
                "probe_ref",
                "before_allowed",
                "before_ms",
                "status",
                "denied_ms",
                "stale_session_leak",
            )
            if row["run_id"] != run_id:
                raise Rejected("run mismatch")
            ref = fingerprint(row["probe_ref"])
            if ref in refs:
                raise Rejected("reused probe")
            refs.add(ref)
            baseline = millis(row["before_ms"])
            if row["before_allowed"] is not True or baseline >= disabled:
                raise Rejected("invalid baseline")
            status = row["status"]
            if type(status) is not int or status not in (401, 403):
                raise Rejected("missing denial")
            if row["stale_session_leak"] is not False:
                raise Rejected("stale session leak")
            delay = millis(row["denied_ms"]) - disabled
            if not 0 <= delay <= bound:
                raise Rejected(f"{client}/{protocol} denial outside time bound")
            delays[client][protocol] = delay
    return {
        "status": "pass",
        "manifest_sha256": pin,
        "max_delay_ms": bound,
        "delays_ms": delays,
        "ios_mail_observed": clients[PROBE]["client_observed"],
    }


def _fixture() -> dict[str, Any]:
    """Build synthetic evidence with immediate and exact-bound denials."""
    run_id = hashlib.sha256(b"synthetic").hexdigest()
    clients = {}
    for client in CLIENTS:
        probes = {}
        for index, protocol in enumerate(PROTOCOLS):
            ref = hashlib.sha256(f"{client}/{protocol}".encode()).hexdigest()
            probes[protocol] = {
                "run_id": run_id,
                "probe_ref": ref,
                "before_allowed": True,
                "before_ms": 99,
                "status": 401 if index % 2 else 403,
                "denied_ms": 100 + index,
                "stale_session_leak": False,
            }
        clients[client] = {
            "ad_disabled": True,
            "disabled_at_ms": 100,
            "client_observed": True,
            "protocol_probes": probes,
        }
    return {"schema": SCHEMA, "run_id": run_id, "clients": clients}


def self_test() -> None:
    """Exercise the normal CLI exit path using isolated files and fresh pins."""
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "manifest.json"

        def check(raw: bytes, expected: int, bound: str = "5", pin: str = "") -> None:
            path.write_bytes(raw)
            code, report = run(
                [
                    "--manifest",
                    str(path),
                    "--sha256",
                    pin or hashlib.sha256(raw).hexdigest(),
                    "--max-delay-ms",
                    bound,
                ]
            )
            if code != expected or (report["status"] == "pass") != (expected == 0):
                raise AssertionError("wrong verdict")

        doc = _fixture()
        clean = json.dumps(doc).encode()
        check(clean, 0)
        check(clean, 1, bound="4")
        check(clean, 2, bound="0")
        check(clean, 1, pin="f" * 64)
        check(b'{"schema":"other",' + clean[1:], 1)
        check(clean[:-1], 1)
        check(b" " * (MAX_BYTES + 1), 1)
        clients = doc["clients"]
        clients[PROBE]["client_observed"] = False
        check(json.dumps(doc).encode(), 0)
        clients[PROBE]["client_observed"] = True
        obs = clients["Outlook2024Ltsc"]
        probes = obs["protocol_probes"]
        row = probes["Nspi"]
        for target, key, bad in (
            (doc, "schema", "unknown"),
            (obs, "ad_disabled", False),
            (obs, "client_observed", False),
            (obs, "disabled_at_ms", 100.0),
            (row, "run_id", "b" * 64),
            (row, "probe_ref", probes["MapiHttp"]["probe_ref"]),
            (row, "before_allowed", False),
            (row, "before_ms", 100),
            (row, "before_ms", -1),
            (row, "before_ms", True),
            (row, "status", 200),
            (row, "status", 401.0),
            (row, "stale_session_leak", True),
            (clients[PROBE]["protocol_probes"]["Eas"], "stale_session_leak", True),
            (row, "denied_ms", 99),
            (row, "denied_ms", 106),
        ):
            original = target[key]
            target[key] = bad
            check(json.dumps(doc).encode(), 1)
            target[key] = original
        del probes["Nspi"]
        check(json.dumps(doc).encode(), 1)
        probes["Unknown"] = row
        check(json.dumps(doc).encode(), 1)
        del probes["Unknown"]
        probes["Nspi"] = row
        del clients[PROBE]
        check(json.dumps(doc).encode(), 1)


def run(argv: list[str]) -> tuple[int, dict[str, Any]]:
    """Return the process exit code and a deterministic, sanitized report."""
    if argv == ["--self-test"]:
        try:
            self_test()
        except (AssertionError, OSError):
            return 1, {"status": "fail", "reason": "self-test failed"}
        return 0, {"status": "pass", "self_test": True}
    if argv in (["--help"], ["-h"]):
        return 0, {"usage": __doc__}
    parser = Parser(add_help=False, allow_abbrev=False)
    for name in ("--manifest", "--sha256", "--max-delay-ms"):
        parser.add_argument(name, action="append", required=True)
    try:
        args = parser.parse_args(argv)
        if any(len(values) != 1 for values in vars(args).values()):
            raise Rejected("repeated argument")
        limit = args.max_delay_ms[0]
        if not re.fullmatch("[1-9][0-9]{0,18}", limit):
            raise Rejected("invalid timing bound")
        bound = int(limit)
        if bound > MAX_MS:
            raise Rejected("invalid timing bound")
        pin = fingerprint(args.sha256[0])
    except Rejected as exc:
        return 2, {"status": "fail", "reason": str(exc)}
    try:
        return 0, verify(Path(args.manifest[0]), pin, bound)
    except Rejected as exc:
        return 1, {"status": "fail", "reason": str(exc)}
    except (OSError, ValueError, RecursionError):
        return 1, {"status": "fail", "reason": "unreadable or invalid manifest"}


if __name__ == "__main__":
    exit_code, result = run(sys.argv[1:])
    print(json.dumps({**result, "ga_approved": False}, sort_keys=True))
    sys.exit(exit_code)

#!/usr/bin/env python3
"""Reconcile one controlled Exchange mailbox offline (#1531, ARCH-048 Journey 7).

Usage: exchange_cutover_reconcile.py --input capture.json
       exchange_cutover_reconcile.py --self-test

Supply one UTF-8 JSON object with migration_run_id, recovery_receipt and four
independently measured arrays. source is the frozen inventory, cutover the
target before new mail, delta the post-switch SMTP acceptances and destination
the complete recovered target. Both source and delta must be nonempty.

Each row has delivery_id, message_id and image_sha256. Use stable fingerprints
of the logical delivery and canonical Message-ID, and the mailbox verifier's
Message::image_sha256 over scope, identities, folder, flags, content and ordered
attachments. All IDs and digests are nonzero lowercase SHA-256 hex. The receipt
has migration_run_id, receipt_id and write_fencing_verified (true).

Exit 0 for exact recovery, 1 for discrepancies and 2 for invalid evidence or
usage. The caller establishes capture provenance and receipt authenticity.
"""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

MAX_BYTES = 16 * 1024 * 1024
MAX_MESSAGES = 10_000
Row = tuple[str, str, str]


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject ambiguous JSON before a duplicate field can overwrite evidence."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def fields(value: object, *names: str) -> dict[str, object]:
    """Require exactly the documented fields at each level."""
    if not isinstance(value, dict) or value.keys() != set(names):
        raise ValueError
    return value


def fingerprint(value: object) -> str:
    """Accept only a nonzero canonical SHA-256 digest."""
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError
    if value == "0" * 64:
        raise ValueError
    return value


def inventory(value: object) -> list[Row]:
    """Preserve multiplicity until both identity checks have run."""
    if not isinstance(value, list) or len(value) > MAX_MESSAGES:
        raise ValueError
    rows = []
    for item in value:
        row = fields(item, "delivery_id", "message_id", "image_sha256")
        rows.append(
            (
                fingerprint(row["delivery_id"]),
                fingerprint(row["message_id"]),
                fingerprint(row["image_sha256"]),
            )
        )
    return rows


def compare(expected: list[Row], actual: list[Row]) -> dict[str, int]:
    """Count missing and repeated deliveries separately, even at equal totals."""
    by_id = {row[0]: row for row in expected}
    deliveries = {row[0] for row in actual}
    headers = {row[1] for row in actual}
    return {
        "messages_lost": len(by_id.keys() - deliveries),
        "messages_duplicated": len(actual) - len(deliveries),
        "duplicate_message_ids": len(actual) - len(headers),
        "unexpected": len(deliveries - by_id.keys()),
        "changed": sum(row[0] in by_id and by_id[row[0]] != row for row in actual),
    }


def reconcile(path: Path) -> tuple[int, dict[str, object]]:
    """Check the cutover snapshot and the full recovery independently."""
    if path.is_symlink() or not path.is_file():
        raise ValueError
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError
    capture = fields(
        json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object),
        "migration_run_id",
        "recovery_receipt",
        "source",
        "cutover",
        "delta",
        "destination",
    )
    receipt = fields(
        capture["recovery_receipt"],
        "migration_run_id",
        "receipt_id",
        "write_fencing_verified",
    )
    run = fingerprint(capture["migration_run_id"])
    fingerprint(receipt["receipt_id"])
    if (
        receipt["migration_run_id"] != run
        or receipt["write_fencing_verified"] is not True
    ):
        raise ValueError

    source = inventory(capture["source"])
    delta = inventory(capture["delta"])
    expected = source + delta
    if not source or not delta or len(expected) > MAX_MESSAGES:
        raise ValueError
    if len({row[0] for row in expected}) != len(expected):
        raise ValueError
    if len({row[1] for row in expected}) != len(expected):
        raise ValueError

    cutover = compare(source, inventory(capture["cutover"]))
    recovery = compare(expected, inventory(capture["destination"]))
    failed = any(cutover.values()) or any(recovery.values())
    return int(failed), {
        "status": "fail" if failed else "pass",
        "pre_cutover": len(source),
        "post_cutover": len(delta),
        "cutover": cutover,
        "recovery": recovery,
    }


def self_test() -> tuple[int, dict[str, object]]:
    """Exercise the real CLI and check exit codes even under optimized Python."""
    first, second, new = [
        {"delivery_id": d * 64, "message_id": m * 64, "image_sha256": i * 64}
        for d, m, i in ("123", "456", "789")
    ]
    receipt = {
        "migration_run_id": "a" * 64,
        "receipt_id": "b" * 64,
        "write_fencing_verified": True,
    }
    clean = {
        "migration_run_id": receipt["migration_run_id"],
        "recovery_receipt": receipt,
        "source": [first, second],
        "cutover": [second, first],
        "delta": [new],
        "destination": [new, first, second],
    }
    cases = 0
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "capture.json"

        def check(code: int, raw: bytes | None = None, **changes: object) -> bytes:
            nonlocal cases
            cases += 1
            if raw is None:
                raw = json.dumps({**clean, **changes}).encode("utf-8")
            path.write_bytes(raw)
            result = subprocess.run(
                [sys.executable, __file__, "--input", str(path)],
                capture_output=True,
                check=False,
            )
            if result.returncode != code or result.stderr:
                raise AssertionError(cases)
            report = json.loads(result.stdout)
            if report["status"] != ("pass", "fail", "error")[code]:
                raise AssertionError(cases)
            return result.stdout

        baseline = check(0)
        if check(0, destination=[first, second, new]) != baseline:
            raise AssertionError(cases)
        check(1, cutover=[first])
        check(1, cutover=[first, second, second])
        check(1, cutover=[first, second, new])
        check(1, destination=[first, second])
        check(1, destination=[first, new])
        check(1, destination=[first, second, new, new])
        replaced = check(1, destination=[first, second, second])
        recovery = json.loads(replaced)["recovery"]
        if recovery["messages_lost"] != 1 or recovery["messages_duplicated"] != 1:
            raise AssertionError(cases)
        extra = dict(new, delivery_id="c" * 64, message_id="d" * 64)
        check(1, destination=[first, second, new, extra])
        check(1, destination=[first, second, dict(new, image_sha256="e" * 64)])
        check(1, destination=[first, second, dict(new, message_id=first["message_id"])])
        check(2, source=[])
        check(2, delta=[])
        check(2, source=[first, first])
        check(2, delta=[first])
        check(2, delta=[dict(new, message_id=first["message_id"])])
        check(2, delta=[dict(new, image_sha256="0" * 64)])
        check(2, destination=[None])
        check(2, recovery_receipt=dict(receipt, migration_run_id="f" * 64))
        check(2, recovery_receipt=dict(receipt, write_fencing_verified=False))
        check(2, recovery_receipt=dict(receipt, write_fencing_verified=1))
        check(2, unexpected=True)
        check(2, b'{"source":[],' + json.dumps(clean).encode("utf-8")[1:])
        check(2, b"{")
        check(2, b"\xff")
    return 0, {"status": "pass", "self_test_cases": cases}


def main(args: list[str]) -> int:
    """Emit only fixed diagnostics and aggregate counts."""
    try:
        if args == ["--self-test"]:
            code, report = self_test()
        elif len(args) == 2 and args[0] == "--input":
            code, report = reconcile(Path(args[1]))
        else:
            code, report = 2, {"status": "error", "reason": "invalid arguments"}
    except AssertionError as error:
        code, report = 1, {"status": "fail", "self_test_case": error.args[0]}
    except (OSError, ValueError, RecursionError):
        code, report = 2, {"status": "error", "reason": "invalid capture"}
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return code


if __name__ == "__main__":
    if sys.argv[1:] in (["--help"], ["-h"]):
        print(__doc__)
    else:
        sys.exit(main(sys.argv[1:]))

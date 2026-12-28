#!/usr/bin/env python3
"""Check ARCH-049 JurisdictionPack metadata and offline ERP evidence (#1961, #1970).

Use --input FILE with one UTF-8 JSON object containing defaultPack ("CN"),
packs (the ordered PACKS list in this script) and evidence (reviewed runs).
Rows use the ERP-36 scorecard fields check, source and status. Only completed
rows (pass or fail) include a positive runId and UTC checkedAt (seconds or
milliseconds, ending in Z). Completed Odoo 20.0 comparisons also require
oracleSha256 and setjoinSha256, lowercase hashes of normalized black-box
outputs for the same scenario. Capture, normalization and review are external.
Never supply raw assets. Only the scorecard fields are emitted.

Exit 0 for all passes, 1 for failure or invalid input, 2 for pending or usage.
--self-test uses synthetic files only and grants no qualification.
"""

import hashlib
import json
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import NotRequired, TypedDict


class JurisdictionPack(TypedDict):
    """Public baseline metadata matching the ERP-27 selector."""

    code: str
    tier: str
    features: list[str]
    referenceDate: str
    vatRates: NotRequired[list[int]]


PACKS: list[JurisdictionPack] = [
    # Ministry of Finance CAS guidance and PRC VAT Law, Article 10.
    {
        "code": "CN",
        "tier": "enhanced",
        "features": ["cas", "redStorno", "eInvoiceSlot", "extensions"],
        "referenceDate": "2026-01-01",
        "vatRates": [13, 9, 6, 0],
    },
    # South Dakota v. Wayfair and IRS instructions for Forms 1099-MISC/NEC.
    {
        "code": "US",
        "tier": "standard",
        "features": ["salesTax", "form1099"],
        "referenceDate": "2018-06-21",
    },
    # Council Directive 2006/112/EC and OpenPeppol BIS Billing 3.0.
    {
        "code": "EU",
        "tier": "standard",
        "features": ["euVat", "peppol"],
        "referenceDate": "2006-11-28",
    },
]

ORACLE = "odoo-20.0-offline"
# Keep order and source ownership aligned with oracle-scorecard/scorecard.ts.
CHECKS = {
    "ledger": ORACLE,
    "sales": ORACLE,
    "purchasing": ORACLE,
    "inventory": ORACLE,
    "production": ORACLE,
    "workforce": ORACLE,
    "us": ORACLE,
    "eu": ORACLE,
    "banking": ORACLE,
    "china": "setjoin",
    "consolidation": "setjoin",
    "isolation": "setjoin",
    "revocation": "setjoin",
    "licensing": "setjoin",
    "rollout": "setjoin",
}
MAX_BYTES = 64 * 1024
Record = dict[str, object]


def canonical(value: object) -> str:
    """Serialize deterministically, distinguishing JSON booleans from integers."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def unique_object(pairs: list[tuple[str, object]]) -> Record:
    """Reject repeated JSON keys before any verdict can be overwritten."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def observation(value: object) -> str:
    """Require a SHA-256 fingerprint of nonempty output, excluding placeholders."""
    if not isinstance(value, str) or not re.fullmatch("[a-f0-9]{64}", value):
        raise ValueError("invalid observation")
    if len(set(value)) == 1 or value == hashlib.sha256(b"").hexdigest():
        raise ValueError("empty observation")
    return value


def validate_row(row: Record, source: str) -> Record:
    """Compare offline observations without overriding a pending or failed run."""
    fields = {"check", "source", "status"}
    if row.get("source") != source:
        raise ValueError("wrong source")
    status = row.get("status")
    if status == "pending" and row.keys() == fields:
        return row
    if status not in ("pass", "fail"):
        raise ValueError("invalid status")

    fields.update(("runId", "checkedAt"))
    run = row.get("runId")
    stamp = row.get("checkedAt")
    if type(run) is not int or not 0 < run < 2**53:
        raise ValueError("invalid run")
    pattern = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z"
    if not isinstance(stamp, str) or not re.fullmatch(pattern, stamp, re.ASCII):
        raise ValueError("invalid timestamp")
    datetime.fromisoformat(stamp)

    result = row.copy()
    if source == ORACLE:
        reference = observation(result.pop("oracleSha256", None))
        candidate = observation(result.pop("setjoinSha256", None))
        if candidate != reference:
            result["status"] = "fail"
    if result.keys() != fields:
        raise ValueError("unexpected fields")
    return result


def scorecard(evidence: object) -> tuple[int, Record]:
    """Fill gaps in checklist order. Failure outranks outstanding evidence."""
    if not isinstance(evidence, list) or len(evidence) > len(CHECKS):
        raise ValueError("invalid evidence")
    results: dict[str, Record] = {}
    for row in evidence:
        if not isinstance(row, dict):
            raise ValueError("invalid row")
        check = row.get("check")
        if not isinstance(check, str) or check not in CHECKS or check in results:
            raise ValueError("unknown or duplicate check")
        results[check] = validate_row(row, CHECKS[check])

    rows: list[Record] = []
    counts = {"pass": 0, "fail": 0, "pending": 0}
    for check, source in CHECKS.items():
        missing: Record = {"check": check, "source": source, "status": "pending"}
        result = results.get(check, missing)
        rows.append(result)
        counts[str(result["status"])] += 1
    status = "fail" if counts["fail"] else "pending" if counts["pending"] else "pass"
    code = {"pass": 0, "fail": 1, "pending": 2}[status]
    return code, {"status": status, "counts": counts, "rows": rows}


def verify(path: Path) -> tuple[int, Record]:
    """Accept only the public pack catalog and a closed evidence schema."""
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError("invalid file")
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("oversized file")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        fields = {"defaultPack", "packs", "evidence"}
        if not isinstance(data, dict) or data.keys() != fields:
            raise ValueError("invalid snapshot")
        if data["defaultPack"] != "CN" or canonical(data["packs"]) != canonical(PACKS):
            raise ValueError("invalid packs")
        return scorecard(data["evidence"])
    except (OSError, ValueError, RecursionError):
        return 1, {"status": "invalid", "rows": []}


def self_test() -> Record:
    """Exercise the verifier's exit codes on disk, even with assertions disabled."""
    rows: list[Record] = []
    for index, (check, source) in enumerate(CHECKS.items(), 1):
        row: Record = {
            "check": check,
            "source": source,
            "status": "pass",
            "runId": index,
            "checkedAt": "2024-02-29T12:00:00.123Z",
        }
        if source == ORACLE:
            digest = hashlib.sha256(check.encode()).hexdigest()
            row.update(oracleSha256=digest, setjoinSha256=digest)
        rows.append(row)
    clean: Record = {"defaultPack": "CN", "packs": PACKS, "evidence": rows}
    tested = 0
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "snapshot.json"

        def exercise(value: object, code: int = 1, status: str = "invalid") -> Record:
            nonlocal tested
            raw = value if isinstance(value, bytes) else canonical(value).encode()
            path.write_bytes(raw)
            actual, report = verify(path)
            tested += 1
            if actual != code or report["status"] != status:
                raise AssertionError(f"fixture {tested}")
            return report

        passed = exercise(clean, 0, "pass")
        if passed["counts"] != {"pass": 15, "fail": 0, "pending": 0}:
            raise AssertionError("incomplete checklist")
        reversed_rows = clean | {"evidence": rows[::-1]}
        if exercise(reversed_rows, 0, "pass") != passed:
            raise AssertionError("unstable order")
        exercise(clean | {"defaultPack": "US"})
        exercise(clean | {"packs": PACKS[:-1]})
        exercise(clean | {"packs": [PACKS[0], PACKS[1], PACKS[1]]})
        pack_changes: tuple[Record, ...] = (
            {"vatRates": [13, 9, 6, False]},
            {"vatRates": [13, 9, 6]},
            {"features": ["cas"]},
            {"source": "l10n" + "_cn"},
            {"license": "LG" + "PL"},
        )
        for change in pack_changes:
            exercise(clean | {"packs": [dict(PACKS[0]) | change, *PACKS[1:]]})

        exercise(clean | {"evidence": []}, 2, "pending")
        for index, row in enumerate(rows):
            rest = rows[:index] + rows[index + 1 :]
            pending = {key: row[key] for key in ("check", "source")}
            pending["status"] = "pending"
            missing = exercise(clean | {"evidence": rest}, 2, "pending")
            explicit = exercise(clean | {"evidence": [pending, *rest]}, 2, "pending")
            counts = {"pass": 14, "fail": 0, "pending": 1}
            if missing != explicit or missing["counts"] != counts:
                raise AssertionError("missing check was not pending")

        ledger, *others = rows
        failed = ledger | {"status": "fail"}
        exercise(clean | {"evidence": [failed, *others]}, 1, "fail")
        exercise(clean | {"evidence": [failed]}, 1, "fail")
        mismatch = ledger | {"setjoinSha256": rows[1]["setjoinSha256"]}
        exercise(clean | {"evidence": [mismatch, *others]}, 1, "fail")
        exercise(clean | {"evidence": [failed, ledger]})
        exercise(clean | {"evidence": [rows[-1] | {"source": ORACLE}]})
        unverified = ledger.copy()
        del unverified["oracleSha256"]
        exercise(clean | {"evidence": [unverified, *others]})
        row_changes: tuple[Record, ...] = (
            {"check": "unknown"},
            {"source": "odoo-19.0-offline"},
            {"source": "setjoin"},
            {"status": "pending"},
            {"status": "skipped"},
            {"runId": True},
            {"runId": 2**53},
            {"checkedAt": "2025-02-29T12:00:00Z"},
            {"oracleSha256": ""},
            {"oracleSha256": "0" * 64, "setjoinSha256": "0" * 64},
            {"payload": {}},
        )
        for patch in row_changes:
            exercise(clean | {"evidence": [ledger | patch, *others]})
        exercise(b'{"defaultPack":"US",' + canonical(clean)[1:].encode())
        exercise(b"{")
        exercise(b"\xff")
    return {"self_test": "ok", "fixtures": tested}


def main(args: list[str]) -> int:
    """Print a single sanitized JSON result for every verification attempt."""
    if args == ["--self-test"]:
        try:
            code, report = 0, self_test()
        except (AssertionError, OSError):
            code, report = 1, {"self_test": "failed"}
    elif len(args) == 2 and args[0] == "--input":
        code, report = verify(Path(args[1]))
    elif args == ["--help"]:
        print(__doc__)
        return 0
    else:
        code, report = 2, {"status": "invalid", "usage": "--input FILE | --self-test"}
    print(canonical(report))
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

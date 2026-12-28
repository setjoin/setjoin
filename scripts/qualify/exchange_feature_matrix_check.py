#!/usr/bin/env python3
"""Check EX13-08 Exchange feature claims offline with Python 3.11+.

  python3 exchange_feature_matrix_check.py --matrix rows.json \\
      --evidence bundle.json --sha256 DIGEST
  python3 exchange_feature_matrix_check.py --self-test

Supply a UTF-8 JSON matrix, for example
  {"rows": [{"client": "IosOutlook", "journey": "AutodiscoverSignIn",
             "status": "Pending", "claimed_ga": false}]}

Use one row per client/journey. Status is Pass, Fail, Pending or Blocked.
claimed_ga defaults to false. Pass requires evidence_sha256 equal to the
record's artifact_sha256. Optional executed_at_utc must match the record.
No current bundle tier grants GA. A row with claimed_ga=true always fails.

Use the exact output of exchange_4client_evidence.py and an independent
controller SHA-256 pin of those output bytes, including the final newline.
The controller authenticates the run and validates observations upstream.
The checker verifies links, outcomes and UTC freshness (at most seven days).
Evidence arguments may be omitted for a matrix without positive claims.

The JSON report covers only the supplied rows, numbered from one. It grants
no release approval. Exit 0 for Pass, 1 for Fail, 2 for Pending (including
Blocked) or usage errors. Inputs are limited to 16 MiB each.
"""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

BUNDLE = "setjoin.exchange.4client.bundle/v1"
MAX_BYTES = 16 * 1024 * 1024
MAX_AGE = timedelta(days=7)
EXIT = {"Pass": 0, "Fail": 1, "Pending": 2}
PROBE = "IosMailProbe"
CLIENTS = ("Outlook2024Ltsc", "AndroidOutlook", "IosOutlook", PROBE)
JOURNEYS = (
    "AutodiscoverSignIn",
    "AttachmentsAndSearch",
    "SharedMailboxSendAndRevoke",
    "CalendarScheduleAndCancel",
    "OfflineRestartAndSync",
    "AdDisableCrossProtocolRevocation",
    "MigrationCutoverZeroLossZeroDup",
)
ROW_FIELDS = {
    "client",
    "journey",
    "status",
    "claimed_ga",
    "evidence_sha256",
    "executed_at_utc",
}


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def reject_number(_):
    raise ValueError("unexpected number")


def decode(raw):
    if not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("invalid input size")
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique_object,
        parse_float=reject_number,
        parse_constant=reject_number,
    )


def read(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected regular file")
    with path.open("rb") as stream:
        return stream.read(MAX_BYTES + 1)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def cell(obj):
    if isinstance(obj, dict):
        client, journey = obj.get("client"), obj.get("journey")
        if client in CLIENTS and journey in JOURNEYS:
            return client, journey
    return None


def index_bundle(raw, pin):
    """Index only records from the pinned validator output, never matrix data."""
    if digest(raw) != pin:
        raise ValueError("bundle digest mismatch")
    bundle = decode(raw)
    if not isinstance(bundle, dict) or bundle.get("schema") != BUNDLE:
        raise ValueError("invalid bundle")
    run = bundle.get("run")
    tier = bundle.get("claim_ceiling")
    execution = "synthetic" if tier == "synthetic_lab" else "live_client"
    if (
        not isinstance(run, dict)
        or tier not in ("synthetic_lab", "exchange_se_cu1", "customer_acceptance")
        or run.get("tier") != tier
        or run.get("execution") != execution
        or bundle.get("ga_approved") is not False
    ):
        raise ValueError("invalid run")

    records = {}
    for section in ("required", "informational"):
        entries = bundle.get(section)
        if not isinstance(entries, list):
            raise ValueError("missing records")
        for record in entries:
            if not isinstance(record, dict):
                raise ValueError("invalid record")
            payload = record.get("payload")
            key = cell(payload)
            if (
                key is None
                or key in records
                or (key[0] == PROBE) != (section == "informational")
                or payload.get("run") != run
            ):
                raise ValueError("invalid or ambiguous record")
            records[key] = record
    return records


def fresh(value, now):
    pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        return False
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return False
    return timedelta(0) <= now - when <= MAX_AGE


def grade(row, record, now):
    status = row.get("status")
    ga = row.get("claimed_ga", False)
    if row.keys() - ROW_FIELDS or type(ga) is not bool:
        return "Fail", "invalid row fields"
    if status != "Pass":
        if ga:
            return "Fail", "GA claim without Pass"
        if status in ("Pending", "Blocked", "Fail"):
            return status, "reported by matrix"
        return "Fail", "invalid status"

    if record is None:
        return "Fail", "missing or unverified evidence"
    payload = record["payload"]
    expected = digest(canonical(payload))
    if (
        expected != record.get("artifact_sha256")
        or expected != row.get("evidence_sha256")
    ):
        return "Fail", "evidence digest mismatch"
    if (
        payload.get("outcome") != "pass"
        or payload.get("no_binary_decompilation") is not True
        or not isinstance(payload.get("observation"), dict)
        or not payload["observation"]
    ):
        return "Fail", "unsupported outcome"
    when = payload.get("executed_at_utc")
    if not fresh(when, now) or row.get("executed_at_utc", when) != when:
        return "Fail", "invalid, stale, future or mismatched run time"
    if ga:
        return "Fail", "GA claim requires independent approval"
    return "Pass", "verified within evidence tier"


def check(matrix, records, now):
    if not isinstance(matrix, dict) or matrix.keys() != {"rows"}:
        raise ValueError("expected rows object")
    rows = matrix["rows"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= len(CLIENTS) * len(JOURNEYS):
        return {"status": "Fail", "reason": "invalid matrix size", "rows": []}

    results = []
    keys = [cell(row) for row in rows]
    counts = Counter(keys)
    for number, (key, row) in enumerate(zip(keys, rows, strict=True), 1):
        if key is None or counts[key] != 1:
            status, reason = "Fail", "invalid or duplicate client/journey"
        else:
            status, reason = grade(row, records.get(key), now)
        result = {"row": number, "status": status, "reason": reason}
        if key is not None:
            result["client"], result["journey"] = key
            result["informational"] = key[0] == PROBE
        if status == "Pass":
            result["tier"] = records[key]["payload"]["run"]["tier"]
        results.append(result)
    statuses = {result["status"] for result in results}
    overall = "Pass" if statuses == {"Pass"} else "Pending"
    if "Fail" in statuses:
        overall = "Fail"
    return {"status": overall, "rows": results}


def evaluate(matrix, evidence, pin, now):
    try:
        records = index_bundle(evidence, pin)
    except (ValueError, RecursionError):
        # Bad evidence invalidates claims without promoting unresolved rows.
        records = {}
    return check(decode(matrix), records, now)


def self_test():
    """Exercise the serialized input contract without writing any files."""
    now = datetime(2026, 12, 27, tzinfo=UTC)
    stamp = "2026-12-20T00:00:00Z"
    run = {"tier": "exchange_se_cu1", "execution": "live_client"}
    payload = {
        "run": run,
        "client": "IosOutlook",
        "journey": "AutodiscoverSignIn",
        "executed_at_utc": stamp,
        "no_binary_decompilation": True,
        "observation": {"discovered": True, "signed_in": True},
        "outcome": "pass",
    }

    def fixture(**changes):
        data = {**payload, **changes}
        sha = digest(canonical(data))
        record = {"payload": data, "artifact_sha256": sha}
        probe = data["client"] == PROBE
        bundle = {
            "schema": BUNDLE,
            "run": data["run"],
            "claim_ceiling": data["run"]["tier"],
            "ga_approved": False,
            "required": [] if probe else [record],
            "informational": [record] if probe else [],
        }
        row = {
            "client": data["client"],
            "journey": data["journey"],
            "status": "Pass",
            "evidence_sha256": sha,
        }
        return row, canonical(bundle) + b"\n"

    row, raw = fixture()

    def expect(status, rows, evidence=raw, pin=None, *, results=None):
        report = evaluate(
            canonical({"rows": rows}),
            evidence,
            digest(evidence) if pin is None else pin,
            now,
        )
        actual = [item["status"] for item in report["rows"]]
        if report["status"] != status or (results is not None and actual != results):
            raise AssertionError(f"expected {status} {results}, got {report}")

    if EXIT != {"Pass": 0, "Fail": 1, "Pending": 2}:
        raise AssertionError("incorrect exit codes")
    # Independently computed SHA-256 of the compact, sorted payload.
    known = "0deaa3df86b44c55bc35d390e0b46b84f3cb4b2ce0021f030634b0215d056fce"
    if row["evidence_sha256"] != known:
        raise AssertionError("incorrect artifact digest")
    expect("Pass", [row], results=["Pass"])
    expect("Fail", [row], b"")
    expect("Fail", [row], raw.rstrip(), digest(raw))
    expect("Fail", [row], pin="0" * 64)
    expect("Fail", [row], raw.replace(b'"signed_in":true', b'"signed_in":false'))
    altered = decode(raw)
    altered["required"][0]["artifact_sha256"] = "0" * 64
    expect("Fail", [row], canonical(altered))
    altered = decode(raw)
    altered["required"] *= 2
    expect("Fail", [row], canonical(altered))
    altered = decode(raw)
    altered["run"]["tier"] = "customer_acceptance"
    altered["claim_ceiling"] = "customer_acceptance"
    expect("Fail", [row], canonical(altered))
    recent, refreshed = fixture(executed_at_utc="2026-12-27T00:00:00Z")
    expect("Pass", [recent], refreshed)
    expect("Fail", [row], refreshed)
    expect("Fail", [dict(row, journey="AttachmentsAndSearch")])
    expect("Fail", [dict(row, client="AndroidOutlook")])
    for value in (None, "", "0" * 64, row["evidence_sha256"].upper(), [], 1):
        expect("Fail", [dict(row, evidence_sha256=value)])
    unlinked = row.copy()
    del unlinked["evidence_sha256"]
    expect("Fail", [unlinked])
    expect("Fail", [dict(unlinked, claimed_ga=True)])
    expect("Fail", [dict(row, claimed_ga=1)])
    expect("Fail", [dict(row, status="pass")])
    expect("Fail", [dict(row, verified=True)])
    expect("Fail", [dict(row, executed_at_utc="2026-12-27T00:00:00Z")])
    expect("Fail", [row, row], results=["Fail", "Fail"])
    expect("Fail", [])
    expect("Fail", [None])
    for status in ("Pending", "Blocked", "Fail"):
        overall = "Fail" if status == "Fail" else "Pending"
        expect(overall, [dict(row, status=status)], results=[status])
        expect(overall, [dict(unlinked, status=status)], b"", results=[status])
        expect("Fail", [dict(row, status=status, claimed_ga=True)])
    pending = dict(unlinked, client="AndroidOutlook", status="Pending")
    expect("Pending", [row, pending], results=["Pass", "Pending"])
    expect("Fail", [pending, unlinked], results=["Pending", "Fail"])

    # Rehash both links so these cases test semantics independently of integrity.
    for when in (
        "2026-12-19T23:59:59Z",
        "2026-12-27T00:00:01Z",
        "2026-12-22T00:00:00",
        "2026-02-30T00:00:00Z",
        None,
        0,
    ):
        bad, evidence = fixture(executed_at_utc=when)
        expect("Fail", [bad], evidence)
        expect("Fail", [dict(bad, claimed_ga=True)], evidence)
    for patch in (
        {"outcome": "fail"},
        {"outcome": "pending"},
        {"no_binary_decompilation": False},
        {"observation": {}},
    ):
        bad, evidence = fixture(**patch)
        expect("Fail", [bad], evidence)
    for patch in (
        {"run": run},
        {"run": {"tier": "customer_acceptance", "execution": "live_client"}},
        {"client": PROBE},
        {"run": {"tier": "synthetic_lab", "execution": "synthetic"}},
    ):
        limited, evidence = fixture(**patch)
        limited["executed_at_utc"] = stamp
        expect("Pass", [dict(limited, claimed_ga=False)], evidence, results=["Pass"])
        expect("Fail", [dict(limited, claimed_ga=True)], evidence, results=["Fail"])
    for invalid in (b"", b"\xff", b'{"rows":[],"rows":[]}', b"NaN", b"{}"):
        try:
            evaluate(invalid, raw, digest(raw), now)
        except ValueError:
            continue
        raise AssertionError("accepted malformed matrix")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "UsageError: invalid arguments (see --help)\n")


def main():
    parser = Parser(
        prog="exchange_feature_matrix_check.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--matrix", "--input", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.self_test:
        if len(sys.argv) != 2:
            parser.error("use --self-test alone")
        self_test()
        print("Exchange matrix self-test passed (fixtures only)")
        return 0

    try:
        evidence = read(args.evidence) if args.evidence else b""
    except (OSError, ValueError):
        evidence = b""
    try:
        now = datetime.now(UTC).replace(microsecond=0)
        report = evaluate(read(args.matrix), evidence, args.sha256, now)
    except (ValueError, OSError, RecursionError):
        parser.exit(2, "UsageError: unreadable or malformed matrix\n")
    print(json.dumps(report, sort_keys=True))
    return EXIT[report["status"]]


if __name__ == "__main__":
    sys.exit(main())

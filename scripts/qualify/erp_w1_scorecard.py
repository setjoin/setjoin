#!/usr/bin/env python3
"""Validate ERP Wave 1 acceptance evidence offline (ARCH-049, #1970).

Run with --scorecard FILE --fixtures FILE --fixtures-sha256 HEX or --self-test.
Both files are UTF-8 JSON. Obtain the lowercase SHA-256 of the exact fixture
file bytes independently from the reviewer. The reviewer is responsible for
capture authenticity, fixture coverage and the provenance attestations.

The scorecard is the oracle-scorecard UI array. Each row has check, source
and status (pending, pass or fail). Completed rows also require runId and
checkedAt (UTC seconds or milliseconds ending in Z). Future evidence and
evidence older than 7 days (604800 seconds) fail. The exact limit passes.
Use --now with the same UTC format to override the current UTC time.

Fixture file format (see sample() for a complete synthetic producer example)
  {"schema":"setjoin.erp.w1/v1","apps":["Calendar","Chat","Approvals"],
   "provenance":{"offline":true,"cleanRoom":true,"zeroLgpl":true},
   "results":[]}
Each result repeats a scorecard row. Completed results add a nonempty
fixtures array of {fixtureSha256, expectedSha256, actualSha256} objects.
These fingerprint the input, reviewed reference output and Setjoin output
using the same deterministic serialization for both outputs. For native
checks the reference is Setjoin's own acceptance criterion. Supply only
fingerprints, never raw captures. A pass requires equality for every pair.

Missing checks stay Pending. A completed claim requires matching evidence.
The report's scorecard_sha256 covers {schema, fixtures_sha256, rows} as
compact, sorted-key ASCII JSON with rows in checklist order. Exit 0 Pass,
1 Fail, 2 Pending or usage error. Self-test success exits 0 without issuing
an acceptance report.
"""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA = "setjoin.erp.w1/v1"
APPS = ("Calendar", "Chat", "Approvals")
ATTESTATIONS = {"offline", "cleanRoom", "zeroLgpl"}
MAX_BYTES = 16 * 1024 * 1024
MAX_AGE = timedelta(days=7)
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
EXIT = {"Pass": 0, "Fail": 1, "Pending": 2}

# Keep in sync with webmail/src/lib/components/erp/oracle-scorecard/scorecard.ts.
CHECKS = {
    "ledger": "odoo-20.0-offline",
    "sales": "odoo-20.0-offline",
    "purchasing": "odoo-20.0-offline",
    "inventory": "odoo-20.0-offline",
    "production": "odoo-20.0-offline",
    "workforce": "odoo-20.0-offline",
    "us": "odoo-20.0-offline",
    "eu": "odoo-20.0-offline",
    "banking": "odoo-20.0-offline",
    "china": "setjoin",
    "consolidation": "setjoin",
    "isolation": "setjoin",
    "revocation": "setjoin",
    "licensing": "setjoin",
    "rollout": "setjoin",
}


class Invalid(ValueError):
    """Only fixed, public diagnostics may reach the report."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def decode(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)
    except Invalid:
        raise
    except (ValueError, RecursionError):
        raise Invalid("invalid UTF-8 JSON") from None


def validate_header(bundle):
    require(
        isinstance(bundle, dict)
        and bundle.keys() == {"schema", "provenance", "apps", "results"}
        and bundle["schema"] == SCHEMA,
        "invalid fixture bundle",
    )
    provenance = bundle["provenance"]
    require(
        isinstance(provenance, dict)
        and provenance.keys() == ATTESTATIONS
        and all(value is True for value in provenance.values()),
        "missing or invalid clean-room provenance",
    )
    apps = bundle["apps"]
    require(
        isinstance(apps, list)
        and len(apps) == len(APPS)
        and all(name in apps for name in APPS),
        "expected Calendar, Chat and Approvals",
    )


def compare_fixtures(fixtures):
    require(isinstance(fixtures, list) and fixtures, "missing fixture evidence")
    seen = set()
    outcome = "pass"
    for item in fixtures:
        require(
            isinstance(item, dict)
            and item.keys() == {"fixtureSha256", "expectedSha256", "actualSha256"},
            "invalid fixture fields",
        )
        for digest in item.values():
            require(
                isinstance(digest, str)
                and re.fullmatch("[0-9a-f]{64}", digest)
                and digest not in ("0" * 64, EMPTY_SHA256),
                "missing or invalid fixture fingerprint",
            )
        key = item["fixtureSha256"]
        require(key not in seen, "duplicate fixture for check")
        seen.add(key)
        if item["actualSha256"] != item["expectedSha256"]:
            outcome = "fail"
    return outcome


def parse_utc(stamp, label="--now"):
    require(
        isinstance(stamp, str)
        and re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z", stamp, re.ASCII
        ),
        f"{label}: invalid UTC timestamp",
    )
    try:
        return datetime.fromisoformat(stamp)
    except ValueError:
        raise Invalid(f"{label}: invalid UTC instant") from None


def index_rows(rows, *, evidence, now):
    require(isinstance(rows, list) and len(rows) <= len(CHECKS), "invalid row list")
    indexed = {}
    for entry in rows:
        require(isinstance(entry, dict), "invalid row")
        row = entry.copy()
        check = row.get("check")
        require(isinstance(check, str) and check in CHECKS, "unknown check")
        require(check not in indexed, "duplicate check")
        require(row.get("source") == CHECKS[check], f"{check}: incorrect source")
        status = row.get("status")
        require(status in ("pass", "fail", "pending"), f"{check}: invalid status")
        fields = {"check", "source", "status"}
        if status != "pending":
            fields.update(("runId", "checkedAt"))
            run = row.get("runId")
            require(type(run) is int and 0 < run < 2**53, f"{check}: invalid runId")
            checked_at = parse_utc(row.get("checkedAt"), check)
            require(checked_at <= now, f"{check}: future evidence")
            require(now - checked_at <= MAX_AGE, f"{check}: expired evidence")
            if evidence:
                observed = compare_fixtures(row.pop("fixtures", None))
                require(observed == status, f"{check}: fixture verdict mismatch")
        require(row.keys() == fields, f"{check}: invalid row fields")
        indexed[check] = row
    return indexed


def qualify(scorecard, fixtures, pin, *, now=None):
    """Validate both snapshots before aggregating Fail > Pending > Pass."""
    if now is None:
        now = datetime.now(timezone.utc)
    require(sha256(fixtures) == pin, "fixture SHA-256 mismatch")
    bundle = decode(fixtures)
    validate_header(bundle)
    results = index_rows(bundle["results"], evidence=True, now=now)
    claims = index_rows(decode(scorecard), evidence=False, now=now)
    rows = []
    counts = dict.fromkeys(("pass", "fail", "pending"), 0)
    for check, source in CHECKS.items():
        row = claims.get(check, {"check": check, "source": source, "status": "pending"})
        result = results.get(check)
        if row["status"] != "pending":
            require(result == row, f"{check}: missing or conflicting run evidence")
        elif result and result["status"] == "fail":
            # A missing claim cannot hide a known failure in the pinned run.
            row = result
        rows.append(row)
        counts[row["status"]] += 1

    status = "Fail" if counts["fail"] else "Pending" if counts["pending"] else "Pass"
    snapshot = {"schema": SCHEMA, "fixtures_sha256": pin, "rows": rows}
    return {
        **snapshot,
        "status": status,
        "counts": counts,
        "scorecard_sha256": sha256(canonical(snapshot)),
    }


def sample(checked_at="2024-02-29T23:59:59.999Z"):
    """Produce synthetic data in memory only for --self-test."""
    rows, results = [], []
    for run, (check, source) in enumerate(CHECKS.items(), start=1):
        row = {
            "check": check,
            "source": source,
            "status": "pass",
            "runId": run,
            "checkedAt": checked_at,
        }
        output = sha256(f"{check} output".encode())
        fixture = {
            "fixtureSha256": sha256(check.encode()),
            "expectedSha256": output,
            "actualSha256": output,
        }
        rows.append(row)
        results.append({**row, "fixtures": [fixture]})
    return rows, {
        "schema": SCHEMA,
        "apps": list(APPS),
        "provenance": dict.fromkeys(ATTESTATIONS, True),
        "results": results,
    }


def self_test():
    now = datetime(2024, 3, 1, tzinfo=timezone.utc)

    def expect(condition, label):
        if not condition:
            raise AssertionError(label)

    def evaluate(rows, bundle):
        data = canonical(bundle)
        return qualify(canonical(rows), data, sha256(data), now=now)

    def reject_raw(rows, data, pin):
        try:
            qualify(rows, data, pin, now=now)
        except Invalid:
            return
        raise AssertionError("accepted invalid evidence")

    def reject(rows, bundle):
        # Re-pin mutations so structural tests exercise more than the pin check.
        data = canonical(bundle)
        reject_raw(canonical(rows), data, sha256(data))

    # Keep claims and pinned results identical so only freshness can reject them.
    for stamp in ("2024-02-23T00:00:00Z", "2024-03-01T00:00:00Z"):
        expect(evaluate(*sample(stamp))["status"] == "Pass", stamp)
    reject(*sample("2024-02-22T23:59:59Z"))  # Seven days plus one second old.
    reject(*sample("2024-03-01T00:00:01Z"))  # One second in the future.

    rows, bundle = sample()
    results = bundle["results"]
    first = results[0]
    fixture = first["fixtures"][0]
    data = canonical(bundle)
    pin = sha256(data)
    passed = evaluate(rows, bundle)
    expect(passed["status"] == "Pass" and passed["counts"]["pass"] == 15, "pass")
    expect(evaluate(rows[::-1], bundle) == passed, "unstable row order")
    expect(evaluate([], bundle)["counts"]["pending"] == 15, "implicit pass")
    expect(evaluate([], dict(bundle, results=[]))["status"] == "Pending", "empty")
    reject_raw(canonical(rows), data + b"\n", pin)
    reject_raw(canonical(rows), data, pin.upper())
    for bad in (b"\xff", b"{", b"null", b"[NaN]"):
        reject_raw(bad, data, pin)
        reject_raw(canonical(rows), bad, sha256(bad))
    duplicate = b'"check":"unknown","check":'
    reject_raw(canonical(rows).replace(b'"check":', duplicate, 1), data, pin)
    repeated = data.replace(b'"check":', duplicate, 1)
    reject_raw(canonical(rows), repeated, sha256(repeated))

    for i, row in enumerate(rows):
        pending = {"check": row["check"], "source": row["source"], "status": "pending"}
        partial = rows[:i] + rows[i + 1 :]
        open_run = dict(bundle, results=results[:i] + results[i + 1 :])
        report = evaluate(partial, open_run)
        expect(report["status"] == "Pending", "missing check")
        expect(report["counts"] == {"pass": 14, "pending": 1, "fail": 0}, "counts")
        expect(evaluate([pending, *partial], open_run) == report, "explicit pending")
        expect(evaluate([pending, *partial], bundle)["status"] == "Pending", "upgrade")
        reject(rows, open_run)
        pending_run = dict(bundle, results=[pending, *open_run["results"]])
        expect(evaluate(partial, pending_run)["status"] == "Pending", "open run")
        reject(rows, pending_run)
        reject([row, pending], bundle)

    for key in ATTESTATIONS:
        for bad in (False, 1, "true", None):
            reject(rows, dict(bundle, provenance={**bundle["provenance"], key: bad}))
        incomplete = bundle["provenance"].copy()
        del incomplete[key]
        reject(rows, dict(bundle, provenance=incomplete))
    for name in APPS:
        reject(rows, dict(bundle, apps=[a if a != name else a.lower() for a in APPS]))
    reject(rows, dict(bundle, apps=[*APPS, "Calendar"]))
    reject(rows, dict(bundle, schema="unknown"))
    reject(rows, dict(bundle, payload={}))
    reject(rows, dict(bundle, results=[first, first]))
    reject([None], bundle)
    for change in (
        {"check": []},
        {"check": "unknown"},
        {"source": "setjoin"},
        {"status": "skipped"},
        {"status": "pending"},
        {"runId": True},
        {"runId": 0},
        {"runId": 1.0},
        {"runId": 2**53},
        {"checkedAt": "2024-02-30T12:00:00Z"},
        {"checkedAt": "2024-02-29T12:00:00+00:00"},
        {"extra": "unexpected"},
    ):
        reject([{**rows[0], **change}], bundle)
        reject([], dict(bundle, results=[{**first, **change}]))
    reject([dict(rows[0], runId=2)], bundle)
    reject([dict(rows[0], checkedAt="2024-02-29T23:59:59Z")], bundle)
    reject([dict(rows[0], status="fail")], bundle)
    reject(rows, dict(bundle, results=rows))
    for bad in ([], None, [fixture, fixture], [{}]):
        reject([], dict(bundle, results=[dict(first, fixtures=bad)]))
    for key in fixture:
        for bad in ("0" * 64, sha256(b""), "g" * 64, "abc", None):
            item = {**fixture, key: bad}
            reject([], dict(bundle, results=[dict(first, fixtures=[item])]))

    # One mismatch among several pairs is decisive even with other checks open.
    other = dict(fixture, fixtureSha256=sha256(b"second"))
    first["fixtures"].append(other)
    updated = evaluate(rows, bundle)
    expect(updated["scorecard_sha256"] != passed["scorecard_sha256"], "unbound pin")
    other["actualSha256"] = sha256(b"different")
    reject_raw(canonical(rows), canonical(bundle), pin)
    reject(rows, bundle)
    first["status"] = "fail"
    reject(rows, bundle)
    failed = evaluate([dict(rows[0], status="fail")], bundle)
    expect(failed["status"] == "Fail" and failed["counts"]["pending"] == 14, "fail")
    expect(evaluate([], bundle) == failed, "hidden failure")


def read_file(path):
    require(path.is_file(), "missing input file")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    require(len(data) <= MAX_BYTES, "input exceeds 16 MiB")
    return data


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "UsageError: invalid arguments (see --help)\n")


def main():
    if sys.argv[1:] == ["--self-test"]:
        try:
            self_test()
        except (AssertionError, Invalid) as exc:
            print(f"ERP Wave 1 self-test failed: {exc}", file=sys.stderr)
            return 1
        print("ERP Wave 1 self-test passed (synthetic fixtures only)")
        return 0

    parser = Parser(
        prog="erp_w1_scorecard.py",
        usage=(
            "%(prog)s --self-test | "
            "--scorecard FILE --fixtures FILE --fixtures-sha256 HEX [--now UTC]"
        ),
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--scorecard", required=True, type=Path)
    parser.add_argument("--fixtures", required=True, type=Path)
    parser.add_argument("--fixtures-sha256", required=True, metavar="HEX")
    parser.add_argument("--now", type=parse_utc, metavar="UTC")
    args = parser.parse_args()
    try:
        report = qualify(
            read_file(args.scorecard),
            read_file(args.fixtures),
            args.fixtures_sha256,
            now=args.now,
        )
    except Invalid as exc:
        report = {"status": "Fail", "reason": str(exc)}
    except OSError:
        report = {"status": "Fail", "reason": "cannot read evidence"}
    print(canonical(report).decode("ascii"))
    return EXIT[report["status"]]


if __name__ == "__main__":
    sys.exit(main())

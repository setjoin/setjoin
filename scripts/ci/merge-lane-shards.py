#!/usr/bin/env python3
"""Bind a completed job to its evidence or verify the downloaded full-lane artifacts.

--record roots|K/N validates one job before its shell writes lane-complete.txt.
--shards N independently reconstructs every shard from the build job's list.
"""

import argparse
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path

from lane_evidence import read_log, require_exact, verify_coverage, verify_junit
from lane_selection import partition, read_json, read_list, shard_tests


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_job(directory, role, listing, expected, *, record=False):
    proof_path = directory / "lane-evidence.json"
    if not record:
        completion = (directory / "lane-complete.txt").read_text()
        if completion not in ("rc=0", "rc=0\n"):
            raise ValueError(f"{directory}: expected rc=0")
    log = directory / "lane.log"
    proof = {"job": role}
    for key, pattern in (
        ("GITHUB_RUN_ID", "[1-9][0-9]*"),
        ("GITHUB_RUN_ATTEMPT", "[1-9][0-9]*"),
        ("LANE_SOURCE_SHA", "[0-9a-f]{40}"),
    ):
        value = os.environ.get(key, "")
        if not re.fullmatch(pattern, value):
            raise ValueError(f"missing or invalid {key}")
        proof[key] = value
    actual = Counter()
    if role == "roots":
        read_log(log)
    else:
        report = directory / "junit.xml"
        actual = verify_junit(report, log, expected)
        coverage = directory / "rust-coverage.json"
        verify_coverage(coverage)
        proof.update(
            coverage=digest(coverage),
            listing=digest(listing),
            selectors=hashlib.sha256(json.dumps(sorted(expected)).encode()).hexdigest(),
            junit=digest(report),
        )
    proof["log"] = digest(log)
    if record:
        proof_path.write_text(json.dumps(proof, indent=2) + "\n")
    elif read_json(proof_path) != proof:
        raise ValueError(f"{directory}: stale or mismatched job evidence")
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", type=Path)
    parser.add_argument("--results", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--shards", type=int)
    action.add_argument("--record", metavar="roots|K/N")
    args = parser.parse_args()
    if args.record == "roots":
        check_job(args.results, "roots", None, None, record=True)
        return
    if not args.list:
        parser.error("--list is required for shard evidence")
    tests, _ = read_list(args.list)
    if args.record is not None:
        check_job(
            args.results,
            args.record,
            args.list,
            shard_tests(tests, args.record),
            record=True,
        )
        return
    plan = partition(tests, args.shards)
    jobs = {
        "lane-result-roots",
        *(f"lane-result-shard-{k}" for k in range(1, args.shards + 1)),
    }
    found = {path.name for path in args.results.glob("lane-result-*")}
    if jobs != found:
        raise ValueError(
            f"missing or unexpected result directories: {sorted(jobs ^ found)}"
        )
    check_job(args.results / "lane-result-roots", "roots", None, None)
    passed = Counter()
    for k, expected in enumerate(plan, 1):
        directory = args.results / f"lane-result-shard-{k}"
        passed.update(check_job(directory, f"{k}/{args.shards}", args.list, expected))
    require_exact(passed, tests)
    print(
        f"### server-rust lane: {len(passed)} tests passed once across {args.shards} shards"
    )


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, OSError) as error:
        raise SystemExit(f"lane evidence: {error}")

#!/usr/bin/env python3
"""Offline Office-Grad qualification (#1535), matching office_compat_oracle.rs.

Run with --captures DIR [--stages wordcraft deckcraft] or --self-test.
For each requested engine, supply three independent UTF-8 JSON objects in DIR.
Each has fixture_sha256 for the pinned input and a fixtures object keyed by
the Stage-A dimension names in STAGES. One document covers each app here.

  <engine>.golden.json     oracle = "Office 2024 LTSC", ltsc_build_id = build
                           fixtures values = {"checks": ["..."], "critical": false}
  <engine>.baseline.json   engine_commit_sha = 40 lowercase hex digits
  <engine>.candidate.json  same as baseline, fixtures values = ["...", ...]

Collectors supply ordered canonical strings, encoding blanks explicitly.
Missing golden files or available=false mean Pending. Formula values and
round-trip XML must match exactly. Layout permits at most 2% mismatches.
No dimension may regress, even when within its absolute limit.
Only trusted LTSC captures can establish a comparison. This runner neither
launches Office nor activates engines. Exit 0 for Pass, 1 for Fail, 2 for
Pending or invalid CLI usage. Synthetic self-tests establish no native parity.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "docs/verification/meet-m0-corpus"
ORACLE = "Office 2024 LTSC"
MAX_FIXTURE_BYTES = 64 * 1024
MAX_CAPTURE_BYTES = 1024 * 1024
MAX_CHECKS = 4096
MAX_LAYOUT_DIFF_PERCENT = 2
CRITICAL = {"FormulaValues", "RoundTripXmlLossless"}
EXIT = {"Pass": 0, "Fail": 1, "Pending": 2}


class Stage(NamedTuple):
    engine: str
    filename: str
    sha256: str
    dimensions: tuple[str, ...]


# Pin independently of both the supplied captures and the fixture directory.
STAGES = (
    Stage(
        "wordcraft",
        "m0corpus-docx-paged12.docx",
        "d1c79ee3bff3dbdede30bc44795076bb81c666fe30ef5641afb8659daf9b3c35",
        ("LayoutPagination", "FontMetrics", "TrackChanges", "RoundTripXmlLossless"),
    ),
    Stage(
        "deckcraft",
        "m0corpus-pptx-reference20.pptx",
        "a940f227fd3465e2405d7486814621632ab34249986e56b1dac1e72e82b22300",
        ("LayoutPagination", "FontMetrics", "SlideTransitions", "RoundTripXmlLossless"),
    ),
    Stage(
        "gridcraft",
        "m0corpus-xlsx-sheets3.xlsx",
        "9f808c84451f97156884665024f1e386c0b8cc56e4a39ddbad3e19d257c2525b",
        (
            "LayoutPagination",
            "FontMetrics",
            "FormulaValues",
            "PivotCharts",
            "RoundTripXmlLossless",
        ),
    ),
)
GRADIENT = tuple(stage.engine for stage in STAGES)


class Pending(Exception):
    """An observation or its provenance is unavailable."""


def read_bounded(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected regular file {path.name}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"oversized input {path.name}")
    return data


def unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def capture(directory, stage, role):
    name = f"{stage.engine}.{role}.json"
    if directory is None or not (directory / name).exists():
        raise Pending(f"missing {ORACLE if role == 'golden' else role} capture")
    raw = read_bounded(directory / name, MAX_CAPTURE_BYTES)
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON in {name}") from exc
    if data is None and role == "golden":
        raise Pending(f"missing {ORACLE} capture")
    if not isinstance(data, dict):
        raise ValueError(f"invalid capture {name}")
    if data.get("available", True) is not True:
        raise Pending(f"unavailable {name}")
    if role == "golden":
        build = data.get("ltsc_build_id")
        if (
            data.get("oracle") != ORACLE
            or not isinstance(build, str)
            or not build.strip()
        ):
            raise Pending(f"{ORACLE} build unavailable")
        if build.strip() != build or len(build) > 128:
            raise ValueError("invalid LTSC build ID")
    else:
        commit = data.get("engine_commit_sha")
        if (
            not isinstance(commit, str)
            or not re.fullmatch("[0-9a-f]{40}", commit)
            or commit == "0" * 40
        ):
            raise Pending(f"invalid {role} commit")
    if data.get("fixture_sha256") != stage.sha256:
        raise ValueError(f"fixture SHA-256 mismatch in {name}")
    fixtures = data.get("fixtures")
    if not isinstance(fixtures, dict) or set(fixtures) != set(stage.dimensions):
        raise Pending(f"incomplete or unexpected dimensions in {name}")
    return data


def checks(values, dimension):
    if (
        not isinstance(values, list)
        or not 1 <= len(values) <= MAX_CHECKS
        or any(not isinstance(v, str) or not v.strip() for v in values)
    ):
        raise Pending(f"invalid checks for {dimension}")
    return values


def measure(stage, directory):
    golden = capture(directory, stage, "golden")
    baseline = capture(directory, stage, "baseline")
    candidate = capture(directory, stage, "candidate")
    diffs = {}
    critical = regressions = 0
    for dimension in stage.dimensions:
        ref = golden["fixtures"][dimension]
        if not isinstance(ref, dict) or not isinstance(ref.get("critical"), bool):
            raise Pending(f"invalid golden capture for {dimension}")
        expected = checks(ref.get("checks"), dimension)
        before = checks(baseline["fixtures"][dimension], dimension)
        after = checks(candidate["fixtures"][dimension], dimension)
        if len(before) != len(expected) or len(after) != len(expected):
            raise Pending(f"check count mismatch for {dimension}")

        # Stage A scores each (dimension, digest) separately. Never average
        # away a regression or round a near-boundary score up to a pass.
        old = sum(a != b for a, b in zip(before, expected))
        new = sum(a != b for a, b in zip(after, expected))
        regressions += new > old
        critical += (ref["critical"] or dimension in CRITICAL) and new > 0
        diffs[dimension] = {"baseline": old, "candidate": new, "checks": len(expected)}

    layout = diffs["LayoutPagination"]
    over = layout["candidate"] * 100 > MAX_LAYOUT_DIFF_PERCENT * layout["checks"]
    failed = critical or regressions or over
    base = baseline["engine_commit_sha"]
    head = candidate["engine_commit_sha"]
    decision = "KeepCurrent" if base == head else "PromoteCandidate"
    return {
        "status": "Fail" if failed else "Pass",
        "decision": "RollbackToBaseline" if failed else decision,
        "ltsc_build_id": golden["ltsc_build_id"],
        "baseline": base,
        "candidate": head,
        "metrics": {
            "critical_failures": critical,
            "regressed_fixtures": regressions,
            "untested_fixtures": 0,
        },
        "layout_over_limit": over,
        "diffs": diffs,
    }


def qualify(stages, fixtures, captures):
    if not stages or tuple(stages) != GRADIENT[: len(stages)]:
        raise ValueError("expected a nonempty prefix of " + " -> ".join(GRADIENT))
    for directory in (fixtures, captures):
        if directory and str(directory).startswith(("//", "\\\\")):
            raise ValueError("expected a local directory")
    selected = STAGES[: len(stages)]
    for stage in selected:
        document = read_bounded(fixtures / stage.filename, MAX_FIXTURE_BYTES)
        if hashlib.sha256(document).hexdigest() != stage.sha256:
            raise ValueError(f"fixture SHA-256 mismatch for {stage.filename}")

    status = "Pass"
    reports = []
    for stage in selected:
        report = {
            "engine": stage.engine,
            "fixture_sha256": stage.sha256,
            "status": "Pending",
            "decision": "BlockedIncomplete",
            "metrics": None,
        }
        if status != "Pass":
            report["reason"] = "predecessor did not pass"
        else:
            try:
                report.update(measure(stage, captures))
            except Pending as exc:
                report["reason"] = str(exc)
            except (ValueError, OSError) as exc:
                report.update(status="Fail", reason=str(exc))
            status = report["status"]
        reports.append(report)
    return {"status": status, "oracle": ORACLE, "stages": reports}


def check_stage_a_contract():
    """Catch drift in the Rust library's public gradient without a build."""
    source = ROOT / "server/crates/domains/office/src/office_compat_oracle.rs"
    rust = read_bounded(source, 128 * 1024).decode("utf-8").split("#[cfg(test)]")[0]
    order = re.search(r"pub const GRADIENT:[^=]+=\s*\[([^]]+)\]", rust)
    if not order:
        raise AssertionError("missing Stage-A GRADIENT")
    apps = re.findall(r"OfficeApp::(\w+)", order[1])
    engines = dict(re.findall(r'Self::(\w+)\s*=>\s*"(\w+)"', rust))
    dimensions = dict(re.findall(r"Self::(\w+)\s*=>\s*&\[([^]]+)\]", rust))
    if tuple(engines[app] for app in apps) != GRADIENT:
        raise AssertionError("Stage-A engine order changed")
    for app, stage in zip(apps, STAGES):
        if set(re.findall(r"\w+", dimensions[app])) != set(stage.dimensions):
            raise AssertionError(f"Stage-A dimensions changed for {app}")


def self_test():
    """Exercise the public CLI using isolated copies and synthetic captures."""
    check_stage_a_contract()
    with tempfile.TemporaryDirectory(prefix="office-grad-") as tmp:
        root = Path(tmp)

        def run(expected, stages=GRADIENT):
            argv = [
                sys.executable,
                "-I",
                "-B",
                "-S",
                str(Path(__file__).resolve()),
                "--fixtures",
                tmp,
                "--captures",
                tmp,
                "--stages",
                *stages,
            ]
            result = subprocess.run(
                argv,
                shell=False,
                timeout=10,
                capture_output=True,
                stdin=subprocess.DEVNULL,
            )
            report = json.loads(result.stdout)
            if result.returncode != EXIT[expected] or report["status"] != expected:
                raise AssertionError((stages, expected, report))
            return report

        def save(stage, role, data):
            path = root / f"{stage.engine}.{role}.json"
            path.write_bytes(json.dumps(data).encode("utf-8"))

        def seed(stage, dimension=None, count=1, old=0, new=0):
            values = {key: ["ok"] for key in stage.dimensions}
            if dimension:
                values[dimension] = ["ok"] * count
            golden = {
                "oracle": ORACLE,
                "ltsc_build_id": "synthetic",
                "fixture_sha256": stage.sha256,
                "fixtures": {
                    key: {"critical": False, "checks": v} for key, v in values.items()
                },
            }
            save(stage, "golden", golden)
            for role, sha, errors in (("baseline", "a", old), ("candidate", "b", new)):
                if dimension:
                    values[dimension] = ["diff"] * errors + ["ok"] * (count - errors)
                save(
                    stage,
                    role,
                    {
                        "engine_commit_sha": sha * 40,
                        "fixture_sha256": stage.sha256,
                        "fixtures": values,
                    },
                )

        word, deck, grid = STAGES
        for stage in STAGES:
            data = read_bounded(CORPUS / stage.filename, MAX_FIXTURE_BYTES)
            (root / stage.filename).write_bytes(data)
            seed(stage)

        run("Pass")
        run("Pass", ["wordcraft"])
        for invalid in (
            [],
            ["deckcraft"],
            ["wordcraft", "gridcraft"],
            ["wordcraft", "wordcraft"],
            ["wordcraft", "gridcraft", "deckcraft"],
            [*GRADIENT, "gridcraft"],
        ):
            run("Fail", invalid)

        (root / "deckcraft.golden.json").unlink()
        reports = run("Pending")["stages"]
        if [r["status"] for r in reports] != ["Pass", "Pending", "Pending"]:
            raise AssertionError("missing LTSC must block successors")
        save(deck, "golden", {"available": False})
        run("Pending")
        seed(deck, "SlideTransitions", new=1)
        reports = run("Fail")["stages"]
        if reports[2]["decision"] != "BlockedIncomplete":
            raise AssertionError("regression did not block GridSet")
        seed(deck)

        seed(word, "LayoutPagination", count=50, old=1, new=1)
        run("Pass")
        seed(word, "LayoutPagination", count=49, old=1, new=1)
        if not run("Fail")["stages"][0]["layout_over_limit"]:
            raise AssertionError("layout threshold")
        seed(word)
        for dimension in ("FormulaValues", "RoundTripXmlLossless"):
            seed(grid, dimension, old=1, new=1)
            if run("Fail")["stages"][2]["metrics"]["critical_failures"] != 1:
                raise AssertionError(dimension)
        seed(grid)
        (root / grid.filename).write_bytes(b"tampered")
        if "SHA-256" not in run("Fail")["reason"]:
            raise AssertionError("fixture digest")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--stages", nargs="*", default=GRADIENT, help="ordered prefix")
    parser.add_argument(
        "--fixtures", type=Path, default=CORPUS, help="pinned input directory"
    )
    parser.add_argument("--captures", type=Path, help="local evidence directory")
    args = parser.parse_args()
    if args.self_test:
        if len(sys.argv) != 2:
            parser.error("--self-test must be used alone")
        self_test()
        print("Office-Grad self-test passed (synthetic captures)")
        return 0
    try:
        report = qualify(args.stages, args.fixtures, args.captures)
    except (OSError, ValueError) as exc:
        report = {"status": "Fail", "reason": str(exc)}
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return EXIT[report["status"]]


if __name__ == "__main__":
    sys.exit(main())

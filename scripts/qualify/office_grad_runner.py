#!/usr/bin/env python3
"""Offline Office-Grad qualification (#1535) using the Stage-A engine order.

Run with --captures DIR [--stages wordcraft deckcraft] or --self-test.
For each requested engine, supply three independent UTF-8 JSON objects in DIR.
Each has a UTC RFC3339 captured_at, fixture_sha256 for the pinned input and
a fixtures object keyed by the Stage-A dimension names in STAGES.

  <engine>.golden.json     oracle = "Office 2024 LTSC", ltsc_build_id = 16.0.N.N
                           fixtures values = {"checks": ["..."], "critical": false}
  <engine>.baseline.json   engine_commit_sha = 40 lowercase hex digits
  <engine>.candidate.json  same as baseline, fixtures values = ["...", ...]

Collectors supply ordered canonical strings, encoding blanks explicitly.
Missing files, {"available": false} or stale observations mean Pending.
Formula values and round-trip XML must match exactly. Layout and the whole
stage each permit at most 2% mismatches. No dimension may regress or score zero.
For graduation, the trusted candidate collector also supplies upstream_hits,
upstream_hits_verified and previous_month. See the Office domain DOX (#1535).
Only trusted LTSC captures can establish a comparison. This runner neither
launches Office nor activates engines. Exit 0 for Pass, 1 for Fail, 2 for
Pending or invalid CLI usage. Synthetic self-tests establish no native parity.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "docs/verification/meet-m0-corpus"
ORACLE = "Office 2024 LTSC"
MAX_FIXTURE_BYTES = 64 * 1024
MAX_CAPTURE_BYTES = 1024 * 1024
MAX_CHECKS = 4096
DEFAULT_AGE_HOURS = 24
MAX_AGE_HOURS = 168
MAX_DIFF_PERCENT = 2
UPSTREAM_LIMIT_PERCENT = 5
CRITICAL = {"FormulaValues", "RoundTripXmlLossless"}
EXIT = {"Pass": 0, "Fail": 1, "Pending": 2}
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
UTC_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|\+00:00)"
)
COMMON_KEYS = {"captured_at", "fixture_sha256", "fixtures"}
GRADUATION_KEYS = {"upstream_hits", "upstream_hits_verified", "previous_month"}
UNKNOWN_SCORES = {
    "strict_ratio": None,
    "upstream_hit_rate": None,
    "graduation_eligible": False,
}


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


def failure_reason(exc):
    # OS exceptions can contain absolute paths to private evidence.
    if isinstance(exc, OSError):
        return f"local evidence I/O error (errno {exc.errno})"
    return str(exc)


def is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def local_directory(value):
    # Inspect the original argument before pathlib can normalize UNC/device paths.
    if str(value).replace("\\", "/").startswith("//"):
        raise ValueError("expected a local directory")
    path = Path(value)
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            break  # Missing evidence is handled per role.
        if is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("expected a local directory without links")
    return path


def read_bounded(path, limit):
    info = path.lstat()
    if is_link(info) or not stat.S_ISREG(info.st_mode):
        raise ValueError(f"expected regular file {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise ValueError(f"expected unchanged regular file {path.name}")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise ValueError(f"oversized input {path.name}")
    return data


def unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def reject_constant(_):
    raise ValueError("non-finite number")


def timestamp(value, now):
    if not isinstance(value, str) or not UTC_TIMESTAMP.fullmatch(value):
        raise ValueError("expected UTC RFC3339 captured_at")
    try:
        instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("invalid captured_at") from exc
    if instant > now:
        raise ValueError("future captured_at")
    return instant


def validate_checks(fixtures, stage, golden):
    if not isinstance(fixtures, dict) or set(fixtures) != set(stage.dimensions):
        raise ValueError("incomplete or unexpected dimensions")
    for dimension, values in fixtures.items():
        if golden:
            if (
                not isinstance(values, dict)
                or set(values) != {"checks", "critical"}
                or not isinstance(values["critical"], bool)
            ):
                raise ValueError(f"invalid golden capture for {dimension}")
            values = values["checks"]
        if (
            not isinstance(values, list)
            or not 1 <= len(values) <= MAX_CHECKS
            or any(
                not isinstance(v, str) or not v.strip() or CONTROL.search(v)
                for v in values
            )
        ):
            raise ValueError(f"invalid checks for {dimension}")


def valid_commit(value):
    return (
        isinstance(value, str)
        and re.fullmatch("[0-9a-f]{40}", value)
        and value != "0" * 40
    )


def validate_count(value, limit, minimum=0):
    if type(value) is not int or not minimum <= value <= limit:
        raise ValueError("invalid graduation count")


def validate_graduation(data, stage):
    """The trusted collector attests counts. Never accept precomputed rates."""
    fixtures = data["fixtures"]
    total = sum(map(len, fixtures.values()))
    if "upstream_hits" in data:
        validate_count(data["upstream_hits"], total)
    if "upstream_hits_verified" in data and (
        not isinstance(data["upstream_hits_verified"], bool)
        or "upstream_hits" not in data
    ):
        raise ValueError("invalid upstream verification")
    if "previous_month" not in data:
        return
    prior = data["previous_month"]
    keys = {
        "month",
        "engine_commit_sha",
        "fixture_sha256",
        "checks",
        "mismatches",
        "upstream_hits",
        "verified",
    }
    if (
        not isinstance(prior, dict)
        or set(prior) != keys
        or not isinstance(prior["verified"], bool)
        or not valid_commit(prior["engine_commit_sha"])
        or prior["fixture_sha256"] != stage.sha256
        or not isinstance(prior["month"], str)
        or not re.fullmatch(r"[0-9]{4}-(?:0[1-9]|1[0-2])", prior["month"])
        or prior["month"].startswith("0000-")
        or not isinstance(prior["checks"], dict)
        or set(prior["checks"]) != set(stage.dimensions)
        or not isinstance(prior["mismatches"], dict)
        or set(prior["mismatches"]) != set(stage.dimensions)
    ):
        raise ValueError("invalid previous_month evidence")
    for dimension, count in prior["checks"].items():
        validate_count(count, MAX_CHECKS, minimum=1)
        validate_count(prior["mismatches"][dimension], count)
    validate_count(prior["upstream_hits"], sum(prior["checks"].values()))


def capture(directory, stage, role, now):
    name = f"{stage.engine}.{role}.json"
    try:
        raw = read_bounded(directory / name, MAX_CAPTURE_BYTES)
    except FileNotFoundError as exc:
        source = ORACLE if role == "golden" else role
        raise Pending(f"missing {source} capture") from exc
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_keys,
            parse_constant=reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON in {name}") from exc
    golden = role == "golden"
    if (
        isinstance(data, dict)
        and set(data) == {"available"}
        and data["available"] is False
    ):
        raise Pending(f"unavailable {name}")

    provenance = {"oracle", "ltsc_build_id"} if golden else {"engine_commit_sha"}
    required = COMMON_KEYS | provenance
    allowed = required | {"available"}
    if role == "candidate":
        allowed |= GRADUATION_KEYS
    if (
        not isinstance(data, dict)
        or not required <= data.keys() <= allowed
        or data.get("available", True) is not True
    ):
        raise ValueError(f"invalid capture fields in {name}")
    if golden:
        build = data["ltsc_build_id"]
        if (
            data["oracle"] != ORACLE
            or not isinstance(build, str)
            or len(build) > 128
            or not re.fullmatch(r"16\.0\.[0-9]+\.[0-9]+", build)
        ):
            raise ValueError(f"invalid {ORACLE} build")
    elif not valid_commit(data["engine_commit_sha"]):
        raise ValueError(f"invalid {role} commit")
    if data["fixture_sha256"] != stage.sha256:
        raise ValueError(f"fixture SHA-256 mismatch in {name}")
    data["captured_at"] = timestamp(data["captured_at"], now)
    validate_checks(data["fixtures"], stage, golden)
    if role == "candidate":
        validate_graduation(data, stage)
    return data


def observations(stage, directory, now, max_age):
    if directory is None:
        raise Pending(f"missing {ORACLE} capture")
    roles = {}
    pending = None
    lengths = None
    for role in ("golden", "baseline", "candidate"):
        try:
            data = capture(directory, stage, role, now)
        except Pending as exc:
            pending = pending or str(exc)
            continue
        counts = {
            key: len(value["checks"] if role == "golden" else value)
            for key, value in data["fixtures"].items()
        }
        if lengths is not None and counts != lengths:
            raise ValueError(f"check count mismatch in {role}")
        lengths = counts
        if now - data["captured_at"] > max_age:
            pending = pending or f"stale {role} capture"
        roles[role] = data
    if pending:
        raise Pending(pending)
    return roles["golden"], roles["baseline"], roles["candidate"]


def over_limit(errors, checks):
    return errors * 100 > MAX_DIFF_PERCENT * checks


def meets_fidelity(errors, sizes, critical):
    return (
        not over_limit(sum(errors.values()), sum(sizes.values()))
        and not over_limit(errors["LayoutPagination"], sizes["LayoutPagination"])
        and all(count < sizes[key] for key, count in errors.items())
        and not any(errors[key] for key in critical)
    )


def graduation_status(candidate, critical, hits, total):
    if hits is not None and hits * 100 >= UPSTREAM_LIMIT_PERCENT * total:
        return "Fail", "current upstream hit rate is at least 5%"
    prior = candidate.get("previous_month")
    if not prior or not prior["verified"]:
        return "Pending", "missing verified previous month"
    previous = candidate["captured_at"].date().replace(day=1) - timedelta(days=1)
    if prior["month"] != previous.isoformat()[:7]:
        return "Pending", "months are not consecutive"
    if prior["engine_commit_sha"] != candidate["engine_commit_sha"]:
        return "Pending", "candidate revision changed"
    prior_total = sum(prior["checks"].values())
    if prior["upstream_hits"] * 100 >= UPSTREAM_LIMIT_PERCENT * prior_total:
        return "Fail", "previous upstream hit rate is at least 5%"
    if not meets_fidelity(prior["mismatches"], prior["checks"], critical):
        return "Fail", "previous month failed fidelity"
    if hits is None:
        return "Pending", "missing verified current upstream hits"
    return "Pass", None


def scores(total, mismatches, hits, eligible):
    # Ratios are for display only. All decisions use the exact counts.
    return {
        "strict_ratio": (total - mismatches) / total,
        "upstream_hit_rate": None if hits is None else hits / total,
        "graduation_eligible": eligible,
    }


def measure(stage, golden, baseline, candidate, *, require_graduation=False):
    references = golden["fixtures"]
    diffs = {}
    critical = {k for k, ref in references.items() if ref["critical"] or k in CRITICAL}
    regressions = 0
    errors = {}
    sizes = {}
    for dimension in stage.dimensions:
        ref = references[dimension]
        expected = ref["checks"]
        before = baseline["fixtures"][dimension]
        after = candidate["fixtures"][dimension]
        old = sum(a != b for a, b in zip(before, expected))
        new = sum(a != b for a, b in zip(after, expected))
        regressions += new > old
        errors[dimension] = new
        sizes[dimension] = len(expected)
        diffs[dimension] = {"baseline": old, "candidate": new, "checks": len(expected)}

    total = sum(sizes.values())
    mismatches = sum(errors.values())
    hits = (
        candidate["upstream_hits"] if candidate.get("upstream_hits_verified") else None
    )
    failed = regressions > 0 or not meets_fidelity(errors, sizes, critical)
    if failed:
        status, reason = "Fail", "current comparison failed"
    else:
        status, reason = graduation_status(candidate, critical, hits, total)
    layout = diffs["LayoutPagination"]
    base = baseline["engine_commit_sha"]
    head = candidate["engine_commit_sha"]
    decision = "KeepCurrent" if base == head else "PromoteCandidate"
    report = {
        "status": "Fail" if failed else "Pass",
        "decision": "RollbackToBaseline" if failed else decision,
        "ltsc_build_id": golden["ltsc_build_id"],
        "baseline": base,
        "candidate": head,
        **scores(total, mismatches, hits, status == "Pass"),
        "metrics": {
            "critical_failures": sum(errors[key] > 0 for key in critical),
            "regressed_fixtures": regressions,
            "untested_fixtures": 0,
            "total_checks": total,
            "total_mismatches": mismatches,
            "upstream_hits": hits,
        },
        "layout_over_limit": over_limit(layout["candidate"], layout["checks"]),
        "diffs": diffs,
    }
    if require_graduation:
        report["status"] = status
        report["captured_at"] = candidate["captured_at"].isoformat()
        if reason:
            report["reason"] = reason
            if not failed:
                report["decision"] = "ContinueQualification"
    return report


def qualify(
    stages,
    fixtures,
    captures,
    max_age_hours=DEFAULT_AGE_HOURS,
    *,
    require_graduation=False,
):
    if not stages or tuple(stages) != GRADIENT[: len(stages)]:
        raise ValueError("expected a nonempty prefix of " + " -> ".join(GRADIENT))
    if type(max_age_hours) is not int or not 1 <= max_age_hours <= MAX_AGE_HOURS:
        raise ValueError(f"--max-age-hours must be between 1 and {MAX_AGE_HOURS}")
    now = datetime.now(timezone.utc)
    max_age = timedelta(hours=max_age_hours)
    fixtures = local_directory(fixtures)
    if captures is not None:
        captures = local_directory(captures)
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
            **UNKNOWN_SCORES,
        }
        # Inspect even blocked successors. Corrupt evidence outranks Pending,
        # but only a passing predecessor permits a comparison.
        try:
            inputs = observations(stage, captures, now, max_age)
            if status == "Pass":
                result = measure(stage, *inputs, require_graduation=require_graduation)
                report.update(result)
        except Pending as exc:
            report["reason"] = str(exc)
        except (ValueError, OSError) as exc:
            report.update(status="Fail", reason=failure_reason(exc))
        if report["status"] == "Fail":
            status = "Fail"
        elif status != "Pass":
            report["reason"] = "predecessor did not pass"
        else:
            status = report["status"]
        reports.append(report)

    summary = UNKNOWN_SCORES
    metrics = [report["metrics"] for report in reports]
    if all(metrics):
        hits = [m["upstream_hits"] for m in metrics]
        summary = scores(
            sum(m["total_checks"] for m in metrics),
            sum(m["total_mismatches"] for m in metrics),
            None if None in hits else sum(hits),
            all(report["graduation_eligible"] for report in reports),
        )
    return {"status": status, "oracle": ORACLE, "stages": reports, **summary}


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
        root = Path(tmp).resolve()
        now = datetime.now(timezone.utc)

        def run(expected, stages=GRADIENT, *options):
            argv = [
                sys.executable,
                "-I",
                "-B",
                "-S",
                str(Path(__file__).resolve()),
                "--fixtures",
                str(root),
                "--captures",
                str(root),
                "--stages",
                *stages,
                *options,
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
            if expected != "Pass" and report["graduation_eligible"] is not False:
                raise AssertionError("incomplete or failed run allowed graduation")
            return report

        def load(stage, role):
            return json.loads((root / f"{stage.engine}.{role}.json").read_bytes())

        def save(stage, role, data):
            path = root / f"{stage.engine}.{role}.json"
            path.write_bytes(json.dumps(data).encode("utf-8"))

        def seed(stage, dimension=None, count=1, old=0, new=0):
            values = {key: ["ok"] for key in stage.dimensions}
            if dimension:
                values[dimension] = ["ok"] * count
            golden = {
                "oracle": ORACLE,
                "ltsc_build_id": "16.0.17932.20114",
                "captured_at": now.isoformat(),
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
                        "captured_at": now.isoformat(),
                        "fixture_sha256": stage.sha256,
                        "fixtures": values,
                    },
                )

        word, deck, grid = STAGES
        for stage in STAGES:
            data = read_bounded(CORPUS / stage.filename, MAX_FIXTURE_BYTES)
            (root / stage.filename).write_bytes(data)
            seed(stage)

        initial = run("Pass")
        if (
            initial["strict_ratio"] != 1
            or initial["upstream_hit_rate"] is not None
            or initial["graduation_eligible"] is not False
        ):
            raise AssertionError("missing graduation evidence")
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

        for hours in (0, MAX_AGE_HOURS + 1):
            run("Fail", GRADIENT, "--max-age-hours", str(hours))
        for option in ("--fixtures", "--captures"):
            for path in ("//?/UNC/example/share", r"\\example\share"):
                reason = run("Fail", GRADIENT, option, path)["reason"]
                if "local directory" not in reason:
                    raise AssertionError("UNC path not rejected before file access")
        if os.name == "posix":
            link = root / "linked"
            link.symlink_to(root, target_is_directory=True)
            for option in ("--fixtures", "--captures"):
                run("Fail", GRADIENT, option, str(link))
            link.unlink()
            target = root / "wordcraft.candidate.json"
            target.rename(root / "original")
            target.symlink_to(root / "original")
            run("Fail")
            target.unlink()
            (root / "original").rename(target)

        golden = load(word, "golden")
        for build in ("synthetic", "16.0.1.2\n", "16.0.1.\x002", "16.0.1"):
            save(word, "golden", {**golden, "ltsc_build_id": build})
            run("Fail")
        for role, key in (
            ("golden", "dual_mode"),
            ("baseline", "error"),
            ("candidate", "skipped"),
        ):
            seed(word)
            save(word, role, {**load(word, role), key: False})
            run("Fail")
        seed(word)
        golden["fixtures"]["FontMetrics"]["skipped"] = False
        save(word, "golden", golden)
        run("Fail")
        seed(word)
        candidate = load(word, "candidate")
        missing_time = candidate.copy()
        del missing_time["captured_at"]
        save(word, "candidate", missing_time)
        run("Fail")
        for number in (float("nan"), float("inf"), -float("inf")):
            save(word, "candidate", {**candidate, "upstream_hits": number})
            if "invalid JSON" not in run("Fail")["stages"][0]["reason"]:
                raise AssertionError("non-finite JSON")
        for stamp in (
            now.replace(tzinfo=None).isoformat(),
            "2026-02-30T00:00:00Z",
            "2026-01-01T00:00:00+01:00",
            (now + timedelta(hours=1)).isoformat(),
        ):
            save(word, "candidate", {**candidate, "captured_at": stamp})
            run("Fail")
        stale = (now - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
        save(word, "candidate", {**candidate, "captured_at": stale})
        run("Pass")
        run("Pending", GRADIENT, "--max-age-hours", "1")
        baseline = load(word, "baseline")
        save(word, "baseline", {**baseline, "captured_at": stale})
        candidate["fixtures"]["FontMetrics"] = ["ok\x7f"]
        save(word, "candidate", candidate)
        run("Fail", GRADIENT, "--max-age-hours", "1")
        seed(word)

        (root / "deckcraft.golden.json").unlink()
        reports = run("Pending")["stages"]
        if [r["status"] for r in reports] != ["Pass", "Pending", "Pending"]:
            raise AssertionError("missing LTSC must block successors")
        grid_candidate = load(grid, "candidate")
        save(grid, "candidate", {**grid_candidate, "skipped": True})
        if run("Fail")["stages"][2]["status"] != "Fail":
            raise AssertionError("pending predecessor masked corrupt successor")
        save(grid, "candidate", grid_candidate)
        candidate = load(deck, "candidate")
        save(deck, "candidate", {**candidate, "fixture_sha256": "0" * 64})
        if run("Fail")["stages"][1]["status"] != "Fail":
            raise AssertionError("missing golden masked tampered candidate")
        save(deck, "candidate", candidate)
        save(deck, "golden", {"available": False})
        run("Pending")
        save(deck, "golden", {"available": False, "error": True})
        run("Fail")
        seed(deck, "SlideTransitions", count=100, new=1)
        reports = run("Fail")["stages"]
        if reports[2]["decision"] != "BlockedIncomplete":
            raise AssertionError("regression did not block GridSet")
        seed(deck)

        seed(word, "LayoutPagination", count=50, old=1, new=1)
        run("Pass")
        seed(word, "LayoutPagination", count=49, old=1, new=1)
        if not run("Fail")["stages"][0]["layout_over_limit"]:
            raise AssertionError("layout threshold")

        # A large clean layout cannot hide a completely broken dimension.
        seed(word, "LayoutPagination", count=100)
        for role in ("baseline", "candidate"):
            data = load(word, role)
            data["fixtures"]["TrackChanges"] = ["diff"]
            save(word, role, data)
        if run("Fail")["stages"][0]["strict_ratio"] <= 0.98:
            raise AssertionError("zero-score dimension guard was not isolated")

        # There are three other single-check dimensions. 2/99 fails, 2/100 passes.
        seed(word, "FontMetrics", count=96, old=2, new=2)
        run("Fail")
        seed(word, "FontMetrics", count=97, old=2, new=2)
        previous = now.date().replace(day=1) - timedelta(days=1)
        candidate = load(word, "candidate")
        prior = {
            "verified": True,
            "month": previous.isoformat()[:7],
            "fixture_sha256": word.sha256,
            "engine_commit_sha": "b" * 40,
            "upstream_hits": 4,
            "checks": {k: len(v) for k, v in candidate["fixtures"].items()},
            "mismatches": dict.fromkeys(word.dimensions, 0),
        }
        candidate.update(upstream_hits=4, upstream_hits_verified=True)

        def graduation(eligible, **changes):
            save(word, "candidate", {**candidate, **changes})
            report = run("Pass", ["wordcraft"])
            for scores in (report, report["stages"][0]):
                if (
                    scores["graduation_eligible"] is not eligible
                    or scores["strict_ratio"] != 0.98
                ):
                    raise AssertionError(scores)
            return report["upstream_hit_rate"]

        graduation(False)
        candidate["previous_month"] = prior
        if graduation(True) != 0.04 or graduation(False, upstream_hits=5) != 0.05:
            raise AssertionError("upstream threshold")
        if graduation(False, upstream_hits_verified=False) is not None:
            raise AssertionError("unverified hit rate")
        for change in (
            {"verified": False},
            {"month": now.isoformat()[:7]},
            {"engine_commit_sha": "a" * 40},
            {"upstream_hits": 5},
            {"checks": {**prior["checks"], "FontMetrics": 77}},
            {"mismatches": {**prior["mismatches"], "FontMetrics": 3}},
        ):
            graduation(False, previous_month={**prior, **change})
        for bad in (True, -1, 1.5, 101):
            save(word, "candidate", {**candidate, "upstream_hits": bad})
            run("Fail")
        save(word, "candidate", {**candidate, "previous_month": {"verified": True}})
        run("Fail")
        seed(word)
        for dimension in ("FormulaValues", "RoundTripXmlLossless"):
            seed(grid, dimension, count=100, old=1, new=1)
            if run("Fail")["stages"][2]["metrics"]["critical_failures"] != 1:
                raise AssertionError(dimension)
        seed(grid)
        (root / grid.filename).write_bytes(b"tampered")
        if "SHA-256" not in run("Fail")["reason"]:
            raise AssertionError("fixture digest")


def parse_args(description):
    parser = argparse.ArgumentParser(
        description=description,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--stages", nargs="*", default=GRADIENT, help="ordered prefix")
    parser.add_argument("--fixtures", default=CORPUS, help="pinned input directory")
    parser.add_argument("--captures", help="local evidence directory")
    parser.add_argument(
        "--max-age-hours",
        type=int,
        default=DEFAULT_AGE_HOURS,
        help=f"maximum capture age in hours (1-{MAX_AGE_HOURS}, default %(default)s)",
    )
    args = parser.parse_args()
    if args.self_test and len(sys.argv) != 2:
        parser.error("--self-test must be used alone")
    return args


def main():
    args = parse_args(__doc__)
    if args.self_test:
        self_test()
        print("Office-Grad self-test passed (synthetic captures)")
        return 0
    try:
        report = qualify(args.stages, args.fixtures, args.captures, args.max_age_hours)
    except (OSError, ValueError) as exc:
        report = {"status": "Fail", "reason": failure_reason(exc), **UNKNOWN_SCORES}
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return EXIT[report["status"]]


if __name__ == "__main__":
    sys.exit(main())

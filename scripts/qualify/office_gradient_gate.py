#!/usr/bin/env python3
"""Check ARCH-048 graduation against Office 2024 LTSC offline (#1535).

Use --captures DIR with the golden, baseline and candidate JSON files defined
in office_grad_runner.py. The default gradient is wordcraft -> deckcraft ->
gridcraft. Use --stages for a nonempty prefix. Each stage needs verified
counts for the UTC capture month and the preceding month on the same revision
and fixture. Both months must meet Strict >= 98% and upstream hits < 5%.

Exit 0 for eligible, 1 for invalid evidence or a failed gate, 2 for pending
evidence or CLI misuse. No engines are launched or enabled. Run --self-test
alone for synthetic checks. They provide no Office qualification evidence.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

if __package__:
    from . import office_grad_runner as runner
else:
    # Isolated Python (-I) omits the script directory from module lookup.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import office_grad_runner as runner


def gate(
    captures,
    stages=runner.GRADIENT,
    fixtures=runner.CORPUS,
    max_age_hours=runner.DEFAULT_AGE_HOURS,
):
    """Apply graduation before allowing each successor to be compared."""
    try:
        report = runner.qualify(
            stages,
            fixtures,
            captures,
            max_age_hours,
            require_graduation=True,
        )
    except (OSError, ValueError) as exc:
        report = {
            "status": "Fail",
            "oracle": runner.ORACLE,
            "reason": runner.failure_reason(exc),
            "stages": [],
            **runner.UNKNOWN_SCORES,
        }
    report["evaluated_at"] = datetime.now(timezone.utc).isoformat()
    return report


def self_test():
    """Exercise real capture parsing across the December to January boundary."""
    runner.check_stage_a_contract()
    now = datetime(2025, 1, 1, 12, tzinfo=timezone.utc)
    clock_patch = patch.object(runner, "datetime", wraps=datetime)
    with TemporaryDirectory(prefix="office-gate-") as tmp, clock_patch as clock:
        clock.now.return_value = now
        root = Path(tmp).resolve()

        def check(expected, stages=runner.GRADIENT):
            report = gate(root, stages)
            if (
                report["status"] != expected
                or report["graduation_eligible"] is not (expected == "Pass")
            ):
                raise AssertionError(f"expected {expected}, got {report['status']}")
            return report["stages"]

        def save(path, data):
            path.write_bytes(json.dumps(data).encode("utf-8"))

        check("Pending")
        for stage in runner.STAGES:
            common = {
                "fixture_sha256": stage.sha256,
                "captured_at": "2025-01-01T11:00:00Z",
            }
            counts = dict.fromkeys(stage.dimensions, 1)
            counts["FontMetrics"] += 100 - sum(counts.values())
            values = {key: ["ok"] * size for key, size in counts.items()}
            golden = {
                **common,
                "oracle": runner.ORACLE,
                "ltsc_build_id": "16.0.17932.20114",
                "fixtures": {
                    key: {"checks": checks, "critical": False}
                    for key, checks in values.items()
                },
            }
            save(root / f"{stage.engine}.golden.json", golden)
            values["FontMetrics"][:2] = ["diff"] * 2
            baseline = {**common, "fixtures": values, "engine_commit_sha": "a" * 40}
            save(root / f"{stage.engine}.baseline.json", baseline)
            candidate = {
                **baseline,
                "engine_commit_sha": "b" * 40,
                "upstream_hits": 4,
                "upstream_hits_verified": True,
                "previous_month": {
                    "month": "2024-12",
                    "verified": True,
                    "engine_commit_sha": "b" * 40,
                    "fixture_sha256": stage.sha256,
                    "checks": counts,
                    "mismatches": {**dict.fromkeys(counts, 0), "FontMetrics": 2},
                    "upstream_hits": 4,
                },
            }
            save(root / f"{stage.engine}.candidate.json", candidate)

        reports = check("Pass")
        if [r["engine"] for r in reports] != ["wordcraft", "deckcraft", "gridcraft"]:
            raise AssertionError("unexpected gradient")
        for stage_report in reports:
            if (
                stage_report["strict_ratio"] != 0.98
                or stage_report["upstream_hit_rate"] != 0.04
            ):
                raise AssertionError("incorrect boundary scores")
            if stage_report["captured_at"] != "2025-01-01T11:00:00+00:00":
                raise AssertionError("expected UTC candidate timestamp")
        check("Pass", ["wordcraft"])
        check("Fail", ["wordcraft", "gridcraft"])
        check("Fail", ["deckcraft"])
        check("Fail", [])

        path = root / "deckcraft.candidate.json"
        valid = json.loads(path.read_bytes())
        prior = valid["previous_month"]
        # Isolate the current Strict cutoff with no regression from baseline.
        baseline_path = root / "deckcraft.baseline.json"
        baseline = json.loads(baseline_path.read_bytes())
        worse = json.loads(path.read_bytes())
        worse["fixtures"]["FontMetrics"][2] = "diff"
        save(baseline_path, {**baseline, "fixtures": worse["fixtures"]})
        save(path, worse)
        if check("Fail")[1]["strict_ratio"] != 0.97:
            raise AssertionError("current Strict cutoff")
        save(baseline_path, baseline)

        for change, expected in (
            ({"upstream_hits": 5}, "Fail"),
            ({"upstream_hits_verified": False}, "Pending"),
            ({"captured_at": "2025-01-01T11:00:00"}, "Fail"),
            ({"captured_at": "2025-01-01T11:00:00+01:00"}, "Fail"),
            ({"captured_at": "2025-01-01T13:00:00Z"}, "Fail"),
            ({"captured_at": "2024-12-30T11:00:00Z"}, "Pending"),
            ({"graduation_eligible": True}, "Fail"),
            ({"upstream_hits": True}, "Fail"),
            ({"upstream_hits": 0.5}, "Fail"),
            ({"upstream_hits": float("nan")}, "Fail"),
        ):
            save(path, {**valid, **change})
            first, second, last = check(expected)
            if (
                first["status"] != "Pass"
                or second["status"] != expected
                or last["metrics"] is not None
                or last["graduation_eligible"]
            ):
                raise AssertionError("stage ordering")

        for change, expected in (
            ({"month": "2024-11"}, "Pending"),
            ({"month": "2025-01"}, "Pending"),
            ({"verified": False}, "Pending"),
            ({"engine_commit_sha": "c" * 40}, "Pending"),
            ({"fixture_sha256": "0" * 64}, "Fail"),
            ({"upstream_hits": 5}, "Fail"),
            ({"mismatches": {**prior["mismatches"], "FontMetrics": 3}}, "Fail"),
            ({"strict_ratio": 1}, "Fail"),
        ):
            save(path, {**valid, "previous_month": {**prior, **change}})
            check(expected)

        save(path, {k: v for k, v in valid.items() if k != "previous_month"})
        check("Pending")
        grid = root / "gridcraft.candidate.json"
        grid.write_bytes(b'{"available":true,"available":false}')
        if check("Fail")[-1]["status"] != "Fail":
            raise AssertionError("blocked stage hid duplicate JSON key")


def main():
    args = runner.parse_args(__doc__)
    if args.self_test:
        self_test()
        print("Office gradient self-test passed (synthetic data only)")
        return 0
    report = gate(args.captures, args.stages, args.fixtures, args.max_age_hours)
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return runner.EXIT[report["status"]]


if __name__ == "__main__":
    sys.exit(main())

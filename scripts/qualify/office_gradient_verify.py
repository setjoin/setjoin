#!/usr/bin/env python3
"""Verify the single-mode MS Compatibility gradient against Office 2024 LTSC (#1535).

Use --captures DIR with the golden, baseline and candidate files described in
office_grad_runner.py. By default verify wordcraft -> deckcraft -> gridcraft.
An explicit --stages list must be a nonempty prefix. Each stage must qualify
for two consecutive months before its successor can be compared.

Exit 0 for Pass, 1 for Fail, 2 for Pending or invalid usage. Reports retain
capture timestamps but omit the evaluation clock. No engines are activated.
Run --self-test alone for synthetic checks that confer no qualification.
"""

import argparse
import json
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn

if __package__:
    from . import office_grad_runner as runner
else:
    # Isolated Python (-I) omits the script directory from module lookup.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import office_grad_runner as runner


class Parser(argparse.ArgumentParser):
    """Keep usage errors machine-readable without echoing local arguments."""

    def error(self, message: str) -> NoReturn:
        """Reject malformed options without exposing the supplied values."""
        print(json.dumps({"reason": "invalid arguments", "status": "Fail"}))
        self.exit(2)


def verify(args: argparse.Namespace) -> dict[str, Any]:
    """Require verified graduation evidence even for the last selected stage."""
    try:
        return runner.qualify(
            args.stages,
            args.fixtures,
            args.captures,
            args.max_age_hours,
            require_graduation=True,
        )
    except (ValueError, OSError) as exc:
        return {
            "status": "Fail",
            "oracle": runner.ORACLE,
            "reason": runner.failure_reason(exc),
            "stages": [],
            **runner.UNKNOWN_SCORES,
        }


def seed(root: Path, now: datetime) -> None:
    """Write independent captures with exactly 100 checks per engine."""
    previous = now.date().replace(day=1) - timedelta(days=1)
    for stage in runner.STAGES:
        document = runner.read_bounded(
            runner.CORPUS / stage.filename, runner.MAX_FIXTURE_BYTES
        )
        (root / stage.filename).write_bytes(document)
        counts = dict.fromkeys(stage.dimensions, 2)
        counts["LayoutPagination"] = 50
        counts["FontMetrics"] += 100 - sum(counts.values())
        values = {key: ["ok"] * size for key, size in counts.items()}
        common = {"fixture_sha256": stage.sha256, "captured_at": now.isoformat()}
        golden = {
            **common,
            "oracle": "Office 2024 LTSC",
            "ltsc_build_id": "16.0.17932.20114",
            "fixtures": {
                key: {"critical": False, "checks": checks}
                for key, checks in values.items()
            },
        }
        baseline = {**common, "engine_commit_sha": "a" * 40, "fixtures": values}
        candidate = {
            **baseline,
            "engine_commit_sha": "b" * 40,
            "upstream_hits": 4,
            "upstream_hits_verified": True,
            "previous_month": {
                "month": previous.isoformat()[:7],
                "engine_commit_sha": "b" * 40,
                "fixture_sha256": stage.sha256,
                "verified": True,
                "checks": counts,
                "mismatches": dict.fromkeys(counts, 0),
                "upstream_hits": 4,
            },
        }
        for role, data in (
            ("golden", golden),
            ("baseline", baseline),
            ("candidate", candidate),
        ):
            path = root / f"{stage.engine}.{role}.json"
            path.write_bytes(json.dumps(data).encode())


def self_test() -> None:
    """Check CLI exits and decisions with isolated, reversible fixture changes."""
    with tempfile.TemporaryDirectory(prefix="office-verify-") as tmp:
        root = Path(tmp).resolve()
        now = datetime.now(UTC)
        seed(root, now)

        def check(expected: str, *options: str) -> dict[str, Any]:
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-S",
                    str(Path(__file__).resolve()),
                    "--captures",
                    str(root),
                    "--fixtures",
                    str(root),
                    *options,
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=15,
            )
            report = json.loads(result.stdout)
            if (
                result.returncode != {"Pass": 0, "Fail": 1, "Pending": 2}[expected]
                or report["status"] != expected
                or report["graduation_eligible"] is not (expected == "Pass")
            ):
                raise AssertionError(f"unexpected verdict for {expected} case")
            return report

        def probe(
            path: Path, replacement: bytes | None, expected: str = "Fail"
        ) -> dict[str, Any]:
            original = path.read_bytes()
            if replacement is None:
                path.unlink()
            else:
                path.write_bytes(replacement)
            try:
                return check(expected)
            finally:
                path.write_bytes(original)

        clean = check("Pass")
        engines = [stage["engine"] for stage in clean["stages"]]
        if engines != ["wordcraft", "deckcraft", "gridcraft"]:
            raise AssertionError("unexpected engine order")
        check("Pass", "--stages", "wordcraft")
        check("Pass", "--stages", "wordcraft", "deckcraft")
        for invalid in (
            [],
            ["deckcraft"],
            ["wordcraft", "wordcraft"],
            ["wordcraft", "gridcraft"],
            engines[::-1],
        ):
            check("Fail", "--stages", *invalid)

        word = root / "wordcraft.candidate.json"
        deck = root / "deckcraft.candidate.json"
        grid = root / "gridcraft.candidate.json"
        probe(root / runner.STAGES[0].filename, b"changed")
        probe(root / "wordcraft.golden.json", None, "Pending")
        probe(grid, b'{"available":true,"available":false}')
        data = json.loads(word.read_bytes())
        prior = data["previous_month"]
        missing = {k: v for k, v in data.items() if k != "previous_month"}
        probe(word, json.dumps(missing).encode(), "Pending")
        for key, value, expected in (
            ("dual_mode", True, "Fail"),
            ("fixture_sha256", "0" * 64, "Fail"),
            ("engine_commit_sha", "0" * 40, "Fail"),
            ("fixtures", {}, "Fail"),
            ("upstream_hits", True, "Fail"),
            ("upstream_hits", 5, "Fail"),
            ("upstream_hits_verified", False, "Pending"),
            ("captured_at", (now - timedelta(days=2)).isoformat(), "Pending"),
            ("captured_at", (now + timedelta(days=1)).isoformat(), "Fail"),
        ):
            probe(word, json.dumps({**data, key: value}).encode(), expected)
        for key, value, expected in (
            ("verified", False, "Pending"),
            ("month", now.isoformat()[:7], "Pending"),
            ("engine_commit_sha", "c" * 40, "Pending"),
            ("upstream_hits", 5, "Fail"),
            ("mismatches", {**prior["mismatches"], "FontMetrics": 3}, "Fail"),
        ):
            changed = {**data, "previous_month": {**prior, key: value}}
            probe(word, json.dumps(changed).encode(), expected)

        regression = json.loads(deck.read_bytes())
        regression["fixtures"]["SlideTransitions"][0] = "changed"
        stages = probe(deck, json.dumps(regression).encode())["stages"]
        if [stage["decision"] for stage in stages] != [
            "PromoteCandidate",
            "RollbackToBaseline",
            "BlockedIncomplete",
        ]:
            raise AssertionError("regression did not block the next stage")

        # Give both revisions identical errors to isolate fidelity from regression.
        base = root / "gridcraft.baseline.json"
        for dimension, errors, expected in (
            ("FontMetrics", 2, "Pass"),
            ("FontMetrics", 3, "Fail"),
            ("LayoutPagination", 1, "Pass"),
            ("LayoutPagination", 2, "Fail"),
            ("FormulaValues", 1, "Fail"),
            ("RoundTripXmlLossless", 1, "Fail"),
        ):
            candidate = json.loads(grid.read_bytes())
            candidate["fixtures"][dimension][:errors] = ["changed"] * errors
            baseline = json.loads(base.read_bytes())
            baseline["fixtures"] = candidate["fixtures"]
            base.write_bytes(json.dumps(baseline).encode())
            probe(grid, json.dumps(candidate).encode(), expected)
        seed(root, now)
        if check("Pass") != clean:
            raise AssertionError("non-deterministic report")


def main() -> int:
    """Print one stable JSON result and return its process status."""
    parser = Parser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--captures", help="local evidence directory")
    parser.add_argument("--fixtures", default=runner.CORPUS, help="pinned inputs")
    parser.add_argument("--stages", nargs="*", default=runner.GRADIENT)
    parser.add_argument("--max-age-hours", type=int, default=runner.DEFAULT_AGE_HOURS)
    args = parser.parse_args()
    if args.self_test:
        if len(sys.argv) != 2:
            parser.error("--self-test must be used alone")
        try:
            self_test()
        except (
            AssertionError,
            KeyError,
            OSError,
            TypeError,
            ValueError,
            subprocess.SubprocessError,
        ):
            print(json.dumps({"self_test": "Fail"}))
            return 1
        print(json.dumps({"self_test": "Pass"}))
        return 0
    report = verify(args)
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return runner.EXIT[report["status"]]


if __name__ == "__main__":
    sys.exit(main())

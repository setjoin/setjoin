#!/usr/bin/env python3
"""Exercise the actual planner, verifier, completion and aggregate CLIs."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

CI = Path(__file__).parent
RUN_ID = "a91c6624-c201-4128-b978-b0fe5cde11fb"
AUTH = "setjoin-auth"
HOST = "setjoind::suite_misc"


def junit(tests, run_id=RUN_ID):
    """The lane profile stores libtest's captured stdout for every passing test."""
    totals = {"skipped": "0", "errors": "0", "failures": "0"}
    root = ET.Element(
        "testsuites", name="nextest-run", tests=str(len(tests)), uuid=run_id, **totals
    )
    for binary in sorted({b for b, _ in tests}):
        names = [name for b, name in tests if b == binary]
        suite = ET.SubElement(
            root, "testsuite", name=binary, tests=str(len(names)), **totals
        )
        for name in names:
            case = ET.SubElement(suite, "testcase", name=name, classname=binary)
            ET.SubElement(case, "system-out").text = (
                f"\nrunning 1 test\ntest {name} ... ok\n\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 0.01s\n\n"
            )
            ET.SubElement(case, "system-err")
    return root


def build_list(tests):
    suites = {}
    for binary, name in tests:
        suite = suites.setdefault(
            binary,
            {
                "status": "listed",
                "binary-id": binary,
                "binary-path": f"/target/{binary}",
                "testcases": {},
            },
        )
        suite["testcases"][name] = {
            "kind": "test",
            "ignored": False,
            "filter-match": {"status": "matches"},
        }
    return {"test-count": len(tests), "rust-suites": suites}


class Lane(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = dict(
            os.environ,
            GITHUB_RUN_ID="719",
            GITHUB_RUN_ATTEMPT="3",
            LANE_SOURCE_SHA="a" * 40,
        )
        self.path = self.root / "lane-list.json"
        self.tests = [
            (AUTH, "nested::success"),
            (HOST, "nested::success"),
            (AUTH, "deny"),
            (HOST, "rollback"),
        ]
        self.path.write_text(json.dumps(build_list(self.tests)))
        self.report = self.root / "junit.xml"
        self.log = self.root / "lane.log"
        self.log.write_text(f" Nextest run ID {RUN_ID} with nextest profile: lane\n")

    def cli(self, script, *args, error=None):
        result = subprocess.run(
            [sys.executable, CI / script, *args],
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )
        if error is None:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)

    def verify(self, *args, error=None):
        self.cli(
            "lane_evidence.py",
            "--list",
            self.path,
            "--log",
            self.log,
            "--junit",
            self.report,
            *args,
            error=error,
        )

    def test_actual_passing_multiset_must_equal_planned_full_names(self):
        ET.ElementTree(junit(self.tests[::-1])).write(self.report)
        self.verify()
        for tests, why in (
            (self.tests[1:], "missing"),
            (self.tests + [(AUTH, "foreign")], "unexpected"),
            (self.tests + [self.tests[0]], "duplicate"),
            (self.tests[1:] + [self.tests[1]], "duplicate"),
            ([], "empty"),
        ):
            with self.subTest(tests=tests):
                ET.ElementTree(junit(tests)).write(self.report)
                self.verify(error=why)

    def test_status_counts_and_libtest_output_must_prove_one_real_success(self):
        for tag in (
            "failure",
            "error",
            "skipped",
            "ignored",
            "flakyFailure",
            "flakyError",
            "rerunFailure",
            "rerunError",
            "retry",
        ):
            with self.subTest(tag=tag):
                root = junit(self.tests)
                ET.SubElement(root.find(".//testcase"), tag)
                ET.ElementTree(root).write(self.report)
                self.verify(error=tag)
        for path, key, value, why in (
            (".", "tests", "7", "tests"),
            ("testsuite", "tests", "0", "tests"),
            (".", "skipped", "1", "skipped"),
            ("testsuite", "failures", "1", "failures"),
            ("testsuite", "errors", "1", "errors"),
            ("testsuite/testcase", "classname", HOST, "classname"),
            ("testsuite/testcase", "status", "flaky", "status"),
            ("testsuite/testcase", "retries", "1", "retries"),
        ):
            with self.subTest(path=path, key=key):
                root = junit(self.tests)
                root.find(path).set(key, value)
                ET.ElementTree(root).write(self.report)
                self.verify(error=why)
        for bad in (
            "",
            "1 passed",
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured;",
            "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured;",
        ):
            with self.subTest(stdout=bad):
                root = junit(self.tests)
                root.find(".//system-out").text = bad
                ET.ElementTree(root).write(self.report)
                self.verify(error="libtest")
        root = junit(self.tests)
        root.find(".//system-out").text *= 2
        ET.ElementTree(root).write(self.report)
        self.verify(error="libtest")
        root = junit(self.tests)
        ET.SubElement(root, "testcase", name="hidden")
        ET.ElementTree(root).write(self.report)
        self.verify(error="testcase")

    def test_missing_stale_or_ambiguous_xml_and_skip_markers_fail_closed(self):
        self.verify(error="one fresh")
        self.report.write_text("")
        self.verify(error="empty")
        self.report.write_text("<testsuites>")
        self.verify(error="invalid XML")
        ET.ElementTree(junit(self.tests)).write(self.report)
        other = self.root / "second.xml"
        other.write_bytes(self.report.read_bytes())
        self.verify("--junit", other, error="one fresh")
        self.verify("--junit", self.report)
        self.log.write_text(
            " Nextest run ID 67624ce3-5bad-4194-bafa-713b32a6b2ee with nextest profile: lane\n"
        )
        self.verify(error="run ID")
        self.log.write_text("")
        self.verify(error="empty")
        ok = f" Nextest run ID {RUN_ID} with nextest profile: lane\n"
        marker = "SETJOIN-PG-DB-SKIP (reason=no-db)"
        self.log.write_text(ok + marker)
        self.verify(error="skip marker")
        self.log.write_text(ok)
        for channel in ("system-out", "system-err"):
            root = junit(self.tests)
            node = root.find(".//" + channel)
            node.text = marker + "\n" + (node.text or "")
            ET.ElementTree(root).write(self.report)
            self.verify(error="skip marker")

    def test_pr_filters_allow_only_the_unassigned_complement(self):
        doc = build_list(self.tests)
        auth = doc["rust-suites"][AUTH]
        auth.update(status="skipped", testcases={})
        doc["test-count"] = 2
        host = doc["rust-suites"][HOST]["testcases"]
        host["rollback"].update(ignored=True)
        host["rollback"]["filter-match"] = {
            "status": "mismatch",
            "reason": "expression",
        }
        self.path.write_text(json.dumps(doc))
        ET.ElementTree(junit([self.tests[1]])).write(self.report)
        self.verify("--filtered")
        self.verify(error="suite status")
        host["rollback"]["filter-match"] = {"status": "matches"}
        self.path.write_text(json.dumps(doc))
        self.verify("--filtered", error="ignored")
        host["rollback"].update(ignored=False)
        host["rollback"]["filter-match"] = {"status": "mismatch", "reason": "ignored"}
        self.path.write_text(json.dumps(doc))
        self.verify("--filtered", error="filter-match")
        for case in host.values():
            case["filter-match"] = {"status": "mismatch", "reason": "expression"}
        self.path.write_text(json.dumps(doc))
        self.verify("--filtered", error="zero runnable")

    def test_archive_uses_the_build_plan_independently_of_filter_and_xml(self):
        self.cli(
            "lane-shard-plan.py",
            "--lane-list",
            self.path,
            "--shard",
            "1/2",
            "--out-dir",
            self.root,
        )
        config = self.root / "shard-filter.toml"
        args = ["--shard", "1/2", "--filter", config]
        # SHA-256 order prefixes 1c9ed, 387f1, 876dd, c4992.
        ET.ElementTree(junit([self.tests[1], self.tests[2]])).write(self.report)
        self.verify(*args)
        ET.ElementTree(junit([self.tests[0], self.tests[3]])).write(self.report)
        self.verify(*args, error="missing")
        self.cli(
            "lane-shard-plan.py",
            "--lane-list",
            self.path,
            "--shard",
            "2/2",
            "--out-dir",
            self.root,
        )
        self.verify(*args, error="filter differs")

    def complete_artifacts(self):
        self.roots = self.root / "lane-result-roots"
        self.roots.mkdir()
        (self.roots / "lane.log").write_text(
            "passed workspace-doc and bench-mark-read\n"
        )
        self.record(self.roots, "roots")
        self.shards = []
        self.plans = [[self.tests[1], self.tests[2]], [self.tests[0], self.tests[3]]]
        for k, tests in enumerate(self.plans, 1):
            shard = self.root / f"lane-result-shard-{k}"
            self.shards.append(shard)
            shard.mkdir()
            run_id = str(k) + RUN_ID[1:]
            (shard / "lane.log").write_text(
                f" Nextest run ID {run_id} with nextest profile: lane\n"
                " Summary [0.01s] 2 tests run: 2 passed, 2 skipped\n"
            )
            ET.ElementTree(junit(tests, run_id)).write(shard / "junit.xml")
            file = {
                "filename": "/repo/server/crates/sample/src/lib.rs",
                "segments": [
                    [1, 1, k, True, True, False],
                    [3, 2, 0, False, False, False],
                ],
            }
            (shard / "rust-coverage.json").write_text(
                json.dumps({"data": [{"files": [file]}]})
            )
            self.record(shard, f"{k}/2")

    def record(self, directory, role):
        args = ["--list", self.path] if role != "roots" else []
        self.cli(
            "merge-lane-shards.py", "--record", role, "--results", directory, *args
        )
        (directory / "lane-complete.txt").write_text("rc=0\n")

    def merge(self, error=None):
        self.cli(
            "merge-lane-shards.py",
            "--list",
            self.path,
            "--results",
            self.root,
            "--shards",
            "2",
            error=error,
        )

    def test_merge_recomputes_each_assignment_instead_of_accepting_the_union(self):
        self.complete_artifacts()
        self.merge()
        for first, second in (
            (self.plans[1], self.plans[0]),
            ([self.tests[1], self.tests[3]], [self.tests[0], self.tests[2]]),
            (self.tests, []),
        ):
            for k, tests in enumerate((first, second), 1):
                ET.ElementTree(junit(tests, str(k) + RUN_ID[1:])).write(
                    self.shards[k - 1] / "junit.xml"
                )
            self.merge(error="test(s)")

    def test_every_job_must_finish_in_this_run_with_its_own_evidence(self):
        self.complete_artifacts()
        for key, replacement in (
            ("GITHUB_RUN_ID", "718"),
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("LANE_SOURCE_SHA", "b" * 40),
        ):
            with self.subTest(key=key):
                old = self.env[key]
                self.env[key] = replacement
                self.merge(error="stale")
                self.env[key] = old
        extra = self.root / "lane-result-shard-3"
        extra.mkdir()
        self.merge(error="directories")
        extra.rmdir()
        self.shards[0].rename(extra)
        self.merge(error="directories")
        extra.rename(self.shards[0])
        for directory in [self.roots, self.shards[0]]:
            for file, bad, why in (
                ("lane-complete.txt", None, "lane-complete"),
                ("lane-complete.txt", "rc=0\nrc=1\n", "rc=0"),
                ("lane-complete.txt", "rc=1\n", "rc=0"),
                ("lane.log", None, "lane.log"),
                ("lane.log", " ", "empty log"),
                ("lane.log", "SETJOIN-PG-DB-SKIP (reason=no-dsn)", "skip marker"),
                ("lane-evidence.json", None, "lane-evidence"),
                ("lane-evidence.json", "{}", "stale"),
            ):
                with self.subTest(directory=directory, file=file, why=why):
                    path = directory / file
                    previous = path.read_bytes()
                    if bad is None:
                        path.unlink()
                    else:
                        path.write_text(bad)
                    self.merge(error=why)
                    path.write_bytes(previous)
        self.path.write_text(self.path.read_text() + "\n")
        self.merge(error="stale")

    def test_each_shard_proves_its_own_usable_llvm_line_mapping(self):
        self.complete_artifacts()
        path = self.shards[0] / "rust-coverage.json"
        valid = path.read_bytes()
        path.unlink()
        self.merge(error="rust-coverage.json")
        for invalid, why in (
            ("", "rust-coverage.json"),
            ("{", "rust-coverage.json"),
            ("{}", "data"),
            ('{"data":[]}', "data"),
            ('{"data":[{"files":[]}]}', "files"),
            ('{"data":[{"files":[{}]}]}', "filename"),
        ):
            with self.subTest(invalid=invalid):
                path.write_text(invalid)
                self.merge(error=why)
        for segments in (
            None,
            [],
            [[1]],
            [[0, 0, 1, True, True, False]],
            [[2, 1, -1, True, True, False]],
            [[2, 1, 1, "true", True, False]],
            [[2, 1, 0, False, False, False]],
            [[2, 1, 0, True, True, True]],
        ):
            with self.subTest(segments=segments):
                doc = json.loads(valid)
                doc["data"][0]["files"][0]["segments"] = segments
                path.write_text(json.dumps(doc))
                self.merge(error="segment")
        doc = json.loads(valid)
        doc["data"][0]["files"][0]["filename"] = "/outside/lib.rs"
        path.write_text(json.dumps(doc))
        self.merge(error="segment")
        path.write_bytes((self.shards[1] / "rust-coverage.json").read_bytes())
        self.merge(error="stale")
        doc = json.loads(valid)
        doc["data"][0]["files"].append(
            {"filename": "/repo/server/bins/demo/src/lib.rs", "segments": []}
        )
        path.write_text(json.dumps(doc))
        self.record(self.shards[0], "1/2")
        self.merge()

    def test_even_an_early_lane_setup_failure_cannot_reuse_stale_artifacts(self):
        artifacts = (
            "lane-complete.txt",
            "junit.xml",
            "rust-coverage.json",
            "lane.log",
            "lane-evidence.json",
        )
        for file in artifacts:
            (self.root / file).write_text("stale")
        # No cluster or credentials. This must stop before any database work.
        result = subprocess.run(
            ["bash", CI / "server-rust-parallel-lane.sh"],
            env={"PATH": os.environ["PATH"], "LANE_ARTIFACT_DIR": str(self.root)},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("LANE_PG_PORT", result.stderr)
        self.assertFalse(any((self.root / file).exists() for file in artifacts))


if __name__ == "__main__":
    unittest.main()

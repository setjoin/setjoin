#!/usr/bin/env python3
"""Self-test suite for scripts/ci/report-rust-changed-coverage.py."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORTER = ROOT / "scripts/ci/report-rust-changed-coverage.py"


def run_reporter(args):
    return subprocess.run(
        [sys.executable, str(REPORTER), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def llvm_cov_doc(files):
    return {
        "type": "llvm.coverage.json.export",
        "version": "3.1.0",
        "data": [{"files": files}],
    }


def llvm_file(filename, segments):
    return {"filename": filename, "segments": segments}


def init_git_repo(repo: Path):
    subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.invalid"],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Rust Cov Self-Test"],
        check=True,
    )


class RustChangedCoverageTests(unittest.TestCase):
    def test_report_vs_enforce_standard_threshold(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s1-") as d:
            tmp = Path(d)
            cfg = tmp / "config.json"
            cfg.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "scope": ["server/crates/"],
                        "extensions": [".rs"],
                        "exclude": [],
                        "critical": [],
                    }
                )
            )
            diff = tmp / "diff.patch"
            diff.write_text(
                "diff --git a/server/crates/foo/src/lib.rs b/server/crates/foo/src/lib.rs\n"
                "--- a/server/crates/foo/src/lib.rs\n"
                "+++ b/server/crates/foo/src/lib.rs\n"
                "@@ -1,0 +1,2 @@\n"
                "+pub fn a() -> i32 { 1 }\n"
                "+pub fn b() -> i32 { 2 }\n"
            )
            half_cov = tmp / "half.json"
            half_cov.write_text(
                json.dumps(
                    llvm_cov_doc(
                        [
                            llvm_file(
                                str(tmp / "server/crates/foo/src/lib.rs"),
                                [
                                    [1, 1, 1, True, True, False],
                                    [1, 24, 0, False, False, False],
                                    [2, 1, 0, True, True, False],
                                    [2, 24, 0, False, False, False],
                                ],
                            )
                        ]
                    )
                )
            )
            out_report = tmp / "report.json"
            res_report = run_reporter(
                [
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(half_cov),
                    "--config",
                    str(cfg),
                    "--mode",
                    "report",
                    "--output",
                    str(out_report),
                ]
            )
            self.assertEqual(
                res_report.returncode, 0, res_report.stdout + res_report.stderr
            )
            doc = json.loads(out_report.read_text())
            self.assertEqual(doc["status"], "below-threshold")
            self.assertEqual(doc["executableLines"], 2)
            self.assertEqual(doc["coveredLines"], 1)
            self.assertEqual(doc["percent"], 50.0)

            out_enforce = tmp / "enforce.json"
            res_enforce = run_reporter(
                [
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(half_cov),
                    "--config",
                    str(cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out_enforce),
                ]
            )
            self.assertNotEqual(res_enforce.returncode, 0)

            full_cov = tmp / "full.json"
            full_cov.write_text(
                json.dumps(
                    llvm_cov_doc(
                        [
                            llvm_file(
                                str(tmp / "server/crates/foo/src/lib.rs"),
                                [
                                    [1, 1, 1, True, True, False],
                                    [1, 24, 0, False, False, False],
                                    [2, 1, 3, True, True, False],
                                    [2, 24, 0, False, False, False],
                                ],
                            )
                        ]
                    )
                )
            )
            out_pass = tmp / "pass.json"
            res_pass = run_reporter(
                [
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(full_cov),
                    "--config",
                    str(cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out_pass),
                ]
            )
            self.assertEqual(res_pass.returncode, 0, res_pass.stdout + res_pass.stderr)
            self.assertEqual(json.loads(out_pass.read_text())["status"], "pass")

    def test_rename_attribution_and_merge_base(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s2-ren-") as d:
            repo = Path(d)
            (repo / "server/crates/foo/src").mkdir(parents=True)
            init_git_repo(repo)
            old_rs = repo / "server/crates/foo/src/old.rs"
            old_rs.write_text(
                "pub fn a() -> i32 {\n    1\n}\npub fn b() -> i32 {\n    2\n}\n"
            )
            cfg = repo / "config.json"
            cfg.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "scope": ["server/crates/"],
                        "extensions": [".rs"],
                        "exclude": [],
                        "critical": [],
                    }
                )
            )
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True
            )
            merge_base = subprocess.check_output(
                ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
            ).strip()

            subprocess.run(
                ["git", "-C", str(repo), "switch", "-q", "-c", "feature"], check=True
            )
            new_rs = repo / "server/crates/foo/src/new.rs"
            old_rs.rename(new_rs)
            new_rs.write_text(
                "pub fn a() -> i32 {\n    1\n}\npub fn b() -> i32 {\n    2\n}\npub fn c() -> i32 {\n    3\n}\n"
            )
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "rename+edit"],
                check=True,
            )

            # Advance main independently to prove merge-base is used, not main tip.
            subprocess.run(["git", "-C", str(repo), "switch", "-q", "main"], check=True)
            (repo / "server/crates/foo/src/main_only.rs").write_text("pub fn m() {}\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "main-only"], check=True
            )
            subprocess.run(
                ["git", "-C", str(repo), "switch", "-q", "feature"], check=True
            )

            cov = repo / "cov.json"
            cov.write_text(
                json.dumps(
                    llvm_cov_doc(
                        [
                            llvm_file(
                                str(new_rs),
                                [
                                    [7, 1, 1, True, True, False],
                                    [8, 5, 1, True, True, False],
                                    [9, 1, 1, True, True, False],
                                    [9, 2, 0, False, False, False],
                                ],
                            )
                        ]
                    )
                )
            )
            out = repo / "out.json"
            res = run_reporter(
                [
                    "--root",
                    str(repo),
                    "--base",
                    "main",
                    "--coverage",
                    str(cov),
                    "--config",
                    str(cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out),
                ]
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["base"], merge_base)
            self.assertEqual(doc["status"], "pass")
            self.assertEqual(
                [f["file"] for f in doc["files"]], ["server/crates/foo/src/new.rs"]
            )
            self.assertEqual(doc["executableLines"], 3)
            self.assertEqual(doc["coveredLines"], 3)

    def test_deleted_only_diff_passes_100_percent(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s2-del-") as d:
            tmp = Path(d)
            cfg = tmp / "config.json"
            cfg.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "scope": ["server/crates/"],
                        "extensions": [".rs"],
                        "exclude": [],
                        "critical": [],
                    }
                )
            )
            diff = tmp / "deleted.patch"
            diff.write_text(
                "diff --git a/server/crates/foo/src/old.rs b/server/crates/foo/src/old.rs\n"
                "deleted file mode 100644\n"
                "--- a/server/crates/foo/src/old.rs\n"
                "+++ /dev/null\n"
                "@@ -1,2 +0,0 @@\n"
                "-pub fn a() {}\n"
                "-pub fn b() {}\n"
                "diff --git a/server/crates/foo/src/other.rs b/server/crates/foo/src/other.rs\n"
                "--- a/server/crates/foo/src/other.rs\n"
                "+++ b/server/crates/foo/src/other.rs\n"
                "@@ -5,2 +5,0 @@\n"
                "-let x = 1;\n"
                "-let y = 2;\n"
            )
            cov = tmp / "cov.json"
            cov.write_text(json.dumps(llvm_cov_doc([])))
            out = tmp / "out.json"
            res = run_reporter(
                [
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(cov),
                    "--config",
                    str(cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out),
                ]
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["status"], "pass")
            self.assertTrue(doc["noExecutableChanges"])
            self.assertEqual(doc["percent"], 100.0)
            self.assertEqual(doc["executableLines"], 0)

    def test_untracked_rs_file_included_and_missing_profile_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s3-") as d:
            repo = Path(d)
            (repo / "server/crates/foo/src").mkdir(parents=True)
            init_git_repo(repo)
            (repo / "server/crates/foo/src/lib.rs").write_text(
                "pub fn base() -> i32 { 1 }\n"
            )
            cfg = repo / "config.json"
            cfg.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "scope": ["server/crates/", "server/bins/"],
                        "extensions": [".rs"],
                        "exclude": [],
                        "critical": [],
                    }
                )
            )
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True
            )

            untracked = repo / "server/crates/foo/src/untracked_mod.rs"
            untracked.write_text("pub fn fresh(x: i32) -> i32 {\n    x + 1\n}\n")

            empty_cov = repo / "empty.json"
            empty_cov.write_text(json.dumps(llvm_cov_doc([])))
            out_rep = repo / "rep.json"
            res_rep = run_reporter(
                [
                    "--root",
                    str(repo),
                    "--base",
                    "main",
                    "--coverage",
                    str(empty_cov),
                    "--config",
                    str(cfg),
                    "--mode",
                    "report",
                    "--output",
                    str(out_rep),
                ]
            )
            self.assertEqual(res_rep.returncode, 0, res_rep.stdout + res_rep.stderr)
            doc = json.loads(out_rep.read_text())
            self.assertEqual(doc["status"], "not-ready")
            self.assertEqual(
                doc["unattributedFiles"], ["server/crates/foo/src/untracked_mod.rs"]
            )

            res_fail_missing = run_reporter(
                [
                    "--root",
                    str(repo),
                    "--base",
                    "main",
                    "--coverage",
                    str(empty_cov),
                    "--config",
                    str(cfg),
                    "--mode",
                    "report",
                    "--fail-missing",
                    "--output",
                    str(out_rep),
                ]
            )
            self.assertNotEqual(res_fail_missing.returncode, 0)

            res_enforce_missing = run_reporter(
                [
                    "--root",
                    str(repo),
                    "--base",
                    "main",
                    "--coverage",
                    str(empty_cov),
                    "--config",
                    str(cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out_rep),
                ]
            )
            self.assertNotEqual(res_enforce_missing.returncode, 0)

            part_cov = repo / "part.json"
            part_cov.write_text(
                json.dumps(
                    llvm_cov_doc(
                        [
                            llvm_file(
                                str(untracked),
                                [
                                    [1, 1, 1, True, True, False],
                                    [1, 28, 0, False, False, False],
                                    [2, 5, 0, True, True, False],
                                    [3, 1, 0, False, False, False],
                                ],
                            )
                        ]
                    )
                )
            )
            res_part = run_reporter(
                [
                    "--root",
                    str(repo),
                    "--base",
                    "main",
                    "--coverage",
                    str(part_cov),
                    "--config",
                    str(cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out_rep),
                ]
            )
            self.assertNotEqual(res_part.returncode, 0)
            self.assertEqual(
                json.loads(out_rep.read_text())["status"], "below-threshold"
            )

            full_cov = repo / "full.json"
            full_cov.write_text(
                json.dumps(
                    llvm_cov_doc(
                        [
                            llvm_file(
                                str(untracked),
                                [
                                    [1, 1, 1, True, True, False],
                                    [1, 28, 0, False, False, False],
                                    [2, 5, 1, True, True, False],
                                    [3, 1, 0, False, False, False],
                                ],
                            )
                        ]
                    )
                )
            )
            res_full = run_reporter(
                [
                    "--root",
                    str(repo),
                    "--base",
                    "main",
                    "--coverage",
                    str(full_cov),
                    "--config",
                    str(cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out_rep),
                ]
            )
            self.assertEqual(res_full.returncode, 0, res_full.stdout + res_full.stderr)
            self.assertEqual(json.loads(out_rep.read_text())["coveredLines"], 2)

    def test_malformed_or_missing_coverage_file_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s3-bad-") as d:
            tmp = Path(d)
            cfg = tmp / "config.json"
            cfg.write_text(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "scope": ["server/crates/"],
                        "extensions": [".rs"],
                        "exclude": [],
                        "critical": [],
                    }
                )
            )
            diff = tmp / "diff.patch"
            diff.write_text("")
            bad = tmp / "bad.json"
            bad.write_text("{not json")
            out = tmp / "out.json"

            self.assertEqual(
                run_reporter(
                    [
                        "--root",
                        str(tmp),
                        "--diff-file",
                        str(diff),
                        "--coverage",
                        str(bad),
                        "--config",
                        str(cfg),
                        "--mode",
                        "report",
                        "--output",
                        str(out),
                    ]
                ).returncode,
                0,
            )
            self.assertEqual(json.loads(out.read_text())["status"], "not-ready")

            self.assertNotEqual(
                run_reporter(
                    [
                        "--root",
                        str(tmp),
                        "--diff-file",
                        str(diff),
                        "--coverage",
                        str(bad),
                        "--config",
                        str(cfg),
                        "--mode",
                        "report",
                        "--fail-missing",
                        "--output",
                        str(out),
                    ]
                ).returncode,
                0,
            )

            self.assertNotEqual(
                run_reporter(
                    [
                        "--root",
                        str(tmp),
                        "--diff-file",
                        str(diff),
                        "--coverage",
                        str(tmp / "missing.json"),
                        "--config",
                        str(cfg),
                        "--mode",
                        "enforce",
                        "--output",
                        str(out),
                    ]
                ).returncode,
                0,
            )

    def test_mechanical_exclusions_applied_before_denominator(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s4-exc-") as d:
            tmp = Path(d)
            real_cfg = ROOT / "config/rust-coverage-exclusions.json"
            diff = tmp / "diff.patch"
            diff.write_text(
                "diff --git a/server/crates/edge-contract/src/generated.rs b/server/crates/edge-contract/src/generated.rs\n"
                "--- a/server/crates/edge-contract/src/generated.rs\n"
                "+++ b/server/crates/edge-contract/src/generated.rs\n"
                "@@ -1,0 +1,2 @@\n"
                "+pub struct GeneratedDto { pub a: i32 }\n"
                "+pub struct GeneratedDto2 { pub b: i32 }\n"
                "diff --git a/server/bins/setjoind/src/router.rs b/server/bins/setjoind/src/router.rs\n"
                "--- a/server/bins/setjoind/src/router.rs\n"
                "+++ b/server/bins/setjoind/src/router.rs\n"
                "@@ -1,0 +1,1 @@\n"
                "+fn dispatch() {}\n"
                "diff --git a/server/bins/setjoind/src/main.rs b/server/bins/setjoind/src/main.rs\n"
                "--- a/server/bins/setjoind/src/main.rs\n"
                "+++ b/server/bins/setjoind/src/main.rs\n"
                "@@ -1,0 +1,1 @@\n"
                "+fn main() {}\n"
                "diff --git a/server/crates/authz/tests/suite_misc.rs b/server/crates/authz/tests/suite_misc.rs\n"
                "--- a/server/crates/authz/tests/suite_misc.rs\n"
                "+++ b/server/crates/authz/tests/suite_misc.rs\n"
                "@@ -1,0 +1,1 @@\n"
                "+#[test] fn t() {}\n"
                "diff --git a/server/crates/mime/src/lib.rs b/server/crates/mime/src/lib.rs\n"
                "--- a/server/crates/mime/src/lib.rs\n"
                "+++ b/server/crates/mime/src/lib.rs\n"
                "@@ -1,0 +1,1 @@\n"
                "+pub fn parse() -> i32 { 1 }\n"
            )
            cov = tmp / "cov.json"
            cov.write_text(
                json.dumps(
                    llvm_cov_doc(
                        [
                            # Excluded file has 0% coverage (and others are absent from coverage entirely);
                            # neither may fail or pollute the denominator.
                            llvm_file(
                                str(
                                    tmp / "server/crates/edge-contract/src/generated.rs"
                                ),
                                [
                                    [1, 1, 0, True, True, False],
                                    [1, 30, 0, False, False, False],
                                ],
                            ),
                            llvm_file(
                                str(tmp / "server/bins/setjoind/src/router.rs"),
                                [
                                    [1, 1, 1, True, True, False],
                                    [1, 28, 0, False, False, False],
                                ],
                            ),
                            llvm_file(
                                str(tmp / "server/bins/setjoind/src/main.rs"),
                                [
                                    [1, 1, 1, True, True, False],
                                    [1, 28, 0, False, False, False],
                                ],
                            ),
                            llvm_file(
                                str(tmp / "server/crates/mime/src/lib.rs"),
                                [
                                    [1, 1, 1, True, True, False],
                                    [1, 28, 0, False, False, False],
                                ],
                            ),
                        ]
                    )
                )
            )
            out = tmp / "out.json"
            res = run_reporter(
                [
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(cov),
                    "--config",
                    str(real_cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out),
                ]
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["status"], "pass")
            self.assertEqual(doc["executableLines"], 3)
            self.assertEqual(doc["coveredLines"], 3)
            self.assertEqual(len(doc["excludedFiles"]), 2)

    def test_singular_test_suffix_module_mechanically_excluded(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s4-test-suffix-") as d:
            tmp = Path(d)
            real_cfg = ROOT / "config/rust-coverage-exclusions.json"
            diff = tmp / "diff.patch"
            diff.write_text(
                "diff --git a/server/crates/mime/src/proptest_test.rs b/server/crates/mime/src/proptest_test.rs\n"
                "--- a/server/crates/mime/src/proptest_test.rs\n"
                "+++ b/server/crates/mime/src/proptest_test.rs\n"
                "@@ -1,0 +1,2 @@\n"
                "+#[test]\n"
                "+fn prop_boundary() {}\n"
            )
            cov = tmp / "cov.json"
            cov.write_text(json.dumps(llvm_cov_doc([])))
            out = tmp / "out.json"
            res = run_reporter(
                [
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(cov),
                    "--config",
                    str(real_cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out),
                ]
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["status"], "pass")
            self.assertEqual(doc["executableLines"], 0)
            self.assertEqual(
                doc["excludedFiles"], ["server/crates/mime/src/proptest_test.rs"]
            )

    def test_critical_path_95_percent_enforced(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s4-crit-") as d:
            tmp = Path(d)
            real_cfg = ROOT / "config/rust-coverage-exclusions.json"
            for crit_path in (
                "server/crates/authz/src/gates.rs",
                "server/crates/pg/src/pool.rs",
                "server/crates/threat/src/gate.rs",
                "server/crates/domains/identity/src/login.rs",
                "server/bins/auth/src/ingress.rs",
            ):
                # 19/20 lines covered = 95.0% -> pass; 18/20 = 90.0% -> passes 90% standard, fails 95% critical!
                diff = tmp / "diff.patch"
                hunk_lines = "".join(f"+let x{i} = {i};\n" for i in range(1, 21))
                diff.write_text(
                    f"diff --git a/{crit_path} b/{crit_path}\n"
                    f"--- a/{crit_path}\n"
                    f"+++ b/{crit_path}\n"
                    f"@@ -1,0 +1,20 @@\n" + hunk_lines
                )
                segs_90 = []
                for ln in range(1, 21):
                    cnt = 1 if ln <= 18 else 0
                    segs_90.extend(
                        [
                            [ln, 1, cnt, True, True, False],
                            [ln, 12, 0, False, False, False],
                        ]
                    )
                cov_90 = tmp / "cov90.json"
                cov_90.write_text(
                    json.dumps(llvm_cov_doc([llvm_file(str(tmp / crit_path), segs_90)]))
                )
                out = tmp / "out.json"
                res = run_reporter(
                    [
                        "--root",
                        str(tmp),
                        "--diff-file",
                        str(diff),
                        "--coverage",
                        str(cov_90),
                        "--config",
                        str(real_cfg),
                        "--mode",
                        "enforce",
                        "--output",
                        str(out),
                    ]
                )
                self.assertNotEqual(
                    res.returncode, 0, f"{crit_path} at 90% must fail 95% critical gate"
                )
                doc = json.loads(out.read_text())
                self.assertEqual(doc["status"], "critical-below-threshold")
                self.assertEqual(doc["criticalPercent"], 90.0)

                segs_95 = []
                for ln in range(1, 21):
                    cnt = 1 if ln <= 19 else 0
                    segs_95.extend(
                        [
                            [ln, 1, cnt, True, True, False],
                            [ln, 12, 0, False, False, False],
                        ]
                    )
                cov_95 = tmp / "cov95.json"
                cov_95.write_text(
                    json.dumps(llvm_cov_doc([llvm_file(str(tmp / crit_path), segs_95)]))
                )
                res_ok = run_reporter(
                    [
                        "--root",
                        str(tmp),
                        "--diff-file",
                        str(diff),
                        "--coverage",
                        str(cov_95),
                        "--config",
                        str(real_cfg),
                        "--mode",
                        "enforce",
                        "--output",
                        str(out),
                    ]
                )
                self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
                self.assertEqual(json.loads(out.read_text())["status"], "pass")

    def test_multi_shard_merge_and_lcov_support(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s4-merge-") as d:
            tmp = Path(d)
            real_cfg = ROOT / "config/rust-coverage-exclusions.json"
            diff = tmp / "diff.patch"
            diff.write_text(
                "diff --git a/server/crates/mime/src/lib.rs b/server/crates/mime/src/lib.rs\n"
                "--- a/server/crates/mime/src/lib.rs\n"
                "+++ b/server/crates/mime/src/lib.rs\n"
                "@@ -1,0 +1,2 @@\n"
                "+pub fn a() -> i32 { 1 }\n"
                "+pub fn b() -> i32 { 2 }\n"
            )
            shard1 = tmp / "s1.json"
            shard1.write_text(
                json.dumps(
                    llvm_cov_doc(
                        [
                            llvm_file(
                                str(tmp / "server/crates/mime/src/lib.rs"),
                                [
                                    [1, 1, 1, True, True, False],
                                    [1, 24, 0, False, False, False],
                                    [2, 1, 0, True, True, False],
                                    [2, 24, 0, False, False, False],
                                ],
                            )
                        ]
                    )
                )
            )
            shard2 = tmp / "s2.json"
            shard2.write_text(
                json.dumps(
                    llvm_cov_doc(
                        [
                            llvm_file(
                                str(tmp / "server/crates/mime/src/lib.rs"),
                                [
                                    [1, 1, 0, True, True, False],
                                    [1, 24, 0, False, False, False],
                                    [2, 1, 2, True, True, False],
                                    [2, 24, 0, False, False, False],
                                ],
                            )
                        ]
                    )
                )
            )
            out = tmp / "out.json"
            res = run_reporter(
                [
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(shard1),
                    str(shard2),
                    "--config",
                    str(real_cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out),
                ]
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["coveredLines"], 2)
            self.assertEqual(doc["percent"], 100.0)

            lcov = tmp / "lcov.info"
            lcov.write_text(
                f"SF:{tmp / 'server/crates/mime/src/lib.rs'}\n"
                "DA:1,1\n"
                "DA:2,0\n"
                "end_of_record\n"
            )
            res_lcov = run_reporter(
                [
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(lcov),
                    "--config",
                    str(real_cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out),
                ]
            )
            self.assertNotEqual(res_lcov.returncode, 0)
            self.assertEqual(json.loads(out.read_text())["percent"], 50.0)

    def test_cfg_test_block_excluded_from_production_denominator(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s4-cfgtest-") as d:
            tmp = Path(d)
            real_cfg = ROOT / "config/rust-coverage-exclusions.json"
            src_file = tmp / "server/crates/mime/src/lib.rs"
            src_file.parent.mkdir(parents=True)
            src_file.write_text(
                "pub fn prod() -> i32 {\n"
                "    42\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn test_something() {\n"
                '        let s = "not a brace }";\n'
                "        assert_eq!(s.len(), 13);\n"
                "    }\n"
                "}\n"
            )
            diff = tmp / "diff.patch"
            diff.write_text(
                "diff --git a/server/crates/mime/src/lib.rs b/server/crates/mime/src/lib.rs\n"
                "--- a/server/crates/mime/src/lib.rs\n"
                "+++ b/server/crates/mime/src/lib.rs\n"
                "@@ -1,0 +1,11 @@\n"
                "+pub fn prod() -> i32 {\n"
                "+    42\n"
                "+}\n"
                "+#[cfg(test)]\n"
                "+mod tests {\n"
                "+    #[test]\n"
                "+    fn test_something() {\n"
                '+        let s = "not a brace }";\n'
                "+        assert_eq!(s.len(), 13);\n"
                "+    }\n"
                "+}\n"
            )
            # Production lines 1-3 are uncovered (0), while #[cfg(test)] lines 6-11 are covered (1).
            # Must NOT let covered test lines dilute uncovered production code!
            cov = tmp / "cov.json"
            cov.write_text(
                json.dumps(
                    llvm_cov_doc(
                        [
                            llvm_file(
                                str(src_file),
                                [
                                    [1, 1, 0, True, True, False],
                                    [3, 2, 0, False, False, False],
                                    [7, 5, 1, True, True, False],
                                    [10, 6, 0, False, False, False],
                                ],
                            )
                        ]
                    )
                )
            )
            out = tmp / "out.json"
            res = run_reporter(
                [
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(cov),
                    "--config",
                    str(real_cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out),
                ]
            )
            self.assertNotEqual(res.returncode, 0)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["executableLines"], 3)
            self.assertEqual(doc["coveredLines"], 0)
            self.assertEqual(doc["percent"], 0.0)

    def test_end_to_end_real_rustc_llvm_cov_json_multiline(self):
        import os

        sysroot = subprocess.check_output(
            ["rustc", "--print", "sysroot"], text=True
        ).strip()
        host = next(
            l.split(": ", 1)[1]
            for l in subprocess.check_output(["rustc", "-vV"], text=True).splitlines()
            if l.startswith("host: ")
        )
        tools = Path(sysroot) / "lib/rustlib" / host / "bin"
        profdata = tools / "llvm-profdata"
        cov_bin = tools / "llvm-cov"
        if not profdata.is_file() or not cov_bin.is_file():
            self.fail(
                "llvm-tools-preview not installed (run: rustup component add llvm-tools-preview)"
            )
        with tempfile.TemporaryDirectory(prefix="rust-cov-e2e-") as d:
            repo = Path(d)
            (repo / "server/crates/mime/src").mkdir(parents=True)
            init_git_repo(repo)
            src = repo / "server/crates/mime/src/lib.rs"
            src.write_text("pub fn keep() -> i32 { 1 }\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True
            )
            # Literal arguments and a closing delimiter need not have their
            # own LLVM counts. Give every line an operation in both branches.
            src.write_text(
                "fn add(a: i32, b: i32) -> i32 {\n"
                "    a + b\n"
                "}\n"
                "pub fn compute(flag: bool) -> i32 {\n"
                "    if flag {\n"
                "        add(\n"
                "            std::hint::black_box(1),\n"
                "            std::hint::black_box(2),\n"
                "        ).abs()\n"
                "    } else {\n"
                "        add(\n"
                "            std::hint::black_box(3),\n"
                "            std::hint::black_box(4),\n"
                "        ).abs()\n"
                "    }\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[test]\n"
                "    fn covers_true_branch() { assert_eq!(super::compute(true), 3); }\n"
                "}\n"
            )
            binp = repo / "testbin"
            subprocess.run(
                [
                    "rustc",
                    "--test",
                    "-C",
                    "instrument-coverage",
                    str(src),
                    "-o",
                    str(binp),
                ],
                check=True,
            )
            subprocess.run(
                [str(binp)],
                env=dict(os.environ, LLVM_PROFILE_FILE=str(repo / "t.profraw")),
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    str(profdata),
                    "merge",
                    "-sparse",
                    str(repo / "t.profraw"),
                    "-o",
                    str(repo / "t.profdata"),
                ],
                check=True,
            )
            cov_json = repo / "llvm-cov.json"
            raw_json = subprocess.check_output(
                [
                    str(cov_bin),
                    "export",
                    "--format=text",
                    "--skip-functions",
                    "--skip-expansions",
                    f"--instr-profile={repo / 't.profdata'}",
                    str(binp),
                ],
                text=True,
            )
            cov_json.write_text(raw_json)
            out = repo / "out.json"
            args = [
                "--root",
                str(repo),
                "--base",
                "main",
                "--coverage",
                str(cov_json),
                "--config",
                str(ROOT / "config/rust-coverage-exclusions.json"),
                "--mode",
                "enforce",
                "--output",
                str(out),
            ]
            res = run_reporter(args)
            self.assertNotEqual(res.returncode, 0)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["status"], "below-threshold")
            # Lines 11-14 (the uncovered else branch) must be missed!
            self.assertTrue(
                all(ln in doc["files"][0]["missedLines"] for ln in (11, 12, 13, 14)),
                doc,
            )
            self.assertTrue(
                set(range(6, 10)).isdisjoint(doc["files"][0]["missedLines"]), doc
            )

            # A compiler can split each call into separate segments. Exercise
            # the single spanning region explicitly as well, including the
            # exclusive column-one endpoint on the next line.
            regions = [
                [6, 9, 1, True, True, False],
                [10, 1, 0, False, False, False],
                [11, 9, 0, True, True, False],
                [15, 1, 0, False, False, False],
            ]
            cov_json.write_text(
                json.dumps(llvm_cov_doc([llvm_file(str(src), regions)]))
            )
            out.unlink()
            span = run_reporter(args)
            self.assertNotEqual(span.returncode, 0)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["status"], "below-threshold")
            self.assertEqual(doc["executableLines"], 8)
            self.assertEqual(doc["coveredLines"], 4)
            self.assertEqual(doc["files"][0]["missedLines"], [11, 12, 13, 14])

    def test_export_rust_shard_coverage_end_to_end(self):
        import hashlib
        import os

        exporter = ROOT / "scripts/ci/export-rust-shard-coverage.py"
        sysroot = subprocess.check_output(
            ["rustc", "--print", "sysroot"], text=True
        ).strip()
        host = next(
            l.split(": ", 1)[1]
            for l in subprocess.check_output(["rustc", "-vV"], text=True).splitlines()
            if l.startswith("host: ")
        )
        tools = Path(sysroot) / "lib/rustlib" / host / "bin"
        if (
            not (tools / "llvm-profdata").is_file()
            or not (tools / "llvm-cov").is_file()
        ):
            self.fail(
                "llvm-tools-preview not installed (run: rustup component add llvm-tools-preview)"
            )
        with tempfile.TemporaryDirectory(prefix="rust-cov-exp-") as d:
            tmp = Path(d)
            src = tmp / "server/crates/mime/src/lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text(
                "pub fn mul(a: i32, b: i32) -> i32 {\n    a * b\n}\n#[test] fn t() { assert_eq!(mul(2, 3), 6); }\n"
            )
            binp = tmp / "target/debug/deps/mime_test"
            binp.parent.mkdir(parents=True)
            subprocess.run(
                [
                    "rustc",
                    "--test",
                    "-C",
                    "instrument-coverage",
                    str(src),
                    "-o",
                    str(binp),
                ],
                check=True,
            )
            raw = tmp / "t.profraw"
            subprocess.run(
                [str(binp)],
                env=dict(os.environ, LLVM_PROFILE_FILE=str(raw)),
                check=True,
                capture_output=True,
            )
            prof_dir = tmp / "shard-profs"
            prof_dir.mkdir()
            profile = hashlib.sha256(b"setjoin-mime|t").hexdigest()[:32] + ".profdata"
            subprocess.run(
                [
                    str(tools / "llvm-profdata"),
                    "merge",
                    "-sparse",
                    str(raw),
                    "-o",
                    str(prof_dir / profile),
                ],
                check=True,
            )
            binaries_json = tmp / "binaries.json"
            binaries_json.write_text(json.dumps({"setjoin-mime": str(binp)}))
            listing = tmp / "lane-list.json"
            listing.write_text(
                json.dumps(
                    {
                        "test-count": 1,
                        "rust-suites": {
                            "setjoin-mime": {
                                "binary-id": "setjoin-mime",
                                "binary-path": str(binp),
                                "status": "listed",
                                "testcases": {
                                    "t": {
                                        "kind": "test",
                                        "ignored": False,
                                        "filter-match": {"status": "matches"},
                                    }
                                },
                            }
                        },
                    }
                )
            )
            out_json = tmp / "rust-coverage.json"
            res = subprocess.run(
                [
                    sys.executable,
                    str(exporter),
                    "--prof-dir",
                    str(prof_dir),
                    "--lane-list",
                    str(listing),
                    "--shard",
                    "1/1",
                    "--binaries",
                    str(binaries_json),
                    "--output",
                    str(out_json),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            doc = json.loads(out_json.read_text())
            self.assertEqual(len(doc["data"][0]["files"]), 1)
            self.assertTrue(
                doc["data"][0]["files"][0]["filename"].endswith(
                    "server/crates/mime/src/lib.rs"
                )
            )

            # Fail closed when prof-dir has no .profdata files.
            empty_dir = tmp / "empty-profs"
            empty_dir.mkdir()
            res_empty = subprocess.run(
                [
                    sys.executable,
                    str(exporter),
                    "--prof-dir",
                    str(empty_dir),
                    "--lane-list",
                    str(listing),
                    "--shard",
                    "1/1",
                    "--binaries",
                    str(binaries_json),
                    "--output",
                    str(tmp / "fail.json"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_empty.returncode, 0)

    def test_cfg_test_else_chain_all_test_and_comma_field_excluded(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-s5-cfg-edge-") as d:
            tmp = Path(d)
            real_cfg = ROOT / "config/rust-coverage-exclusions.json"
            src_file = tmp / "server/crates/mime/src/lib.rs"
            src_file.parent.mkdir(parents=True)
            lines = [
                "pub struct Demo {",
                "    pub keep: i32,",
                "    #[cfg(test)]",
                "    pub test_field: i32,",
                "}",
                "pub fn prod(flag: bool) -> i32 {",
                "    #[cfg(test)]",
                "    if flag {",
                "        return 1;",
                "    } else if !flag {",
                "        return 2;",
                "    } else {",
                "        return 3;",
                "    }",
                "    #[cfg(all(unix, test))]",
                "    let _x = 9;",
                "    42",
                "}",
            ]
            src_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
            diff = tmp / "diff.patch"
            diff_lines = [
                "diff --git a/server/crates/mime/src/lib.rs b/server/crates/mime/src/lib.rs",
                "--- a/server/crates/mime/src/lib.rs",
                "+++ b/server/crates/mime/src/lib.rs",
                f"@@ -1,0 +1,{len(lines)} @@",
                *[f"+{line}" for line in lines],
            ]
            diff.write_text("\n".join(diff_lines) + "\n", encoding="utf-8")
            cov = tmp / "cov.json"
            # Mark production line 17 uncovered (0), and test lines 9,11,13,16 covered (1).
            # If any test line leaks into production denominator, coveredLines > 0.
            cov.write_text(
                json.dumps(
                    llvm_cov_doc(
                        [
                            llvm_file(
                                str(src_file),
                                [
                                    [9, 1, 1, True, True, False],
                                    [10, 1, 0, False, False, False],
                                    [11, 1, 1, True, True, False],
                                    [12, 1, 0, False, False, False],
                                    [13, 1, 1, True, True, False],
                                    [14, 1, 0, False, False, False],
                                    [16, 1, 1, True, True, False],
                                    [17, 1, 0, True, True, False],
                                    [18, 1, 0, False, False, False],
                                ],
                            )
                        ]
                    )
                )
            )
            out = tmp / "out.json"
            res = subprocess.run(
                [
                    sys.executable,
                    str(REPORTER),
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(cov),
                    "--config",
                    str(real_cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out),
                ],
                cwd=str(tmp),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["executableLines"], 1)
            self.assertEqual(doc["coveredLines"], 0)
            self.assertEqual(doc["files"][0]["missedLines"], [17])

    def test_shared_rust_source_scanner_behaviors(self):
        ci_dir = str(ROOT / "scripts/ci")
        if ci_dir not in sys.path:
            sys.path.insert(0, ci_dir)
        import rust_source_scanner as scanner

        sample = (
            "pub struct S {\n"
            "    pub a: i32,\n"
            "    #[cfg(test)]\n"
            "    pub b: i32,\n"
            "}\n"
            "#[cfg(all(not(test), unix))]\n"
            "pub fn prod_only() -> i32 { 1 }\n"
            "#[cfg(all(unix, test))]\n"
            "pub fn test_only() {\n"
            "    if true { 1; } else { 2; }\n"
            "}\n"
        )
        cfg_lines = scanner.find_cfg_test_lines(sample)
        self.assertEqual(cfg_lines, {3, 4, 8, 9, 10, 11})
        stripped = scanner.strip_cfg_test(scanner.strip_comments_and_literals(sample))
        self.assertIn("prod_only", stripped)
        self.assertNotIn("test_only", stripped)
        self.assertNotIn("pub b", stripped)

        inner = "mod tests { #![cfg(test)] fn test_only() {} }\nfn production() {}\n"
        self.assertEqual(scanner.find_cfg_test_lines(inner), {1})
        self.assertNotIn("test_only", scanner.strip_cfg_test(inner))
        self.assertIn("fn production()", scanner.strip_cfg_test(inner))

        generic = (
            "#[cfg(test)]\nfn test<T, U>() { fn inner() {} }\nfn production() {}\n"
        )
        self.assertEqual(scanner.find_cfg_test_lines(generic), {1, 2})
        self.assertNotIn("fn inner()", scanner.strip_cfg_test(generic))
        self.assertIn("fn production()", scanner.strip_cfg_test(generic))

        for tokens in ("(...)", "[...]", "macro_rules! example { ... }"):
            source = tokens.replace("...", "#![cfg(test)]") + "\nfn production() {}"
            self.assertEqual(scanner.find_cfg_test_lines(source), set())

        # Large file linear-time sanity check (no O(n^2) source_text[i:] slicing).
        big = ('let s = r#"hello"#;\n' * 10000) + "#[cfg(test)]\nfn t() {}\n"
        big_lines = scanner.find_cfg_test_lines(big)
        self.assertEqual(big_lines, {10001, 10002})

    def test_missing_profile_distinguishes_data_files_from_functions(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-data-") as d:
            tmp = Path(d)
            filename = "server/crates/contracts/src/catalog.rs"
            source = tmp / filename
            source.parent.mkdir(parents=True)
            diff = tmp / "changes.diff"
            cov = tmp / "cov.json"
            cov.write_text(json.dumps(llvm_cov_doc([])), encoding="utf-8")
            out = tmp / "out.json"
            args = [
                "--root",
                str(tmp),
                "--diff-file",
                str(diff),
                "--coverage",
                str(cov),
                "--config",
                str(ROOT / "config/rust-coverage-exclusions.json"),
                "--mode",
                "enforce",
                "--output",
                str(out),
            ]
            data = (
                'pub const EXAMPLE: &str = "fn in_a_string() {}";\n'
                "/* fn in_a_comment() {} */\n"
                "pub type Callback = fn(u8) -> u8;\n"
                "pub trait Declared { fn signature(&self) -> [u8; { 1 }]; }\n"
                "#[cfg(test)]\nmod tests { fn test_only() {} }\n"
            )
            for contents, has_functions in (
                ("pub const LIMIT: u8 = 42;\n", False),
                ("pub const EXAMPLE: &str = stringify!(fn sample() {});\n", False),
                ("pub const EXAMPLE: &str = stringify! [fn sample() {}];\n", False),
                ("pub const EXAMPLE: &str = stringify! {fn sample() {}};\n", False),
                (
                    (
                        "pub const EXAMPLE: &str = stringify!(fn sample() {});\n"
                        "pub fn production() {}\n"
                    ),
                    True,
                ),
                (
                    (
                        "pub const FLAG: bool = if !{ fn sample() {} true } "
                        "{ true } else { false };\n"
                    ),
                    True,
                ),
                (data, False),
                (data + "pub fn body<F: Fn() -> u8>(f: F) -> u8 { f() }\n", True),
                (data + "trait DefaultBody { fn body() {} }\n", True),
                ("mod tests { #![cfg(test)] fn test_only() {} }\n", False),
                (
                    "mod tests { #![cfg(test)] fn test_only() {} }\nfn production() {}\n",
                    True,
                ),
                ("#[cfg(test)] fn test<T, U>() { fn inner() {} }\n", False),
                ("stringify!(#![cfg(test)]); pub fn prod() -> u8 { 1 }\n", True),
                ("stringify![#![cfg(test)]]; pub fn prod() -> u8 { 1 }\n", True),
                ("stringify!{#![cfg(test)]} pub fn prod() -> u8 { 1 }\n", True),
            ):
                with self.subTest(contents=contents):
                    source.write_text(contents, encoding="utf-8")
                    diff.write_text(
                        f"+++ b/{filename}\n@@ -0,0 +1,{len(contents.splitlines())} @@\n",
                        encoding="utf-8",
                    )
                    result = run_reporter(args)
                    self.assertEqual(
                        result.returncode,
                        int(has_functions),
                        result.stdout + result.stderr,
                    )
                    doc = json.loads(out.read_text(encoding="utf-8"))
                    self.assertEqual(
                        doc["status"], "not-ready" if has_functions else "pass"
                    )
                    self.assertEqual(
                        doc["unattributedFiles"], [filename] if has_functions else []
                    )
                    self.assertEqual(
                        doc["nonExecutableFiles"], [] if has_functions else [filename]
                    )
                    self.assertEqual(doc["noExecutableChanges"], not has_functions)

    def test_empty_profile_beside_valid_mapping_is_missing_for_production(self):
        with tempfile.TemporaryDirectory(prefix="rust-cov-missing-") as d:
            root = Path(d)
            changed = "server/crates/contracts/src/changed.rs"
            other = "server/crates/contracts/src/other.rs"
            source = root / changed
            source.parent.mkdir(parents=True)
            source.write_text("pub fn run() -> u8 { 1 }\n")
            diff = root / "changes.diff"
            diff.write_text(f"+++ b/{changed}\n@@ -0,0 +1,1 @@\n")
            profile = root / "coverage.json"
            good = root / "good.info"
            out = root / "report.json"
            good.write_text(f"SF:{other}\nDA:1,1\nend_of_record\n")
            args = [
                "--root",
                str(root),
                "--diff-file",
                str(diff),
                "--config",
                str(ROOT / "config/rust-coverage-exclusions.json"),
                "--fail-missing",
                "--output",
                str(out),
                "--coverage",
                str(good),
                str(profile),
            ]
            # Empty records and gap-only segments cannot establish coverage.
            for data in (
                json.dumps(llvm_cov_doc([llvm_file(changed, [])])),
                json.dumps(
                    llvm_cov_doc([llvm_file(changed, [[1, 1, 0, True, True, True]])])
                ),
                f"SF:{changed}\nend_of_record\n",
            ):
                with self.subTest(data=data):
                    profile.write_text(data)
                    res = run_reporter(args)
                    self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                    report = json.loads(out.read_text())
                    self.assertEqual(report["status"], "not-ready")
                    self.assertEqual(report["unattributedFiles"], [changed])
                    self.assertFalse(report["noExecutableChanges"])

            # Coverage from another shard can supply the missing mapping.
            # A mapped zero is a real missed line, not an absent profile.
            good.write_text(f"SF:{changed}\nDA:1,0\nend_of_record\n")
            res = run_reporter(args)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            report = json.loads(out.read_text())
            self.assertEqual(report["unattributedFiles"], [])
            self.assertEqual(report["executableLines"], 1)
            self.assertEqual(report["coveredLines"], 0)

    def test_declaration_only_cfg_test_addition_is_not_unattributed(self):
        real_cfg = ROOT / "config/rust-coverage-exclusions.json"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            lib = tmp / "server/crates/contracts/src/lib.rs"
            lib.parent.mkdir(parents=True)
            lib.write_text(
                "pub mod ids;\n\n// trailing comment\n#[cfg(test)]\nmod proptest_test;\n",
                encoding="utf-8",
            )
            diff = tmp / "changes.diff"
            diff.write_text(
                "+++ b/server/crates/contracts/src/lib.rs\n@@ -1,0 +2,4 @@\n",
                encoding="utf-8",
            )
            cov = tmp / "cov.json"
            cov.write_text(
                json.dumps(
                    {
                        "data": [
                            {
                                "files": [
                                    {
                                        "filename": "server/crates/contracts/src/ids.rs",
                                        "segments": [[1, 1, 1, True, True, False]],
                                    }
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            out = tmp / "out.json"
            res = subprocess.run(
                [
                    sys.executable,
                    str(REPORTER),
                    "--root",
                    str(tmp),
                    "--diff-file",
                    str(diff),
                    "--coverage",
                    str(cov),
                    "--config",
                    str(real_cfg),
                    "--mode",
                    "enforce",
                    "--output",
                    str(out),
                ],
                cwd=str(tmp),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["status"], "pass")
            self.assertEqual(doc["unattributedFiles"], [])
            self.assertTrue(doc["noExecutableChanges"])


if __name__ == "__main__":
    unittest.main()

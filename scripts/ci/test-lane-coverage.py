#!/usr/bin/env python3
"""Exercise the shipped wrapper and exporter against real instrumented Rust tests."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CI = Path(__file__).resolve().parent
WRAPPER = CI.parent / "nextest-cov-wrapper.sh"
EXPORTER = CI / "export-rust-shard-coverage.py"


class Coverage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        src = cls.root / "server/crates/sample/src/lib.rs"
        src.parent.mkdir(parents=True)
        src.write_text(
            "pub fn square(n: i32) -> i32 { n * n }\n"
            "#[test] fn positive() { assert_eq!(square(4), 16); }\n"
            "#[test] fn negative() { assert_eq!(square(-2), 4); }\n"
        )
        cls.binary = cls.root / "target/debug/deps/testbin"
        cls.binary.parent.mkdir(parents=True)
        subprocess.run(
            ["rustc", "--test", "-C", "instrument-coverage", src, "-o", cls.binary],
            check=True,
        )
        host = next(
            line.split(": ")[1]
            for line in subprocess.check_output(
                ["rustc", "-vV"], text=True
            ).splitlines()
            if line.startswith("host: ")
        )
        sysroot = subprocess.check_output(
            ["rustc", "--print", "sysroot"], text=True
        ).strip()
        cls.profdata = Path(sysroot) / "lib/rustlib" / host / "bin/llvm-profdata"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.profiles = self.tmp / "profiles"
        self.profiles.mkdir()
        self.env = dict(
            os.environ,
            LANE_SHARD_COVERAGE_PROF_DIR=str(self.profiles),
            LANE_LLVM_PROFDATA=str(self.profdata),
            NEXTEST_RUN_ID="lane-smoke",
            NEXTEST_BINARY_ID="setjoin-sample",
            NEXTEST_TEST_NAME="positive",
            NEXTEST_ATTEMPT="1",
        )
        self.env.pop("LANE_LLVM_COV", None)

    def invoke(self, *command, error=None, rc=None):
        result = subprocess.run(
            command,
            env=self.env,
            cwd=self.tmp,
            capture_output=True,
            text=True,
            check=False,
        )
        if rc is not None:
            self.assertEqual(result.returncode, rc, result.stdout + result.stderr)
        if error:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
        elif rc is None:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def profile(self, name="positive", error=None):
        self.env["NEXTEST_TEST_NAME"] = name
        self.invoke("bash", WRAPPER, self.binary, "--exact", name, error=error)
        key = hashlib.sha256(f"setjoin-sample|{name}".encode()).hexdigest()[:32]
        return self.profiles / (key + ".profdata")

    def test_one_profile_per_successful_selector_no_retries_or_overwrite(self):
        path = self.profile()
        original = path.read_bytes()
        self.assertTrue(original)
        self.profile(error="duplicate")
        self.assertEqual(path.read_bytes(), original)
        self.env["NEXTEST_ATTEMPT"] = "2"
        self.profile("negative", error="attempt")
        self.assertEqual(list(self.profiles.iterdir()), [path])

    def test_noncoverage_and_failed_children_propagate_their_own_exit_status(self):
        self.invoke("bash", WRAPPER, "bash", "-c", "exit 23", rc=23)
        del self.env["LANE_SHARD_COVERAGE_PROF_DIR"]
        self.invoke("bash", WRAPPER, "true")
        self.invoke("bash", WRAPPER, "bash", "-c", "exit 17", rc=17)
        self.assertEqual(list(self.profiles.iterdir()), [])

    def test_missing_selector_or_profile_and_tool_failures_do_not_publish(self):
        for name in ("NEXTEST_RUN_ID", "NEXTEST_BINARY_ID", "NEXTEST_TEST_NAME"):
            with self.subTest(name=name):
                old = self.env.pop(name)
                self.invoke("bash", WRAPPER, "true", error=name)
                self.env[name] = old
        self.invoke("bash", WRAPPER, "true", error="profraw")
        self.invoke(
            "bash", WRAPPER, "bash", "-c", 'touch "$LLVM_PROFILE_FILE"', error="profraw"
        )
        self.env["LANE_LLVM_PROFDATA"] = "/bin/false"
        self.profile(error="merge failed")
        self.env["LANE_LLVM_PROFDATA"] = "/bin/true"
        self.profile(error="empty")
        self.env["LANE_LLVM_PROFDATA"] = str(self.tmp / "absent")
        self.profile(error="llvm-profdata")
        self.assertEqual(list(self.profiles.iterdir()), [])

    def export(self, names, *args, error=None, binaries=None):
        listing = self.tmp / "lane-list.json"
        binaries_path = self.tmp / "binaries.json"
        doc = {
            "test-count": len(names),
            "rust-suites": {
                "setjoin-sample": {
                    "binary-id": "setjoin-sample",
                    "binary-path": str(self.binary),
                    "status": "listed",
                    "testcases": {
                        name: {
                            "kind": "test",
                            "ignored": False,
                            "filter-match": {"status": "matches"},
                        }
                        for name in names
                    },
                }
            },
        }
        listing.write_text(json.dumps(doc))
        binaries_path.write_text(
            json.dumps(
                {"setjoin-sample": str(self.binary)} if binaries is None else binaries
            )
        )
        output = self.tmp / "rust-coverage.json"
        self.invoke(
            sys.executable,
            EXPORTER,
            "--lane-list",
            listing,
            "--shard",
            "1/1",
            "--binaries",
            binaries_path,
            "--prof-dir",
            self.profiles,
            "--output",
            output,
            *args,
            error=error,
        )
        if error is None:
            return json.loads(output.read_text())["data"][0]["files"]
        self.assertFalse(output.exists())
        self.assertTrue(self.profiles.is_dir())

    def test_single_and_batched_profiles_produce_real_rust_line_hits(self):
        self.profile()
        single = self.export(["positive"])
        self.assertTrue(
            single[0]["filename"].endswith("/server/crates/sample/src/lib.rs")
        )
        self.assertTrue(
            any(seg[0] == 1 and seg[2] == 1 for seg in single[0]["segments"])
        )
        self.profile("negative")
        batch = self.export(["positive", "negative"], "--clean")
        self.assertTrue(
            any(seg[0] == 1 and seg[2] == 2 for seg in batch[0]["segments"])
        )
        self.assertFalse(self.profiles.exists())

    def test_missing_extra_empty_or_corrupt_profiles_survive_failed_export(self):
        good = self.profile()
        both = ["positive", "negative"]
        self.export(both, "--clean", error="missing")
        self.export(["negative"], "--clean", error="missing")
        bad = self.profile("negative")
        self.export(["positive"], "--clean", error="unexpected")
        bad.write_bytes(b"")
        self.export(both, "--clean", error="empty")
        bad.write_bytes(b"corrupt")
        self.export(both, "--clean", error="merge failed")
        self.assertTrue(good.stat().st_size)
        self.assertEqual(bad.read_bytes(), b"corrupt")

    def test_binary_map_real_executables_and_successful_llvm_export_are_required(self):
        self.profile()
        self.export(["positive"], "--clean", error="binary map", binaries={})
        self.export(
            ["positive"],
            "--clean",
            error="binary map",
            binaries={"setjoin-sample": "/absent"},
        )
        self.binary = self.tmp / "missing"
        self.export(["positive"], "--clean", error="missing executable")
        del self.binary
        self.env["LANE_LLVM_COV"] = "/bin/false"
        self.export(["positive"], "--clean", error="llvm-cov export failed")
        self.env["LANE_LLVM_COV"] = "/bin/true"
        self.export(["positive"], "--clean", error="invalid coverage JSON")
        self.env["LANE_LLVM_COV"] = str(self.tmp / "fake-cov")
        fixture = Path(self.env["LANE_LLVM_COV"])
        fixture.write_text('#!/bin/sh\necho \'{"data":[{"files":[]}]}\'\n')
        fixture.chmod(0o755)
        self.export(["positive"], "--clean", error="missing LLVM coverage files")
        self.assertFalse(any(self.tmp.glob(".rust-coverage.*")))


if __name__ == "__main__":
    unittest.main()

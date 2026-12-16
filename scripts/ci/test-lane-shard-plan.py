#!/usr/bin/env python3
"""Public contract for the hosted nextest shard planner."""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import tomllib

SCRIPT = Path(__file__).with_name("lane-shard-plan.py")


def build_list(binaries):
    return {
        "test-count": sum(len(names) for names in binaries.values()),
        "rust-suites": {
            binary: {
                "status": "listed",
                "binary-id": binary,
                "binary-path": f"/target/debug/deps/{binary}",
                "testcases": {
                    name: {
                        "kind": "test",
                        "ignored": False,
                        "filter-match": {"status": "matches"},
                    }
                    for name in names
                },
            }
            for binary, names in binaries.items()
        },
    }


class Plan(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "lane-list.json"
        self.binaries = {
            "setjoin-auth": ["unit::success", "unit::deny"],
            "setjoind::bin/setjoind": ["unit::success"],
            "setjoind::suite_misc": ["nested::success", "unit::success"],
        }
        self.path.write_text(json.dumps(build_list(self.binaries)))

    def plan(self, *args, error=None):
        result = subprocess.run(
            [sys.executable, SCRIPT, "--lane-list", self.path, *args],
            capture_output=True,
            text=True,
            check=False,
        )
        if error is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn(error, result.stderr)
        return result.stdout

    def filter_for(self, shard):
        self.plan("--shard", shard, "--out-dir", self.root)
        return tomllib.loads((self.root / "shard-filter.toml").read_text())["profile"][
            "lane"
        ]["default-filter"]

    def test_balanced_partition_is_exact_across_binaries(self):
        self.assertIn("5 tests", self.plan("--validate", "--shards", "2"))
        selectors = [(b, name) for b, names in self.binaries.items() for name in names]
        planned = []
        for k in (1, 2):
            expr = self.filter_for(f"{k}/2")
            matches = []
            for binary, pattern in re.findall(
                r"binary_id\(=([^)]+)\) & test\(/(.+?)/\)", expr
            ):
                matches.extend(
                    t for t in selectors if t[0] == binary and re.search(pattern, t[1])
                )
            self.assertEqual(len(matches), 3 if k == 1 else 2)
            planned.extend(matches)
        self.assertCountEqual(planned, selectors)

    def test_only_the_catalog_probe_shard_fetches_offline_build_inputs(self):
        package = "setjoin-schema::migration_catalog"
        case = "external_manifest_rescans_backdated_checkouts_with_a_shared_target"
        tests = {package: [case, f"other::{case}"], "other": [case]}
        self.path.write_text(json.dumps(build_list(tests)))
        plan = self.root / "shard-cargo.txt"
        # Reuse the directory so both positive and negative plans must overwrite it.
        results = []
        for k in (1, 2, 3, 1):
            expr = self.filter_for(f"{k}/3")
            expected = (
                "catalog-probe"
                if f"binary_id(={package}) & test(/^(?:{case})$/)" in expr
                else "none"
            )
            self.assertEqual(plan.read_text().strip(), expected)
            results.append(expected)
        self.assertCountEqual(results[:3], ["none", "none", "catalog-probe"])

    def test_unfiltered_build_list_rejects_missing_or_ambiguous_assignments(self):
        self.path.write_text('{"rust-suites":{},"rust-suites":{}}')
        self.plan("--validate", error="duplicate JSON key")
        valid = json.dumps(build_list(self.binaries))
        for before, after, why in (
            ('"unit::deny":', '"unit::deny": {}, "unit::deny":', "duplicate JSON key"),
            ('"unit::deny"', '""', "test name"),
            ('"binary-id": "setjoin-auth"', '"binary-id": "other"', "binary-id"),
            ('"status": "listed"', '"status": "skipped"', "suite status"),
            ('"testcases": {', '"testcases": null, "x": {', "testcases"),
            ('"ignored": false', '"ignored": true', "ignored"),
            ('"ignored": false', '"ignored": 0', "ignored"),
            ('"ignored": false, ', "", "ignored"),
            ('"filter-match"', '"missing"', "filter-match"),
            ('"matches"', '"mismatch"', "filter-match"),
            ('"test-count": 5', '"test-count": 4', "test-count"),
            (
                '"binary-path": "/target/debug/deps/setjoin-auth"',
                '"binary-path": ""',
                "binary-path",
            ),
        ):
            with self.subTest(why=why, before=before):
                self.path.write_text(valid.replace(before, after, 1))
                self.plan("--validate", "--shards", "2", error=why)
        self.path.write_text(json.dumps(build_list({"empty::target": []})))
        self.plan("--validate", error="zero runnable")

    def test_every_shard_is_nonempty_and_in_range(self):
        for bad in ("0/2", "3/2", "1/0", "1/-1", "01/3", "1/2/3"):
            self.plan("--shard", bad, "--out-dir", self.root, error="K/N")
        for bad in ("0", "-1", "6", "13"):
            self.plan("--validate", "--shards", bad, error="shard count")

    def test_large_suite_permutations_preserve_bounded_anchored_filters(self):
        names = [f"mod::test_{i}" for i in range(16000)] + ["mod::a+b.c(d)[e]/f"]
        self.path.write_text(json.dumps(build_list({"setjoin-auth::suite": names})))
        self.assertIn("spread=1", self.plan("--validate", "--shards", "8"))
        expr = self.filter_for("1/1")
        self.assertIn(r"mod::a\+b\.c\(d\)\[e\]\/f", expr)
        chunks = re.findall(r"test\(/(\^\(\?:.+?\)\$)/\)", expr)
        self.assertEqual(len(chunks), 81)
        self.assertTrue(all(chunk.count("|") < 200 for chunk in chunks))
        first = self.filter_for("4/8")
        self.path.write_text(
            json.dumps(build_list({"setjoin-auth::suite": names[::-1]}))
        )
        self.assertEqual(self.filter_for("4/8"), first)


if __name__ == "__main__":
    unittest.main()

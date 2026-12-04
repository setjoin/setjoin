#!/usr/bin/env python3
"""Unit tests for pure helper logic in check-sql-fk-partition-hygiene.py (#715)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
mod = __import__("check-sql-fk-partition-hygiene")


class SqlFkPartitionHygieneUnitTests(unittest.TestCase):
    def test_parse_pg_int_array_variants(self) -> None:
        self.assertEqual(mod.parse_pg_int_array("{3}"), [3])
        self.assertEqual(mod.parse_pg_int_array("[0:1]={1,2}"), [1, 2])
        self.assertEqual(mod.parse_pg_int_array("{}"), [])
        with self.assertRaises(ValueError):
            mod.parse_pg_int_array("1,2")

    def test_format_fk_fingerprint(self) -> None:
        self.assertEqual(
            mod.format_fk_fingerprint(
                "public",
                "messages",
                "messages_mailbox_id_fkey",
                "mailbox_id",
                "public",
                "mailboxes",
            ),
            "messages.messages_mailbox_id_fkey (mailbox_id) -> mailboxes",
        )
        self.assertEqual(
            mod.format_fk_fingerprint(
                "custom", "child", "child_fk", "a, b", "other", "parent"
            ),
            "custom.child.child_fk (a, b) -> other.parent",
        )

    def test_is_fk_covered_semantics(self) -> None:
        # Single-column leading prefix
        self.assertTrue(mod.is_fk_covered([2], [[2], [2, 5]]))
        self.assertTrue(mod.is_fk_covered([2], [[2, 5]]))
        self.assertFalse(mod.is_fk_covered([2], [[5, 2]]))
        # Expression index position (0) cannot cover column FK
        self.assertFalse(mod.is_fk_covered([2], [[0, 2]]))
        # Multi-column FK: leading permutation covers; split column or duplicate does not
        self.assertTrue(mod.is_fk_covered([2, 4], [[4, 2, 7]]))
        self.assertFalse(mod.is_fk_covered([2, 4], [[2, 7, 4]]))
        self.assertFalse(mod.is_fk_covered([2, 4], [[2, 2, 4]]))
        self.assertFalse(mod.is_fk_covered([2], []))

    def test_load_baseline_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "baseline.json"
            p.write_text(
                json.dumps({"unindexed_fk_count": 2, "unindexed_fks": ["a", "b"]}),
                encoding="utf-8",
            )
            self.assertEqual(mod.load_baseline(p), ["a", "b"])

            # Unsorted rejected
            p.write_text(
                json.dumps({"unindexed_fk_count": 2, "unindexed_fks": ["b", "a"]}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                mod.load_baseline(p)

            # Duplicate rejected
            p.write_text(
                json.dumps({"unindexed_fk_count": 2, "unindexed_fks": ["a", "a"]}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                mod.load_baseline(p)

            # Count mismatch rejected
            p.write_text(
                json.dumps({"unindexed_fk_count": 99, "unindexed_fks": ["a", "b"]}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                mod.load_baseline(p)

    def test_evaluate_ratchet(self) -> None:
        new_fks, stale_fks = mod.evaluate_ratchet(["a", "c"], ["a", "b"])
        self.assertEqual(new_fks, ["c"])
        self.assertEqual(stale_fks, ["b"])


if __name__ == "__main__":
    unittest.main()

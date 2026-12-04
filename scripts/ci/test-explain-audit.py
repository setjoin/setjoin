#!/usr/bin/env python3
"""Deterministic unit & planted-defect self-test for scripts/ci/explain-audit.py."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUDIT_SCRIPT = ROOT / "scripts" / "ci" / "explain-audit.py"

EXPECTED_PARTITIONED_TABLES = (
    "messages",
    "audit_log",
    "auth_attempts",
    "mailbox_audit_log",
    "message_tags",
    "message_trace",
    "login_events",
)


def load_audit_module():
    if not AUDIT_SCRIPT.is_file():
        raise FileNotFoundError(f"missing explain-audit module: {AUDIT_SCRIPT}")
    spec = importlib.util.spec_from_file_location("explain_audit", AUDIT_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load spec from {AUDIT_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["explain_audit"] = mod
    spec.loader.exec_module(mod)
    return mod


class ExplainAuditUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = load_audit_module()

    def test_covers_all_seven_partitioned_tables(self) -> None:
        probe_tables = {probe.table for probe in self.mod.PROBES}
        self.assertEqual(probe_tables, set(EXPECTED_PARTITIONED_TABLES))
        self.assertEqual(
            set(self.mod.PARTITIONED_TABLES), set(EXPECTED_PARTITIONED_TABLES)
        )

    def test_accepts_pruned_index_scan_plan(self) -> None:
        plan_doc = [
            {
                "Plan": {
                    "Node Type": "Limit",
                    "Plans": [
                        {
                            "Node Type": "Index Scan",
                            "Scan Direction": "Forward",
                            "Index Name": "messages_mailbox_folder_idx",
                            "Relation Name": "messages_2026_12",
                        }
                    ],
                }
            }
        ]
        result = self.mod.evaluate_probe(
            "messages_mailbox_folder_recent",
            "messages",
            "messages_2026_12",
            plan_doc,
        )
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["seq_scans"], [])
        self.assertEqual(result["index_scans"], ["messages_2026_12"])

    def test_rejects_planted_seq_scan_on_partition(self) -> None:
        plan_doc = [
            {
                "Plan": {
                    "Node Type": "Limit",
                    "Plans": [
                        {
                            "Node Type": "Sort",
                            "Plans": [
                                {
                                    "Node Type": "Seq Scan",
                                    "Relation Name": "audit_log_2026_12",
                                }
                            ],
                        }
                    ],
                }
            }
        ]
        result = self.mod.evaluate_probe(
            "audit_log_user_recent",
            "audit_log",
            "audit_log_2026_12",
            plan_doc,
        )
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(
            any(
                "UNEXPECTED_SEQ_SCAN" in f and "audit_log_2026_12" in f
                for f in result["findings"]
            ),
            f"expected UNEXPECTED_SEQ_SCAN finding, got {result['findings']!r}",
        )

    def test_rejects_default_or_unpruned_partition_scan(self) -> None:
        plan_doc = [
            {
                "Plan": {
                    "Node Type": "Append",
                    "Plans": [
                        {
                            "Node Type": "Index Scan",
                            "Index Name": "message_tags_tag_idx",
                            "Relation Name": "message_tags_2026_12",
                        },
                        {
                            "Node Type": "Index Scan",
                            "Index Name": "message_tags_default_tag_idx",
                            "Relation Name": "message_tags_default",
                        },
                    ],
                }
            }
        ]
        result = self.mod.evaluate_probe(
            "message_tags_by_tag_recent",
            "message_tags",
            "message_tags_2026_12",
            plan_doc,
        )
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(
            any(
                "UNPRUNED_PARTITION" in f and "message_tags_default" in f
                for f in result["findings"]
            ),
            f"expected UNPRUNED_PARTITION finding, got {result['findings']!r}",
        )

    def test_accepts_bitmap_index_heap_scan_on_expected_partition(self) -> None:
        plan_doc = [
            {
                "Plan": {
                    "Node Type": "Limit",
                    "Plans": [
                        {
                            "Node Type": "Sort",
                            "Plans": [
                                {
                                    "Node Type": "Bitmap Heap Scan",
                                    "Relation Name": "login_events_2026_12",
                                    "Plans": [
                                        {
                                            "Node Type": "Bitmap Index Scan",
                                            "Index Name": "login_events_user_time_idx",
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            }
        ]
        result = self.mod.evaluate_probe(
            "login_events_user_recent",
            "login_events",
            "login_events_2026_12",
            plan_doc,
        )
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["findings"], [])

    def test_renders_markdown_summary_and_json_report(self) -> None:
        report = {
            "status": "FAIL",
            "rows_per_table": 5000,
            "probes": [
                {
                    "name": "messages_mailbox_folder_recent",
                    "table": "messages",
                    "status": "PASS",
                    "node_types": ["Limit", "Index Scan"],
                    "scanned_relations": ["messages_2026_12"],
                    "seq_scans": [],
                    "index_scans": ["messages_2026_12"],
                    "findings": [],
                },
                {
                    "name": "audit_log_user_recent",
                    "table": "audit_log",
                    "status": "FAIL",
                    "node_types": ["Seq Scan"],
                    "scanned_relations": ["audit_log_2026_12"],
                    "seq_scans": ["audit_log_2026_12"],
                    "index_scans": [],
                    "findings": ["UNEXPECTED_SEQ_SCAN: relation=audit_log_2026_12"],
                },
            ],
        }
        md = self.mod.render_markdown_summary(report)
        self.assertIn("messages_mailbox_folder_recent", md)
        self.assertIn("audit_log_user_recent", md)
        self.assertIn("UNEXPECTED_SEQ_SCAN", md)
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "report.json"
            out_path.write_text(json.dumps(report), encoding="utf-8")
            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["status"], "FAIL")

    def test_rejects_vacuous_result_only_plan_when_partition_expected(self) -> None:
        plan_doc = [
            {
                "Plan": {
                    "Node Type": "Limit",
                    "Plans": [
                        {
                            "Node Type": "Result",
                        }
                    ],
                }
            }
        ]
        result = self.mod.evaluate_probe(
            "messages_mailbox_folder_recent",
            "messages",
            "messages_2026_12",
            plan_doc,
        )
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(
            any(
                "MISSING_EXPECTED_PARTITION" in f and "messages_2026_12" in f
                for f in result["findings"]
            ),
            f"expected MISSING_EXPECTED_PARTITION finding, got {result['findings']!r}",
        )


if __name__ == "__main__":
    unittest.main()

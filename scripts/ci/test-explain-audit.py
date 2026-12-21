#!/usr/bin/env python3
"""Deterministic unit & planted-defect self-test for scripts/ci/explain-audit.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
AUDIT_SCRIPT = ROOT / "scripts" / "ci" / "explain-audit.py"

EXPECTED_PARTITIONED_TABLES = (
    "messages",
    "agent_audit_log",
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

    def test_covers_all_eight_partitioned_tables(self) -> None:
        probe_tables = {probe.table for probe in self.mod.PROBES}
        self.assertEqual(probe_tables, set(EXPECTED_PARTITIONED_TABLES))
        self.assertEqual(
            set(self.mod.PARTITIONED_TABLES), set(EXPECTED_PARTITIONED_TABLES)
        )

    def test_binds_distinct_fixture_ids_and_half_open_month(self) -> None:
        # V001 trg_message_tags_primary_sync puts the primary tag in folder_id.
        # The agent audit index instead starts with user_id.
        start, end = "2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z"
        cases = self.mod.build_probes(start, end, mailbox_id=41, tag_id=127, user_id=83)
        by_table = {probe.table: probe.query_sql for probe in cases}
        self.assertEqual(len(cases), len(EXPECTED_PARTITIONED_TABLES))
        folder = by_table["messages"]
        self.assertIn("mailbox_id = 41 ", folder)
        self.assertIn("folder_id = 127 ", folder)
        audit = by_table["agent_audit_log"]
        self.assertIn("FROM public.agent_audit_log ", audit)
        self.assertIn("user_id = 83 ", audit)
        self.assertIn("ORDER BY occurred_at DESC", audit)
        for sql in by_table.values():
            self.assertIn(f">= '{start}'::timestamptz", sql)
            self.assertIn(f"< '{end}'::timestamptz", sql)

    def test_agent_plan_needs_one_pruned_indexed_partition(self) -> None:
        table = "agent_audit_log"
        expected = f"{table}_2026_12"
        good = {"Node Type": "Index Scan", "Relation Name": expected}
        for node, result in (
            (good, "PASS"),
            ({"Node Type": "Result"}, "FAIL"),
            ({"Node Type": "Seq Scan", "Relation Name": expected}, "FAIL"),
            *(
                (
                    {
                        "Node Type": "Append",
                        "Plans": [good, {**good, "Relation Name": other}],
                    },
                    "FAIL",
                )
                for other in ("agent_audit_log_default", "agent_audit_log_2027_01")
            ),
        ):
            with self.subTest(node=node):
                case = self.mod.evaluate_probe(
                    "agent", table, expected, [{"Plan": node}]
                )
                self.assertEqual(case["status"], result)

    def test_invalid_volume_fails_before_database_access(self) -> None:
        for extra in ([], ["--skip-seed"]):
            for count in ("-1", "0", "1.5", "50001"):
                with (
                    self.subTest(count=count, extra=extra),
                    mock.patch.object(self.mod, "run_psql") as db,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    with self.assertRaises(SystemExit) as failure:
                        self.mod.main(["--rows-per-table", count, *extra])
                    self.assertEqual(failure.exception.code, 2)
                    db.assert_not_called()
            for count in ("1", "5000", "50000"):
                args = self.mod.parse_args(["--rows-per-table", count, *extra])
                self.assertEqual(args.rows_per_table, int(count))

    def audit_fixture(
        self,
        *,
        answer: str = "t",
        extra_table: bool = False,
        missing_table: bool = False,
        drop_probe: bool = False,
        duplicate_probe: bool = False,
    ) -> dict:
        tables = set(EXPECTED_PARTITIONED_TABLES)
        if extra_table:
            tables.add("future_log")
        if missing_table:
            tables.discard("agent_audit_log")
        build = self.mod.build_probes

        def cases(*args, **kwargs):
            items = build(*args, **kwargs)
            if drop_probe:
                return items[1:]
            if duplicate_probe:
                return (*items, items[0])
            return items

        def database(_dsn: str, sql: str) -> str:
            if sql.startswith("SELECT EXISTS"):
                return answer if "FROM public.messages " in sql else "t"
            self.assertTrue(sql.startswith("EXPLAIN (FORMAT JSON) "))
            name = next(t for t in tables if f"FROM public.{t} " in sql)
            plan = {
                "Node Type": "Index Scan",
                "Relation Name": f"{name}_2026_12",
            }
            return json.dumps([{"Plan": plan}])

        with (
            mock.patch.object(self.mod, "datetime") as clock,
            mock.patch.object(self.mod, "run_psql", side_effect=database),
            mock.patch.object(self.mod, "build_probes", side_effect=cases),
            mock.patch.object(self.mod, "resolve_seed_ids", return_value=(41, 127, 83)),
            mock.patch.object(
                self.mod, "list_live_partitioned_tables", return_value=sorted(tables)
            ),
            mock.patch.object(self.mod, "seed_synthetic_volume") as seed,
        ):
            clock.now.return_value = datetime(2026, 12, 20, tzinfo=UTC)
            result = self.mod.run_audit("fixture", 5000, True)
            seed.assert_not_called()
            return result

    def test_empty_sample_survives_both_reports_even_with_index(self) -> None:
        self.assertEqual(self.audit_fixture()["status"], "PASS")
        for answer in ("f", "", "unexpected"):
            with self.subTest(answer=answer):
                result = self.audit_fixture(answer=answer)
                self.assertEqual(result["status"], "FAIL")
                parsed = json.loads(json.dumps(result))
                failed = [p for p in parsed["probes"] if p["status"] == "FAIL"]
                self.assertEqual([p["table"] for p in failed], ["messages"])
                self.assertIn("EMPTY_SAMPLE", failed[0]["findings"])
                self.assertIn("EMPTY_SAMPLE", self.mod.render_markdown_summary(result))

    def test_live_catalog_must_match_each_probe_exactly_once(self) -> None:
        for defect in ("extra_table", "missing_table", "drop_probe", "duplicate_probe"):
            with self.subTest(defect=defect):
                report = self.audit_fixture(**{defect: True})
                self.assertEqual(report["status"], "FAIL")
                self.assertTrue(report["uncovered_partitioned_tables"])

    def test_job_uses_pinned_disposable_database_and_bounded_reports(self) -> None:
        # #797 and CI-RUNNERS.md. Read just the database job; another job's
        # grant or cleanup cannot satisfy this check.
        workflow = ROOT / ".github/workflows/weekly-assurance.yml"
        text = workflow.read_text(encoding="utf-8")
        job = text.split("\n  postgres-explain-audit:\n", 1)[1]
        job = re.split(r"\n  [\w-]+:\s*\n", job, maxsplit=1)[0]
        steps = re.split(r"\n      - ", job)
        header = steps[0]
        perms = re.findall(r"(?m)^      ([\w-]+): (read|write|none)$", header)
        self.assertCountEqual(perms, [("contents", "read"), ("packages", "read")])
        self.assertIn("LANE_JOB_TAG: weekly-explain", header)
        (checkout,) = (step for step in steps if "uses: actions/checkout@" in step)
        self.assertIn("persist-credentials: false", checkout)
        (setup,) = (
            step for step in steps if "uses: ./.github/actions/lane-setup" in step
        )
        self.assertIn("postgres: 'true'", setup)
        (run,) = (step for step in steps if "bash scripts/load-test-schema.sh" in step)
        self.assertLess(steps.index(setup), steps.index(run))
        (checks,) = (step for step in steps if "explain-audit.py --self-test" in step)
        self.assertIn('--rows-per-table "$EXPLAIN_ROWS"', checks)
        self.assertLess(steps.index(checks), steps.index(setup))
        self.assertIn("DB_HOST=127.0.0.1", run)
        self.assertIn('DB_PORT="$LANE_PG_PORT"', run)
        self.assertIn("DB_NAME=mailserver_e2e_explain_audit", run)
        self.assertIn("TEST_DB_DSN", run)
        self.assertNotIn("--dsn", run)
        self.assertNotIn("postgres:17", job)
        self.assertNotIn("$REPORT_DIR/dbload.log", run)
        (cleanup,) = (step for step in steps if "docker rm " in step)
        self.assertIn("if: always()", cleanup)
        self.assertIn("LANE_PG_CONTAINER", cleanup)
        self.assertIn("setjoin-lane-pg-", cleanup)
        self.assertIn("setjoin-lane-run", cleanup)
        self.assertLess(cleanup.index("inspect"), cleanup.index("docker stop"))
        self.assertLess(cleanup.index("docker stop"), cleanup.index("docker rm "))
        (upload,) = (step for step in steps if "uses: actions/upload-artifact@" in step)
        self.assertIn("if: always()", upload)
        self.assertIn("if-no-files-found: error", upload)
        self.assertIn("retention-days: 14", upload)
        paths = upload.split("path: |\n", 1)[1]
        self.assertCountEqual(
            [
                line.strip()
                for line in paths.splitlines()
                if line.startswith("            ")
            ],
            [
                "${{ runner.temp }}/explain-reports/explain-audit.json",
                "${{ runner.temp }}/explain-reports/explain-audit.md",
            ],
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

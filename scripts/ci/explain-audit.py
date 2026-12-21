#!/usr/bin/env python3
"""Synthetic-volume PostgreSQL EXPLAIN audit for partitioned tables (#716).

Seeds synthetic volume into a disposable PostgreSQL database, runs ANALYZE on
all eight partitioned tables, executes production-shape EXPLAIN (FORMAT JSON) probes,
and flags unexpected sequential scans or unpruned partition scans.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

PARTITIONED_TABLES = (
    "messages",
    "agent_audit_log",
    "audit_log",
    "auth_attempts",
    "mailbox_audit_log",
    "message_tags",
    "message_trace",
    "login_events",
)

INDEX_SCAN_NODES = frozenset(
    {
        "Index Scan",
        "Index Only Scan",
        "Bitmap Index Scan",
    }
)


@dataclass(frozen=True)
class ExplainProbe:
    name: str
    table: str
    partition_key: str
    query_sql: str


def build_probes(
    win_start: str,
    win_end: str,
    *,
    mailbox_id: int = 1,
    tag_id: int = 1,
    user_id: int = 1,
) -> tuple[ExplainProbe, ...]:
    """Build production-shape EXPLAIN probes across all eight partitioned tables."""
    return (
        ExplainProbe(
            name="messages_mailbox_folder_recent",
            table="messages",
            partition_key="received_at",
            query_sql=(
                "SELECT id, subject, received_at "
                "FROM public.messages "
                f"WHERE mailbox_id = {mailbox_id} "
                # V001 synchronizes folder_id with the primary message tag.
                f"AND folder_id = {tag_id} "
                f"AND received_at >= '{win_start}'::timestamptz "
                f"AND received_at < '{win_end}'::timestamptz "
                "ORDER BY received_at DESC LIMIT 50"
            ),
        ),
        ExplainProbe(
            name="message_tags_by_tag_recent",
            table="message_tags",
            partition_key="received_at",
            query_sql=(
                "SELECT message_id, received_at, imap_uid "
                "FROM public.message_tags "
                f"WHERE tag_id = {tag_id} "
                f"AND received_at >= '{win_start}'::timestamptz "
                f"AND received_at < '{win_end}'::timestamptz "
                "ORDER BY received_at DESC LIMIT 50"
            ),
        ),
        ExplainProbe(
            name="mailbox_audit_log_mailbox_recent",
            table="mailbox_audit_log",
            partition_key="occurred_at",
            query_sql=(
                "SELECT id, action, occurred_at "
                "FROM public.mailbox_audit_log "
                f"WHERE mailbox_id = {mailbox_id} "
                f"AND occurred_at >= '{win_start}'::timestamptz "
                f"AND occurred_at < '{win_end}'::timestamptz "
                "ORDER BY occurred_at DESC LIMIT 50"
            ),
        ),
        ExplainProbe(
            name="agent_audit_log_user_recent",
            table="agent_audit_log",
            partition_key="occurred_at",
            query_sql=(
                "SELECT id, tool_or_action, outcome, occurred_at "
                "FROM public.agent_audit_log "
                f"WHERE user_id = {user_id} "
                f"AND occurred_at >= '{win_start}'::timestamptz "
                f"AND occurred_at < '{win_end}'::timestamptz "
                "ORDER BY occurred_at DESC, id DESC LIMIT 50"
            ),
        ),
        ExplainProbe(
            name="audit_log_user_recent",
            table="audit_log",
            partition_key="occurred_at",
            query_sql=(
                "SELECT id, event_type, occurred_at "
                "FROM public.audit_log "
                f"WHERE user_id = {user_id} "
                f"AND occurred_at >= '{win_start}'::timestamptz "
                f"AND occurred_at < '{win_end}'::timestamptz "
                "ORDER BY occurred_at DESC LIMIT 50"
            ),
        ),
        ExplainProbe(
            name="auth_attempts_ip_recent",
            table="auth_attempts",
            partition_key="occurred_at",
            query_sql=(
                "SELECT id, target_username, outcome, occurred_at "
                "FROM public.auth_attempts "
                "WHERE source_ip = '198.51.100.1'::inet "
                f"AND occurred_at >= '{win_start}'::timestamptz "
                f"AND occurred_at < '{win_end}'::timestamptz "
                "ORDER BY occurred_at DESC LIMIT 50"
            ),
        ),
        ExplainProbe(
            name="message_trace_from_addr_recent",
            table="message_trace",
            partition_key="occurred_at",
            query_sql=(
                "SELECT id, message_id, event, occurred_at "
                "FROM public.message_trace "
                "WHERE from_addr = 'sender-001@explain-audit.test' "
                f"AND occurred_at >= '{win_start}'::timestamptz "
                f"AND occurred_at < '{win_end}'::timestamptz "
                "ORDER BY occurred_at DESC LIMIT 50"
            ),
        ),
        ExplainProbe(
            name="login_events_user_recent",
            table="login_events",
            partition_key="occurred_at",
            query_sql=(
                "SELECT id, success, source_ip, occurred_at "
                "FROM public.login_events "
                f"WHERE user_id = {user_id} "
                f"AND occurred_at >= '{win_start}'::timestamptz "
                f"AND occurred_at < '{win_end}'::timestamptz "
                "ORDER BY occurred_at DESC LIMIT 50"
            ),
        ),
    )


PROBES = build_probes("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z")


def _walk_plan_nodes(node: dict[str, Any]) -> Iterable[dict[str, Any]]:
    yield node
    for child in node.get("Plans", []) or []:
        if isinstance(child, dict):
            yield from _walk_plan_nodes(child)


def _matches_target_table(relation: str, table: str) -> bool:
    return relation == table or relation.startswith(f"{table}_")


def inspect_plan_tree(
    plan_doc: list[dict[str, Any]], table: str
) -> dict[str, list[str]]:
    """Extract node types, scanned relations, seq scans, and index scans for `table`."""
    node_types: list[str] = []
    scanned_relations: list[str] = []
    seq_scans: list[str] = []
    index_scans: list[str] = []

    if not plan_doc or not isinstance(plan_doc[0], dict) or "Plan" not in plan_doc[0]:
        raise ValueError("invalid EXPLAIN JSON payload: missing root Plan object")

    root = plan_doc[0]["Plan"]
    for node in _walk_plan_nodes(root):
        ntype = str(node.get("Node Type", ""))
        if ntype:
            node_types.append(ntype)
        rel = node.get("Relation Name")
        if isinstance(rel, str) and _matches_target_table(rel, table):
            scanned_relations.append(rel)
            if ntype == "Seq Scan":
                seq_scans.append(rel)
            elif ntype in INDEX_SCAN_NODES or ntype == "Bitmap Heap Scan":
                index_scans.append(rel)
        elif ntype in INDEX_SCAN_NODES and not rel:
            # Bitmap Index Scan sits beneath Bitmap Heap Scan without duplicating Relation Name.
            index_scans.append(str(node.get("Index Name", ntype)))

    return {
        "node_types": node_types,
        "scanned_relations": sorted(set(scanned_relations)),
        "seq_scans": sorted(set(seq_scans)),
        "index_scans": sorted(set(index_scans)),
    }


def evaluate_probe(
    probe_name: str,
    table: str,
    expected_partition: str | None,
    plan_doc: list[dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate a single EXPLAIN JSON output for seq scans and unpruned partitions."""
    summary = inspect_plan_tree(plan_doc, table)
    findings: list[str] = []

    for rel in summary["seq_scans"]:
        findings.append(f"UNEXPECTED_SEQ_SCAN: relation={rel}")

    if expected_partition is not None:
        unexpected = [
            rel for rel in summary["scanned_relations"] if rel != expected_partition
        ]
        for rel in unexpected:
            findings.append(
                f"UNPRUNED_PARTITION: expected={expected_partition} scanned={rel}"
            )
        if expected_partition not in summary["scanned_relations"]:
            findings.append(
                f"MISSING_EXPECTED_PARTITION: expected={expected_partition} nodes={summary['node_types']}"
            )

    if (
        not summary["index_scans"]
        and not summary["seq_scans"]
        and "Result" not in summary["node_types"]
    ):
        findings.append(
            f"MISSING_INDEX_SCAN: table={table} nodes={summary['node_types']}"
        )

    status = "FAIL" if findings else "PASS"
    return {
        "name": probe_name,
        "table": table,
        "expected_partition": expected_partition,
        "status": status,
        "node_types": summary["node_types"],
        "scanned_relations": summary["scanned_relations"],
        "seq_scans": summary["seq_scans"],
        "index_scans": summary["index_scans"],
        "findings": findings,
    }


def render_markdown_summary(report: dict[str, Any]) -> str:
    """Render a concise GitHub step summary Markdown table."""
    lines = [
        "### Synthetic-Volume PostgreSQL EXPLAIN Audit",
        "",
        f"- **Overall status:** `{report['status']}`",
        f"- **Synthetic rows per table:** `{report['rows_per_table']}`",
    ]
    uncovered = report.get("uncovered_partitioned_tables") or []
    if uncovered:
        lines.append(f"- **Uncovered partitioned tables:** `{', '.join(uncovered)}`")
    lines.extend(
        [
            "",
            "| Probe | Partitioned Table | Status | Scanned Relations | Findings |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for probe in report["probes"]:
        scanned = (
            ", ".join(f"`{r}`" for r in probe["scanned_relations"]) or "_pruned-empty_"
        )
        findings = "; ".join(probe["findings"]) if probe["findings"] else "none"
        lines.append(
            f"| `{probe['name']}` | `{probe['table']}` | {probe['status']} | {scanned} | {findings} |"
        )
    lines.append("")
    return "\n".join(lines)


def _split_dsn_for_psql(dsn: str) -> tuple[str, dict[str, str]]:
    """Strip password from DSN argv and pass via PGPASSWORD env (R-SECRET-IN-ARGV)."""
    parts = urlsplit(dsn)
    env = dict(os.environ)
    env["PGOPTIONS"] = f"{env.get('PGOPTIONS', '')} -c TimeZone=UTC".strip()
    if parts.password is not None:
        env["PGPASSWORD"] = parts.password
    host = parts.hostname or "127.0.0.1"
    port = f":{parts.port}" if parts.port else ""
    user = parts.username or "postgres"
    netloc = f"{user}@{host}{port}"
    sanitized = urlunsplit(
        (parts.scheme, netloc, parts.path, parts.query, parts.fragment)
    )
    return sanitized, env


def run_psql(dsn: str, sql: str) -> str:
    url, env = _split_dsn_for_psql(dsn)
    res = subprocess.run(
        ["psql", url, "-X", "-A", "-t", "-v", "ON_ERROR_STOP=1"],
        input=sql,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"psql failed (rc={res.returncode}): {res.stderr.strip()}")
    return res.stdout.strip()


def seed_synthetic_volume(dsn: str, rows_per_table: int, month_start: datetime) -> None:
    """Create current+next monthly partitions and seed synthetic volume across all eight tables."""
    win_start = month_start.strftime("%Y-%m-%dT%H:%M:%SZ")
    # The first sample must exercise audit-001 even when sequence assignment
    # did not follow the source rows' order. All identities are local fixtures.
    users = """WITH usr AS (
  SELECT u.id AS user_id, row_number() OVER (ORDER BY u.email COLLATE "C", u.id) AS rn
  FROM public.users u
  WHERE u.email LIKE 'audit-%@explain-audit.test'
),
usr_cnt AS (SELECT count(*) AS cnt FROM usr)"""
    mailboxes = """WITH mb AS (
  SELECT m.id AS mailbox_id, row_number() OVER (ORDER BY m.email COLLATE "C", m.id) AS rn
  FROM public.mailboxes m
  WHERE m.email LIKE 'audit-%@explain-audit.test'
),
mb_cnt AS (SELECT count(*) AS cnt FROM mb)"""
    sql = f"""
SELECT create_monthly_partitions(1);

INSERT INTO public.domains (name, is_primary, is_local)
VALUES ('explain-audit.test', false, true)
ON CONFLICT (name) DO NOTHING;

INSERT INTO public.users (username, domain_id, email, display_name)
SELECT
  format('audit-%s', lpad(g::text, 3, '0')),
  dom.id,
  format('audit-%s@explain-audit.test', lpad(g::text, 3, '0')),
  format('Audit User %s', g)
FROM generate_series(1, 100) AS g
CROSS JOIN (SELECT id FROM public.domains WHERE name = 'explain-audit.test' LIMIT 1) AS dom
ON CONFLICT DO NOTHING;

INSERT INTO public.mailboxes (user_id, domain_id, email, display_name, is_primary)
SELECT
  u.id,
  u.domain_id,
  u.email,
  u.display_name,
  true
FROM public.users u
JOIN public.domains dom ON dom.id = u.domain_id
WHERE dom.name = 'explain-audit.test'
ON CONFLICT DO NOTHING;

INSERT INTO public.tags (mailbox_id, name, color)
SELECT m.id, 'AuditTag', '#3b82f6'
FROM public.mailboxes m
JOIN public.domains d ON d.id = m.domain_id
WHERE d.name = 'explain-audit.test'
ON CONFLICT DO NOTHING;

{mailboxes},
ins_msg AS (
  INSERT INTO public.messages (
    mailbox_id, folder_id, message_id, subject, from_addr,
    to_addrs, cc_addrs, bcc_addrs, size_bytes, thread_id, raw_ref, received_at
  )
  SELECT
    mb.mailbox_id,
    (g % 5)::bigint,
    format('<audit-msg-%s@explain-audit.test>', g),
    format('Synthetic Subject %s', g),
    format('sender-%s@explain-audit.test', lpad((((g - 1) % 100) + 1)::text, 3, '0')),
    '["audit-001@explain-audit.test"]'::jsonb,
    '[]'::jsonb,
    '[]'::jsonb,
    1024,
    format('thread-%s', g % 250),
    format('blob/audit-%s', g),
    '{win_start}'::timestamptz + make_interval(secs => (g * 17) % 2000000)
  FROM generate_series(1, {rows_per_table}) AS g
  CROSS JOIN mb_cnt
  JOIN mb ON mb.rn = ((g - 1) % mb_cnt.cnt) + 1
  RETURNING id, mailbox_id, received_at
),
tg AS (
  SELECT t.id AS tag_id, t.mailbox_id
  FROM public.tags t
  JOIN public.mailboxes m ON m.id = t.mailbox_id
  WHERE m.email LIKE 'audit-%@explain-audit.test' AND t.name = 'AuditTag'
)
INSERT INTO public.message_tags (message_id, received_at, tag_id, is_primary, imap_uid)
SELECT ins_msg.id, ins_msg.received_at, tg.tag_id, true, ins_msg.id
FROM ins_msg
JOIN tg ON tg.mailbox_id = ins_msg.mailbox_id
ON CONFLICT DO NOTHING;

{mailboxes}
INSERT INTO public.mailbox_audit_log (mailbox_id, action, occurred_at)
SELECT
  mb.mailbox_id,
  'audit_probe',
  '{win_start}'::timestamptz + make_interval(secs => (g * 19) % 2000000)
FROM generate_series(1, {rows_per_table}) AS g
CROSS JOIN mb_cnt
JOIN mb ON mb.rn = ((g - 1) % mb_cnt.cnt) + 1;

{users}
INSERT INTO public.agent_audit_log (user_id, tool_or_action, outcome, occurred_at)
SELECT
  usr.user_id,
  'synthetic.plan',
  'ok',
  '{win_start}'::timestamptz + make_interval(secs => (g * 13) % 2000000)
FROM generate_series(1, {rows_per_table}) AS g
CROSS JOIN usr_cnt
JOIN usr ON usr.rn = ((g - 1) % usr_cnt.cnt) + 1;

{users}
INSERT INTO public.audit_log (user_id, source_ip, event_type, occurred_at)
SELECT
  usr.user_id,
  ('198.51.100.' || ((g % 200) + 1)::text)::inet,
  'login_success',
  '{win_start}'::timestamptz + make_interval(secs => (g * 23) % 2000000)
FROM generate_series(1, {rows_per_table}) AS g
CROSS JOIN usr_cnt
JOIN usr ON usr.rn = ((g - 1) % usr_cnt.cnt) + 1;

{users}
INSERT INTO public.login_events (user_id, source_ip, success, occurred_at)
SELECT
  usr.user_id,
  ('198.51.100.' || ((g % 200) + 1)::text)::inet,
  (g % 5 <> 0),
  '{win_start}'::timestamptz + make_interval(secs => (g * 29) % 2000000)
FROM generate_series(1, {rows_per_table}) AS g
CROSS JOIN usr_cnt
JOIN usr ON usr.rn = ((g - 1) % usr_cnt.cnt) + 1;

INSERT INTO public.auth_attempts (source_ip, target_username, protocol, outcome, occurred_at)
SELECT
  ('198.51.100.' || (((g - 1) % 100) + 1)::text)::inet,
  format('audit-%s@explain-audit.test', lpad((((g - 1) % 100) + 1)::text, 3, '0')),
  'http',
  CASE WHEN g % 3 = 0 THEN 'failure' ELSE 'success' END,
  '{win_start}'::timestamptz + make_interval(secs => (g * 31) % 2000000)
FROM generate_series(1, {rows_per_table}) AS g;

INSERT INTO public.message_trace (message_id, event, from_addr, rcpt_addr, occurred_at)
SELECT
  format('<trace-%s@explain-audit.test>', g),
  'delivered',
  format('sender-%s@explain-audit.test', lpad((((g - 1) % 100) + 1)::text, 3, '0')),
  format('rcpt-%s@explain-audit.test', lpad((((g - 1) % 100) + 1)::text, 3, '0')),
  '{win_start}'::timestamptz + make_interval(secs => (g * 37) % 2000000)
FROM generate_series(1, {rows_per_table}) AS g;

ANALYZE public.domains;
ANALYZE public.users;
ANALYZE public.mailboxes;
ANALYZE public.tags;
ANALYZE public.messages;
ANALYZE public.message_tags;
ANALYZE public.mailbox_audit_log;
ANALYZE public.agent_audit_log;
ANALYZE public.audit_log;
ANALYZE public.auth_attempts;
ANALYZE public.message_trace;
ANALYZE public.login_events;
"""
    run_psql(dsn, sql)


def list_live_partitioned_tables(dsn: str) -> list[str]:
    out = run_psql(
        dsn,
        "SELECT p.relname FROM pg_partitioned_table pt "
        "JOIN pg_class p ON p.oid = pt.partrelid "
        "JOIN pg_namespace n ON n.oid = p.relnamespace "
        "WHERE n.nspname = 'public' ORDER BY p.relname;",
    )
    return [line.strip() for line in out.splitlines() if line.strip()]


def resolve_seed_ids(dsn: str) -> tuple[int, int, int]:
    out = run_psql(
        dsn,
        "SELECT "
        "(SELECT id FROM public.mailboxes WHERE email = 'audit-001@explain-audit.test' LIMIT 1), "
        "(SELECT t.id FROM public.tags t JOIN public.mailboxes m ON m.id = t.mailbox_id "
        " WHERE m.email = 'audit-001@explain-audit.test' AND t.name = 'AuditTag' LIMIT 1), "
        "(SELECT id FROM public.users WHERE email = 'audit-001@explain-audit.test' LIMIT 1);",
    )
    parts = [p.strip() for p in out.split("|")]
    if len(parts) != 3 or not all(parts):
        raise RuntimeError(f"failed to resolve seeded synthetic IDs: {out!r}")
    return int(parts[0]), int(parts[1]), int(parts[2])


def run_audit(dsn: str, rows_per_table: int, skip_seed: bool) -> dict[str, Any]:
    now_utc = datetime.now(UTC)
    month_start = now_utc.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if month_start.month == 12:
        next_month = month_start.replace(year=month_start.year + 1, month=1)
    else:
        next_month = month_start.replace(month=month_start.month + 1)

    if not skip_seed:
        seed_synthetic_volume(dsn, rows_per_table, month_start)

    mailbox_id, tag_id, user_id = resolve_seed_ids(dsn)
    live_tables = set(list_live_partitioned_tables(dsn))

    ym = month_start.strftime("%Y_%m")
    win_start = month_start.strftime("%Y-%m-%dT%H:%M:%SZ")
    win_end = next_month.strftime("%Y-%m-%dT%H:%M:%SZ")
    probes = build_probes(
        win_start,
        win_end,
        mailbox_id=mailbox_id,
        tag_id=tag_id,
        user_id=user_id,
    )

    declared = set(PARTITIONED_TABLES)
    counts = Counter(probe.table for probe in probes)
    uncovered = sorted(
        table
        for table in live_tables | declared | counts.keys()
        if table not in live_tables or table not in declared or counts[table] != 1
    )

    probe_results: list[dict[str, Any]] = []
    for probe in probes:
        if probe.table not in live_tables:
            continue  # Already recorded as uncovered. Preserve the other plans.
        expected_partition = f"{probe.table}_{ym}"
        raw_plan = run_psql(dsn, f"EXPLAIN (FORMAT JSON) {probe.query_sql};")
        result = evaluate_probe(
            probe.name, probe.table, expected_partition, json.loads(raw_plan)
        )
        # An index scan alone can look healthy on a predicate that matches
        # no fixture. Check that same bounded SELECT without returning a row.
        if run_psql(dsn, f"SELECT EXISTS ({probe.query_sql});") != "t":
            result["findings"].append("EMPTY_SAMPLE")
            result["status"] = "FAIL"
        probe_results.append(result)

    any_failed = bool(uncovered) or any(r["status"] != "PASS" for r in probe_results)
    return {
        "status": "FAIL" if any_failed else "PASS",
        "rows_per_table": rows_per_table,
        "partition_month": ym,
        "uncovered_partitioned_tables": uncovered,
        "probes": probe_results,
    }


def sample_size(value: str) -> int:
    rows = int(value)
    if not 1 <= rows <= 50_000:
        raise argparse.ArgumentTypeError("expected 1 to 50000 rows per table")
    return rows


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dsn",
        default=os.environ.get("TEST_DB_DSN")
        or os.environ.get("DB_DSN")
        or "postgres://postgres:setjoin_local_dev@127.0.0.1:5432/mailserver_test?sslmode=disable",
        help="PostgreSQL connection DSN (disposable test database)",
    )
    parser.add_argument(
        "--rows-per-table",
        type=sample_size,
        default=5000,
        help="Synthetic rows per partitioned table (1 to 50000, default 5000)",
    )
    parser.add_argument(
        "--skip-seed",
        action="store_true",
        help="Skip seeding synthetic rows (use already-seeded database)",
    )
    parser.add_argument(
        "--json-out", type=Path, default=None, help="Write JSON report path"
    )
    parser.add_argument(
        "--summary-out", type=Path, default=None, help="Write Markdown summary path"
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run deterministic unit & planted-defect tests",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.self_test:
        test_script = Path(__file__).with_name("test-explain-audit.py")
        res = subprocess.run([sys.executable, str(test_script)], check=False)
        return res.returncode

    report = run_audit(args.dsn, args.rows_per_table, args.skip_seed)
    md = render_markdown_summary(report)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.summary_out is not None:
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.summary_out.write_text(md, encoding="utf-8")

    print(md)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

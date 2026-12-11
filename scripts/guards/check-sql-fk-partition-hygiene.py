#!/usr/bin/env python3
"""Deterministic PostgreSQL FK-index ratchet and DEFAULT-partition guard (#715).

Checks against a live loaded PostgreSQL schema:
  1. Unindexed foreign key ratchet:
     Every top-level foreign key constraint (pg_constraint.contype = 'f' and
     conparentid = 0) across non-system schemas must be covered by at least one
     valid, ready, non-partial B-tree index whose leading k key columns match
     the k FK columns (in any leading-prefix permutation), OR be listed in
     config/sql-unindexed-fk-baseline.json.
     - Fails on any newly introduced unindexed FK (NEW_UNINDEXED_FK).
     - Fails if any baselined FK is now indexed or dropped without shrinking the
       baseline (STALE_UNINDEXED_FK_BASELINE).
  2. DEFAULT-partition leakage:
     Dynamically discovers every DEFAULT partition via pg_inherits,
     pg_partitioned_table, and pg_get_expr(relpartbound, oid) = 'DEFAULT' and
     asserts count(*) = 0 on every one (DEFAULT_PARTITION_LEAKAGE).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

FK_QUERY = """
SELECT
  c.conrelid::bigint,
  n.nspname,
  cl.relname,
  c.conname,
  c.conkey::int2[]::text,
  rn.nspname,
  rcl.relname,
  (
    SELECT string_agg(a.attname, ', ' ORDER BY u.ord)
    FROM unnest(c.conkey) WITH ORDINALITY AS u(attnum, ord)
    JOIN pg_attribute a ON a.attrelid = cl.oid AND a.attnum = u.attnum
  ) AS fk_cols
FROM pg_constraint c
JOIN pg_class cl ON cl.oid = c.conrelid
JOIN pg_namespace n ON n.oid = cl.relnamespace
JOIN pg_class rcl ON rcl.oid = c.confrelid
JOIN pg_namespace rn ON rn.oid = rcl.relnamespace
WHERE c.contype = 'f'
  AND c.conparentid = 0
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_%'
ORDER BY n.nspname, cl.relname, c.conname;
"""

INDEX_QUERY = """
SELECT
  i.indrelid::bigint,
  (
    ARRAY(
      SELECT u.attnum
      FROM unnest(i.indkey) WITH ORDINALITY AS u(attnum, ord)
      WHERE u.ord <= i.indnkeyatts
      ORDER BY u.ord
    )
  )::text AS key_cols
FROM pg_index i
JOIN pg_class cl ON cl.oid = i.indrelid
JOIN pg_namespace n ON n.oid = cl.relnamespace
JOIN pg_class ic ON ic.oid = i.indexrelid
JOIN pg_am am ON am.oid = ic.relam
WHERE i.indisvalid
  AND i.indisready
  AND i.indpred IS NULL
  AND am.amname = 'btree'
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_%';
"""

DEFAULT_PARTITIONS_QUERY = """
SELECT
  n.nspname,
  p.relname AS parent_table,
  c.relname AS partition_name,
  (xpath('/row/cnt/text()', query_to_xml(
    format('SELECT count(*) AS cnt FROM %I.%I', n.nspname, c.relname),
    false, true, ''
  )))[1]::text::bigint AS row_count
FROM pg_inherits i
JOIN pg_class p ON p.oid = i.inhparent
JOIN pg_class c ON c.oid = i.inhrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_partitioned_table pt ON pt.partrelid = p.oid
WHERE pg_get_expr(c.relpartbound, c.oid) = 'DEFAULT'
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_%'
ORDER BY n.nspname, p.relname, c.relname;
"""


def format_table_name(schema: str, table: str) -> str:
    """Qualify non-public tables with their schema name."""
    return table if schema == "public" else f"{schema}.{table}"


def format_fk_fingerprint(
    schema: str,
    table: str,
    conname: str,
    cols: str,
    ref_schema: str,
    ref_table: str,
) -> str:
    """Format canonical FK fingerprint: <table>.<constraint_name> (col1, col2) -> <ref_table>."""
    src = format_table_name(schema, table)
    ref = format_table_name(ref_schema, ref_table)
    return f"{src}.{conname} ({cols}) -> {ref}"


def parse_pg_int_array(raw: str) -> list[int]:
    """Parse PostgreSQL int2[] / int2vector text output such as '{1,2}' or '[0:1]={1,2}'."""
    text = raw.strip()
    if "=" in text:
        _, text = text.split("=", 1)
    if not (text.startswith("{") and text.endswith("}")):
        raise ValueError(f"unexpected PostgreSQL array literal: {raw!r}")
    inner = text[1:-1].strip()
    if not inner:
        return []
    return [int(part) for part in inner.split(",")]


def is_fk_covered(conkey: Sequence[int], indexes: Iterable[Sequence[int]]) -> bool:
    """Return True iff at least one index has leading k key columns matching conkey."""
    k = len(conkey)
    if k == 0:
        return False
    target = sorted(conkey)
    for key_cols in indexes:
        if len(key_cols) < k:
            continue
        prefix = key_cols[:k]
        # attnum 0 indicates an expression index position, which cannot match a plain column FK.
        if any(att <= 0 for att in prefix):
            continue
        if sorted(prefix) == target:
            return True
    return False


def build_psql_base_cmd(
    dsn: str | None,
    host: str | None,
    port: str | None,
    user: str | None,
    dbname: str | None,
) -> list[str]:
    """Build non-interactive psql command prefix."""
    cmd = ["psql", "-w", "-X", "-q", "-t", "-A", "-F", "\t", "-v", "ON_ERROR_STOP=1"]
    if dsn:
        cmd.append(dsn)
    else:
        if host:
            cmd.extend(["-h", host])
        if port:
            cmd.extend(["-p", port])
        if user:
            cmd.extend(["-U", user])
        if dbname:
            cmd.extend(["-d", dbname])
    return cmd


def run_psql_query(psql_cmd: Sequence[str], sql: str) -> list[list[str]]:
    """Execute a read-only SQL query via psql and return tab-split rows."""
    proc = subprocess.run(
        [*psql_cmd, "-f", "-"],
        input=sql,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.strip() or proc.stdout.strip()
        raise RuntimeError(f"psql query failed (exit {proc.returncode}): {stderr}")
    rows: list[list[str]] = []
    for line in proc.stdout.splitlines():
        if not line:
            continue
        rows.append(line.split("\t"))
    return rows


def load_baseline(path: Path) -> list[str]:
    """Load and strictly validate the checked-in unindexed FK baseline JSON."""
    if not path.is_file():
        raise FileNotFoundError(f"baseline file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError(f"baseline JSON must be an object: {path}")
    entries = data.get("unindexed_fks")
    if not isinstance(entries, list) or not all(isinstance(x, str) for x in entries):
        raise TypeError(f"baseline 'unindexed_fks' must be a list of strings: {path}")
    if len(set(entries)) != len(entries):
        raise ValueError(f"baseline 'unindexed_fks' contains duplicate entries: {path}")
    if entries != sorted(entries):
        raise ValueError(
            f"baseline 'unindexed_fks' must be sorted lexicographically: {path}"
        )
    declared_count = data.get("unindexed_fk_count")
    if type(declared_count) is not int or declared_count != len(entries):
        raise ValueError(
            f"baseline 'unindexed_fk_count' ({declared_count}) != len(unindexed_fks) ({len(entries)}): {path}"
        )
    return entries


def write_baseline(path: Path, fingerprints: Sequence[str]) -> None:
    """Write sorted unindexed FK baseline JSON atomically."""
    sorted_fps = sorted(set(fingerprints))
    payload = {
        "schema_version": 1,
        "policy": (
            "Exact-occurrence ratchet for legacy unindexed PostgreSQL foreign keys (#715). "
            "New unindexed FKs fail the guard; fixed or dropped legacy FKs must be removed from unindexed_fks."
        ),
        "unindexed_fk_count": len(sorted_fps),
        "unindexed_fks": sorted_fps,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def collect_unindexed_fks(psql_cmd: Sequence[str]) -> tuple[int, list[str]]:
    """Return (total_fk_count, sorted_unindexed_fk_fingerprints) from live PG."""
    fk_rows = run_psql_query(psql_cmd, FK_QUERY)
    idx_rows = run_psql_query(psql_cmd, INDEX_QUERY)

    indexes_by_rel: dict[int, list[list[int]]] = {}
    for row in idx_rows:
        if len(row) != 2:
            raise RuntimeError(f"unexpected index row shape: {row!r}")
        relid = int(row[0])
        key_cols = parse_pg_int_array(row[1])
        indexes_by_rel.setdefault(relid, []).append(key_cols)

    unindexed: list[str] = []
    for row in fk_rows:
        if len(row) != 8:
            raise RuntimeError(f"unexpected FK row shape: {row!r}")
        relid = int(row[0])
        schema, table, conname, conkey_raw, ref_schema, ref_table, fk_cols = row[1:]
        conkey = parse_pg_int_array(conkey_raw)
        if not is_fk_covered(conkey, indexes_by_rel.get(relid, ())):
            unindexed.append(
                format_fk_fingerprint(
                    schema, table, conname, fk_cols, ref_schema, ref_table
                )
            )

    return len(fk_rows), sorted(unindexed)


def collect_default_partitions(
    psql_cmd: Sequence[str],
) -> list[tuple[str, str, str, int]]:
    """Return list of (schema, parent_table, partition_name, row_count) for all DEFAULT partitions."""
    rows = run_psql_query(psql_cmd, DEFAULT_PARTITIONS_QUERY)
    result: list[tuple[str, str, str, int]] = []
    for row in rows:
        if len(row) != 4:
            raise RuntimeError(f"unexpected DEFAULT partition row shape: {row!r}")
        result.append((row[0], row[1], row[2], int(row[3])))
    return result


def evaluate_ratchet(
    current_unindexed: Sequence[str],
    baseline_unindexed: Sequence[str],
) -> tuple[list[str], list[str]]:
    """Compare current unindexed FKs against baseline; return (new_fks, stale_fks)."""
    current_set = set(current_unindexed)
    baseline_set = set(baseline_unindexed)
    return sorted(current_set - baseline_set), sorted(baseline_set - current_set)


def main(argv: Sequence[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    default_baseline = Path(
        os.environ.get("SQL_FK_BASELINE")
        or (repo_root / "config" / "sql-unindexed-fk-baseline.json")
    )

    parser = argparse.ArgumentParser(
        description="Verify PostgreSQL unindexed FK ratchet and zero DEFAULT-partition leakage."
    )
    parser.add_argument("--dsn", default=None, help="PostgreSQL connection DSN")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", default=None)
    parser.add_argument("--user", default=None)
    parser.add_argument("--dbname", default=None)
    parser.add_argument("--baseline", type=Path, default=default_baseline)
    parser.add_argument(
        "--check-baseline-only",
        action="store_true",
        help="Validate --baseline without contacting PostgreSQL.",
    )
    parser.add_argument(
        "--write-baseline",
        action="store_true",
        help="Write the current unindexed FK set to --baseline and exit.",
    )
    parser.add_argument(
        "--print-unindexed",
        action="store_true",
        help="Print all currently unindexed FKs and exit.",
    )
    args = parser.parse_args(argv)

    if args.check_baseline_only or not (args.print_unindexed or args.write_baseline):
        try:
            baseline_unindexed = load_baseline(args.baseline)
        except (OSError, TypeError, ValueError) as exc:
            print(
                f"✗ check-sql-fk-partition-hygiene: INVALID_BASELINE: {exc}",
                file=sys.stderr,
            )
            return 1
        if args.check_baseline_only:
            print(
                f"check-sql-fk-baseline-json: PASS ({len(baseline_unindexed)} entries)"
            )
            return 0

    psql_cmd = build_psql_base_cmd(
        dsn=args.dsn,
        host=args.host,
        port=args.port,
        user=args.user,
        dbname=args.dbname,
    )

    try:
        total_fks, current_unindexed = collect_unindexed_fks(psql_cmd)
        default_parts = collect_default_partitions(psql_cmd)
    except (RuntimeError, ValueError) as exc:
        print(f"✗ check-sql-fk-partition-hygiene: {exc}", file=sys.stderr)
        return 1

    if args.print_unindexed:
        for fp in current_unindexed:
            print(fp)
        return 0

    if args.write_baseline:
        write_baseline(args.baseline, current_unindexed)
        print(
            f"Wrote {len(current_unindexed)} unindexed FK fingerprint(s) to {args.baseline}"
        )
        return 0

    new_fks, stale_fks = evaluate_ratchet(current_unindexed, baseline_unindexed)
    leaked_parts = [p for p in default_parts if p[3] > 0]

    failed = False
    if new_fks:
        failed = True
        print(
            f"✗ NEW_UNINDEXED_FK: {len(new_fks)} newly added foreign key(s) lack a valid "
            f"non-partial leading B-tree index:",
            file=sys.stderr,
        )
        for fp in new_fks:
            print(f"    - {fp}", file=sys.stderr)

    if stale_fks:
        failed = True
        print(
            f"✗ STALE_UNINDEXED_FK_BASELINE: {len(stale_fks)} baseline entry/entries are now "
            f"indexed or dropped — shrink {args.baseline}:",
            file=sys.stderr,
        )
        for fp in stale_fks:
            print(f"    - {fp}", file=sys.stderr)

    if leaked_parts:
        failed = True
        print(
            f"✗ DEFAULT_PARTITION_LEAKAGE: {len(leaked_parts)} DEFAULT partition(s) contain "
            f"unintended rows:",
            file=sys.stderr,
        )
        for schema, parent, part, count in leaked_parts:
            part_name = format_table_name(schema, part)
            parent_name = format_table_name(schema, parent)
            print(
                f"    - {part_name} (parent: {parent_name}): {count} row(s)",
                file=sys.stderr,
            )

    if failed:
        return 1

    print(
        f"check-sql-fk-partition-hygiene: PASS "
        f"(total_fks={total_fks}, baselined_unindexed={len(current_unindexed)}, "
        f"default_partitions={len(default_parts)} all_empty)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

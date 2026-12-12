"""Compare committed table deltas, retaining columns and foreign-key identity."""

import collections
import json

SNAPSHOT_SQL = r"""
CREATE FUNCTION pg_temp.gofree_mctl3_snapshot() RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE t record; rows jsonb; result jsonb := '{}';
BEGIN
 FOR t IN SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname='public' AND c.relkind IN ('r','p') AND NOT c.relispartition ORDER BY c.relname
 LOOP
   EXECUTE format('SELECT COALESCE(jsonb_agg(to_jsonb(t)), ''[]'') FROM public.%I t',t.relname) INTO rows;
   result := result || jsonb_build_object(t.relname,rows);
 END LOOP;
 RETURN result;
END $$;
SELECT pg_temp.gofree_mctl3_snapshot();
"""


def snapshot(sql):
    return json.loads(sql(SNAPSHOT_SQL).splitlines()[-1])


def diff(before, after):
    """Multiset subtraction before any display formatting, including IDs and clocks."""
    assert before.keys() == after.keys(), "table set changed"

    def counts(rows):
        return collections.Counter(json.dumps(row, sort_keys=True) for row in rows)

    changed = {}
    for table, rows in after.items():
        old, new = counts(before[table]), counts(rows)
        if old != new:
            changed[table] = {
                "added": [json.loads(v) for v in (new - old).elements()],
                "removed": [json.loads(v) for v in (old - new).elements()],
            }
    return changed

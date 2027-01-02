-- create_monthly_partitions(p_months_ahead): ensure monthly range partitions
-- exist (offsets 0..p_months_ahead from the current UTC month) for EVERY
-- month-partitioned table, derived from the catalog — no hand list to drift.
--
-- Covered set = every RANGE-partitioned parent in `public` whose partition key
-- is a single timestamptz column (pg_partitioned_table ⋈ pg_attribute). Today:
-- messages, message_trace, message_tags, mailbox_audit_log, audit_log,
-- auth_attempts, login_events — and any future such table automatically.
-- Expression keys / non-time keys are excluded by the predicate (we can't
-- derive `<table>_YYYY_MM` bounds for them).
--
-- WHY (c11-bug, now c11 structural): the cron's previous monthly tasks called
-- rotators that no longer existed post-ARCH-007, and the audit trio
-- (audit_log / auth_attempts / login_events) has NO DEFAULT partition, so on a
-- gateway running past the month boundary without a restart the insert
-- hard-fails ("no partition of relation … found for row") and audit +
-- auth-attempt logging silently dies. ONE owner now: boot calls
-- create_monthly_partitions(1) on the owner pool (current+next, owner-owned
-- partitions); the cron monthly task calls the same. DDL requires parent-table
-- ownership — native-RLS W4 moves the cron call to DB_OWNER_DSN.
DROP FUNCTION IF EXISTS create_monthly_partitions();  -- pre-c11 zero-arg overload; kept would make no-arg calls ambiguous
CREATE OR REPLACE FUNCTION public.create_monthly_partitions(p_months_ahead INT DEFAULT 1)
RETURNS void LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_tbl               TEXT;
  v_has_default       BOOLEAN;
  v_offset            INT;
  v_month_utc         CONSTANT TIMESTAMP := date_trunc('month', now() AT TIME ZONE 'UTC');
  v_start             TIMESTAMP;
  v_end               TIMESTAMP;
  v_name              TEXT;
  v_prev_lock_timeout TEXT;
  v_lock_timeout_ms   BIGINT;
  v_failures          TEXT[] := '{}'::TEXT[];
BEGIN
  FOR v_tbl, v_has_default IN
    SELECT c.relname, (p.partdefid <> 0)
    FROM pg_partitioned_table p
    JOIN pg_class     c ON c.oid = p.partrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_attribute a ON a.attrelid = p.partrelid AND a.attnum = p.partattrs[0]
    WHERE n.nspname = 'public'
      AND p.partstrat = 'r'                       -- RANGE only
      AND p.partnatts = 1                         -- single-column key (excludes expression keys: attnum 0 never joins)
      AND a.atttypid = 'timestamptz'::regtype     -- month-partitioned by time
    ORDER BY
      -- #334: safety-critical no-DEFAULT tables first, then every other
      -- DEFAULT-backed parent (including `mailbox_audit_log` and `messages`,
      -- both of which hold FKs to `mailboxes`), and `message_tags` LAST (FK to
      -- `tags`) so partition FK locks always acquire `mailboxes` -> `tags` in
      -- the same order as mailbox creation (`INSERT INTO mailboxes` ->
      -- `trg_mailbox_tag_after_insert` -> `INSERT INTO tags`) and canonical
      -- #481 lock order, preventing 40P01 deadlocks even if `messages_YYYY_MM`
      -- already existed or timed out.
      CASE
        WHEN p.partdefid = 0 THEN 0
        WHEN c.relname = 'message_tags' THEN 2
        ELSE 1
      END,
      c.relname
  LOOP
    FOR v_offset IN 0..p_months_ahead LOOP
      v_start := v_month_utc + make_interval(months => v_offset);
      v_end   := v_start + INTERVAL '1 month';
      v_name  := v_tbl || '_' || to_char(v_start, 'YYYY_MM');
      IF NOT EXISTS (
        SELECT 1
        FROM pg_class pc
        JOIN pg_namespace pn ON pn.oid = pc.relnamespace
        WHERE pn.nspname = 'public' AND pc.relname = v_name
      ) THEN
        -- Per-table isolation: one table's failure must NOT abort creating the
        -- remaining tables' partitions, especially the no-DEFAULT audit trio.
        -- Only known benign skip conditions are downgraded to WARNING:
        --   * 42P07: concurrent caller created the partition first.
        --   * 23514 on a DEFAULT-backed parent: future-dated rows already sit
        --     in the DEFAULT partition — inserts keep working via the default.
        --   * 55P03: lock_timeout expired because a concurrent transaction
        --     holds an incompatible lock — skip cleanly instead of deadlocking
        --     live traffic (boot and monthly cron retry).
        -- All other DDL errors (e.g. 42501 insufficient_privilege, 53100
        -- disk_full, or 23514 on a no-DEFAULT parent) are collected and raised
        -- after the loop so missing partitions are never silently swallowed
        -- (#297).
        v_prev_lock_timeout := current_setting('lock_timeout');
        SELECT setting::bigint INTO v_lock_timeout_ms
        FROM pg_settings
        WHERE name = 'lock_timeout';
        BEGIN
          IF v_lock_timeout_ms = 0 OR v_lock_timeout_ms > 2000 THEN
            PERFORM set_config('lock_timeout', '2s', TRUE);
          END IF;
          -- Match the seeded UTC bounds even when the session uses a different time zone.
          EXECUTE format('CREATE TABLE public.%I PARTITION OF public.%I FOR VALUES FROM (%L) TO (%L)',
            v_name, v_tbl,
            to_char(v_start, 'YYYY-MM-DD"T"00:00:00+00'),
            to_char(v_end, 'YYYY-MM-DD"T"00:00:00+00'));
          -- V287/V307 defense-in-depth: revoke direct-leaf app grants on newly rolled
          -- audit partitions (via-parent access stays governed by the parent's
          -- FORCE RLS policy).
          IF v_tbl IN ('mailbox_audit_log', 'agent_audit_log') THEN
            EXECUTE format('REVOKE ALL ON TABLE public.%I FROM setjoin_app', v_name);
          END IF;
          IF v_lock_timeout_ms = 0 OR v_lock_timeout_ms > 2000 THEN
            PERFORM set_config('lock_timeout', v_prev_lock_timeout, TRUE);
          END IF;
        EXCEPTION
          WHEN duplicate_table THEN
            NULL;
          WHEN check_violation THEN
            IF v_has_default THEN
              RAISE WARNING 'create_monthly_partitions: % skipped (%: %)', v_name, SQLSTATE, SQLERRM;
            ELSE
              v_failures := array_append(v_failures, format('%s (%s: %s)', v_name, SQLSTATE, SQLERRM));
              RAISE WARNING 'create_monthly_partitions: % failed (%: %)', v_name, SQLSTATE, SQLERRM;
            END IF;
          WHEN lock_not_available THEN
            RAISE WARNING 'create_monthly_partitions: % skipped (%: %)', v_name, SQLSTATE, SQLERRM;
          WHEN OTHERS THEN
            v_failures := array_append(v_failures, format('%s (%s: %s)', v_name, SQLSTATE, SQLERRM));
            RAISE WARNING 'create_monthly_partitions: % failed (%: %)', v_name, SQLSTATE, SQLERRM;
        END;
      END IF;
    END LOOP;
  END LOOP;
  IF array_length(v_failures, 1) > 0 THEN
    RAISE EXCEPTION 'create_monthly_partitions: failed partitions: %',
      array_to_string(v_failures, '; ');
  END IF;
END;
$$;

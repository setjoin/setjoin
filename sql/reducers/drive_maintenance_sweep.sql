-- mailserver/sql/reducers/drive_maintenance_sweep.sql
-- The worker runs audit alarms in their own transaction. Cleanup never
-- carries an audit lock into tree, generation or entity acquisition.
-- Chat A2 Task 6 adds the orphan-chunk reaper leg: trg_drive_chunk_zero_ref_fn
-- (V114) only enqueues onto drive_chunk_gc_queue on an UPDATE OF ref_count,
-- so a chunk that is registered and STAYS at ref_count=0 (an
-- uploaded-but-never-sent chat attachment; a pre-existing drive bug,
-- codebase-review #4) never gets queued and leaks forever, unmetered. This
-- leg enqueues those onto the SAME gc_queue rail once the last
-- proof-of-possession claim has expired — the existing worker-side
-- gcChunks/gcDeleteOne (worker.go, untouched) does the actual DB-row +
-- storage-object delete, re-verifying ref_count=0 atomically. A
-- version-referenced chunk (ref_count>0) is never selected.
-- Wave 2.6 (#553): worker-only Drive change-journal pruner aligned onto
-- effective_journal_retention_days(COALESCE(p_max_window_days, 90)) + per-space
-- high-water cap so Drive journal retention never undercuts configured offline
-- windows or the 30-day floor while keeping the existing 90-day default intact.
CREATE OR REPLACE FUNCTION prune_drive_changes(
  p_max_window_days INT DEFAULT 90,
  p_high_water      INT DEFAULT 50000
) RETURNS BIGINT
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_deleted        BIGINT := 0;
  v_n              BIGINT;
  v_retention_days INT;
  v_high_water     INT;
  v_cutoff         TIMESTAMPTZ;
BEGIN
  PERFORM public.work_queue_require_worker();

  v_retention_days := public.effective_journal_retention_days(COALESCE(p_max_window_days, 90));
  v_high_water     := GREATEST(COALESCE(p_high_water, 50000), 0);
  v_cutoff         := now() - make_interval(days => v_retention_days);

  -- Arm 1: contiguous prefix-only age prune per space_id.
  WITH bounds AS (
    SELECT space_id,
           MIN(seq) FILTER (WHERE at >= v_cutoff) AS keep_from_seq
      FROM public.drive_changes
     GROUP BY space_id
  ),
  del AS (
    DELETE FROM public.drive_changes d
     USING bounds b
     WHERE d.space_id = b.space_id
       AND (b.keep_from_seq IS NULL OR d.seq < b.keep_from_seq)
    RETURNING 1
  )
  SELECT count(*) INTO v_n FROM del;
  v_deleted := v_deleted + v_n;

  WITH ranked AS (
    SELECT space_id, seq,
           dense_rank() OVER (PARTITION BY space_id ORDER BY seq DESC) AS rnk
      FROM public.drive_changes
  ),
  del2 AS (
    DELETE FROM public.drive_changes d
     USING ranked r
     WHERE d.space_id = r.space_id
       AND d.seq      = r.seq
       AND r.rnk > v_high_water
    RETURNING 1
  )
  SELECT count(*) INTO v_n FROM del2;
  v_deleted := v_deleted + v_n;

  RETURN v_deleted;
END;
$$;

DO $$
BEGIN
  REVOKE ALL ON FUNCTION public.prune_drive_changes(integer, integer) FROM PUBLIC;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
    REVOKE ALL ON FUNCTION public.prune_drive_changes(integer, integer) FROM setjoin_app;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
    GRANT EXECUTE ON FUNCTION public.prune_drive_changes(integer, integer) TO setjoin_worker;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION public.drive_maintenance_sweep() RETURNS JSONB
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_journal INT; v_access_journal INT; v_claims INT; v_grants_pruned INT;
  v_aged INT; v_destroyed INT;
  v_orphan_chunks INT;
  v_retention_days INT; v_high_water INT;
  v_spaces bigint[];
  v_bindings bigint[];
  v_acl_spaces bigint[];
BEGIN
  v_retention_days := public.effective_journal_retention_days(90);
  v_high_water     := COALESCE(
    (SELECT (value #>> '{}')::int FROM public.system_config WHERE key = 'offline_journal_high_water'),
    50000
  );
  v_journal := public.prune_drive_changes(v_retention_days, v_high_water)::int;
  -- Re-clamp after prune_drive_changes (which calls effective_journal_retention_days
  -- internally) so drive_access_invalidations retention is always >= drive_changes
  -- retention even under a concurrent offline_policies increase.
  v_retention_days := GREATEST(v_retention_days, public.effective_journal_retention_days(90));

  -- Reserve all cleanup spaces before locking generations and entities.
  SELECT space_ids, channel_bindings INTO v_spaces, v_bindings
    FROM public.drive_cleanup_lock_set(ARRAY(
      SELECT DISTINCT i.space_id FROM public.drive_access_invalidations i
       WHERE i.created_at < now() - make_interval(days => v_retention_days)
      UNION
      SELECT g.space_id FROM public.drive_export_grants g
       WHERE g.consumed_at < now() - interval '30 days'
          OR (g.consumed_at IS NULL AND g.expires_at < now() - interval '7 days')
      UNION
      SELECT s.id FROM public.drive_spaces s
       WHERE EXISTS (SELECT 1 FROM public.drive_upload_claims c
                      WHERE c.scope_key = 's' || s.id AND c.claimed_at < now() - interval '7 days')
    ), '{}', true);
  v_acl_spaces := ARRAY(
    SELECT g.space_id FROM public.drive_acl_generations g
     WHERE g.space_id = ANY(v_spaces)
     ORDER BY g.space_id FOR UPDATE OF g
  );

  WITH doomed AS MATERIALIZED (
    SELECT space_id,max(cursor) AS floor FROM public.drive_access_invalidations
     WHERE space_id = ANY(v_acl_spaces)
       AND created_at<now()-make_interval(days => v_retention_days) GROUP BY space_id
  ), floors AS (
    UPDATE public.drive_acl_generations g
       SET retained_after_cursor=GREATEST(g.retained_after_cursor,d.floor)
      FROM doomed d WHERE g.space_id=d.space_id RETURNING g.space_id, g.retained_after_cursor
  )
  DELETE FROM public.drive_access_invalidations i
   USING floors g
   WHERE i.space_id = ANY(v_acl_spaces) AND i.space_id=g.space_id AND i.cursor<g.retained_after_cursor;
  GET DIAGNOSTICS v_access_journal=ROW_COUNT;

  PERFORM public.drive_cleanup_pin_spaces(v_spaces, v_bindings);
  -- Regular ('g') claims are global per user and hash, with no space ID.
  DELETE FROM public.drive_upload_claims
   WHERE claimed_at < now() - interval '7 days'
     AND (scope_key = 'g' OR scope_key IN (SELECT 's' || id FROM unnest(v_spaces) t(id))
          OR NOT EXISTS (SELECT 1 FROM public.drive_spaces s WHERE 's' || s.id = scope_key));
  GET DIAGNOSTICS v_claims = ROW_COUNT;

  DELETE FROM public.drive_export_grants
   WHERE space_id = ANY(v_spaces)
     AND (consumed_at < now() - interval '30 days'
          OR (consumed_at IS NULL AND expires_at < now() - interval '7 days'));
  GET DIAGNOSTICS v_grants_pruned = ROW_COUNT;

  -- ── two-level trash cadence (P6 Task 4, spec §3.5) ──────────────────────
  -- Task 11: the age→destroy cadence itself now lives in
  -- drive_sweep_age_trash() — a real, independently testable body (two
  -- loops + a retry-until-no-progress pass), unlike the legs above.
  SELECT p_aged, p_destroyed INTO v_aged, v_destroyed
    FROM public.drive_sweep_age_trash(v_spaces, v_bindings);

  -- Trash destruction updates chunk refcounts. Queue orphans only afterwards.
  INSERT INTO public.drive_chunk_gc_queue (scope_key, sha256)
  SELECT c.scope_key, c.sha256
    FROM public.drive_chunks c
   WHERE c.ref_count = 0
     AND NOT EXISTS (
       SELECT 1 FROM public.drive_upload_claims cl
        WHERE cl.scope_key = c.scope_key AND cl.sha256 = c.sha256
          AND cl.claimed_at >= now() - interval '7 days')
  ON CONFLICT DO NOTHING;
  GET DIAGNOSTICS v_orphan_chunks = ROW_COUNT;

  RETURN jsonb_build_object('journalPruned', v_journal,
                            'accessJournalPruned',v_access_journal,'claimsPruned', v_claims,
                            'grantsPruned', v_grants_pruned,
                            'trashAged', v_aged, 'trashDestroyed', v_destroyed,
                            'orphanChunksQueued', v_orphan_chunks);
END;
$$;

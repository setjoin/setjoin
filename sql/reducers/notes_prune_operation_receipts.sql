-- notes_prune_operation_receipts.sql — bounded oldest-first 30-day retention
-- sweep for public.notes_operation_receipts (plan §3.2 P / §6.5 #8).
-- SECURITY INVOKER with worker-only EXECUTE; setjoin_app keeps only
-- SELECT/INSERT on the receipt table (no UPDATE/DELETE policy or grant).
-- Matches the prune_rust_operation_receipts.sql precedent (BZ040 refusal of
-- invalid batch sizes and zero/negative/non-integer retention config).
-- audit: EXEMPT retention sweep is worker-only maintenance.
CREATE OR REPLACE FUNCTION public.notes_prune_operation_receipts(p_batch_size integer DEFAULT 5000)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_days    integer;
  v_cutoff  timestamptz;
  v_deleted bigint;
BEGIN
  IF p_batch_size IS NULL OR p_batch_size < 1 OR p_batch_size > 50000 THEN
    RAISE EXCEPTION 'notes_prune_operation_receipts: p_batch_size must be between 1 and 50000 (got %)',
      COALESCE(p_batch_size::text, 'NULL')
      USING ERRCODE = 'BZ040',
            HINT = '{"type":"invalidArguments","param":"p_batch_size"}'::TEXT;
  END IF;

  v_days := cron_retention_days('notes_operation_receipts_retain_days', 30);
  v_cutoff := now() - make_interval(days => v_days);

  WITH victims AS (
    SELECT r.owner_user_id, r.operation_id
      FROM public.notes_operation_receipts r
     WHERE r.created_at < v_cutoff
     ORDER BY r.created_at, r.owner_user_id, r.operation_id
     LIMIT p_batch_size
  ), deleted AS (
    DELETE FROM public.notes_operation_receipts r
     USING victims v
     WHERE r.owner_user_id = v.owner_user_id
       AND r.operation_id = v.operation_id
    RETURNING 1
  )
  SELECT count(*)::bigint INTO v_deleted FROM deleted;

  RETURN v_deleted;
END;
$$;

REVOKE ALL ON FUNCTION public.notes_prune_operation_receipts(INTEGER) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_prune_operation_receipts(INTEGER) TO setjoin_worker;

COMMENT ON FUNCTION public.notes_prune_operation_receipts(INTEGER) IS
  'Bounded oldest-first retention sweep for public.notes_operation_receipts (#999): '
  'deletes up to p_batch_size (1..=50000, default 5000) rows older than '
  'system_config notes_operation_receipts_retain_days (default 30, BZ040 refusal of '
  'zero/negative/non-integer). SECURITY INVOKER; worker-only EXECUTE and table DELETE '
  '(setjoin_app denied EXECUTE and retains only SELECT/INSERT).';

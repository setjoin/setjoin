-- audit: EXEMPT worker-only bounded retention. Source identity survives pruning.
CREATE OR REPLACE FUNCTION public.notes_prune_import_batches(p_batch_size integer DEFAULT 5000)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_cutoff timestamptz;
  v_count bigint;
BEGIN
  IF p_batch_size IS NULL OR p_batch_size NOT BETWEEN 1 AND 50000 THEN
    RAISE EXCEPTION 'invalid batch size' USING ERRCODE = 'BZ040',
      HINT = '{"type":"invalidArguments","param":"p_batch_size"}';
  END IF;
  v_cutoff := now() - make_interval(days => public.cron_retention_days('notes_import_batches_retain_days',30));
  WITH victims AS (
    SELECT id,owner_user_id FROM public.notes_import_batches
    WHERE status IN ('completed','completed_with_errors','cancelled') AND updated_at < v_cutoff
    ORDER BY updated_at,id LIMIT p_batch_size
  )
  DELETE FROM public.notes_import_batches b USING victims v
   WHERE b.id = v.id AND b.owner_user_id = v.owner_user_id
     AND b.status IN ('completed','completed_with_errors','cancelled') AND b.updated_at < v_cutoff;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;

REVOKE ALL ON FUNCTION public.notes_prune_import_batches(integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_prune_import_batches(integer) TO setjoin_worker;

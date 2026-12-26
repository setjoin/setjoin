-- Serialize replays before the batch or quota lock. No row lock before page locks.
CREATE OR REPLACE FUNCTION public.notes_import_begin(
  p_user_id bigint, p_operation_id uuid, p_kind text, p_digest text, p_batch_id uuid,
  p_item_id uuid DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_operation_id IS NULL OR p_operation_id = '00000000-0000-0000-0000-000000000000'::uuid THEN
    RAISE EXCEPTION 'invalid import operation' USING ERRCODE = 'BZ335',
      HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('notes:' || p_user_id || ':' || p_operation_id, 0));
  v_result := public.notes_authorized_replay(p_user_id, p_operation_id, p_kind, p_digest,
    jsonb_strip_nulls(jsonb_build_object('batchId', p_batch_id, 'itemId', p_item_id)));
  IF v_result IS NULL THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('notes_import_batch:' || p_user_id || ':' ||
      coalesce(p_batch_id::text, 'quota'), 0));
  END IF;
  RETURN v_result;
END;
$$;

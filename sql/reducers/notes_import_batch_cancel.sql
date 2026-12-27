CREATE OR REPLACE FUNCTION public.notes_import_batch_cancel(
  p_user_id bigint, p_batch_id uuid, p_expected_revision bigint,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_batch_cancel',p_request_digest,p_batch_id);
  IF v_result IS NOT NULL THEN RETURN v_result; END IF;
  PERFORM public.notes_import_batch_open(p_user_id,p_batch_id,p_expected_revision);
  UPDATE public.notes_import_items SET state = 'cancelled', revision = revision + 1,
    raw_payload = NULL, diff_summary = NULL
   WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND raw_payload IS NOT NULL;
  RETURN public.notes_import_finish(p_user_id,p_batch_id,'import_batch_cancel',p_operation_id,p_request_digest,p_request_id,p_ip);
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_import_item_correct(
  p_user_id bigint, p_batch_id uuid, p_item_id uuid, p_expected_revision bigint, p_record jsonb,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
  v_item public.notes_import_items;
  v_bytes integer;
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_item_correct',p_request_digest,p_batch_id,p_item_id);
  IF v_result IS NOT NULL THEN RETURN v_result; END IF;
  v_item := public.notes_import_item_open(p_user_id,p_batch_id,p_item_id,p_expected_revision);
  SELECT raw_bytes_total INTO v_bytes FROM public.notes_import_batches WHERE owner_user_id = p_user_id AND id = p_batch_id;
  IF octet_length(p_record::text) > 262144 OR
     v_bytes - octet_length(v_item.raw_payload::text) + octet_length(p_record::text) > 2097152 THEN
    RAISE EXCEPTION 'import too large' USING ERRCODE = 'BZ336', HINT = '{"type":"invalidArguments","slug":"notes_document_too_large"}';
  END IF;
  PERFORM public.notes_import_check_json(p_record,3);
  IF v_item.state NOT IN ('missing_identity','invalid_record') OR public.notes_import_normalize(p_record) ? 'reason' THEN
    RAISE EXCEPTION 'invalid correction' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  UPDATE public.notes_import_items SET raw_payload = p_record, revision = revision + 1, state = 'pending', reason = NULL
   WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = p_item_id;
  RETURN public.notes_import_finish(p_user_id,p_batch_id,'import_item_correct',p_operation_id,p_request_digest,p_request_id,p_ip,p_item_id);
END;
$$;

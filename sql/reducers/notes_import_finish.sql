-- Recount at most 500 rows. Cancelled records count as skipped. Unresolved
-- quarantined records always keep a batch open, including after its last chunk.
CREATE OR REPLACE FUNCTION public.notes_import_finish(
  p_user_id bigint, p_batch_id uuid, p_kind text, p_operation_id uuid, p_digest text,
  p_request_id text, p_ip inet, p_item_id uuid DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_batch public.notes_import_batches;
  v_item public.notes_import_items;
  v_outcome text;
  v_action text;
BEGIN
  WITH counts AS (
    SELECT count(*) FILTER (WHERE state = 'imported') AS imported,
           count(*) FILTER (WHERE state = 'duplicate') AS duplicates,
           count(*) FILTER (WHERE state = 'conflict_diff') AS conflicts,
           count(*) FILTER (WHERE state IN ('missing_identity','invalid_record')) AS invalid,
           count(*) FILTER (WHERE state IN ('skipped','cancelled')) AS skipped,
           count(*) FILTER (WHERE state IN ('resolved_updated','resolved_kept','resolved_copied')) AS resolved,
           count(*) FILTER (WHERE state = 'pending') AS pending,
           coalesce(sum(octet_length(raw_payload::text)),0) AS bytes
      FROM public.notes_import_items WHERE owner_user_id = p_user_id AND batch_id = p_batch_id
  )
  UPDATE public.notes_import_batches b SET
    revision = b.revision + CASE WHEN p_kind = 'import_batch_create' THEN 0 ELSE 1 END,
    updated_at = now(), raw_bytes_total = c.bytes, imported_count = c.imported,
    duplicate_count = c.duplicates, conflict_count = c.conflicts, invalid_count = c.invalid,
    skipped_count = c.skipped, resolved_count = c.resolved, pending_count = c.pending,
    status = CASE WHEN p_kind = 'import_batch_cancel' THEN 'cancelled'
                  WHEN p_kind = 'import_batch_create' THEN 'staged'
                  WHEN c.pending > 0 THEN 'running'
                  WHEN c.conflicts + c.invalid > 0 THEN 'paused'
                  WHEN c.skipped > 0 THEN 'completed_with_errors'
                  ELSE 'completed' END
  FROM counts c WHERE b.id = p_batch_id AND b.owner_user_id = p_user_id RETURNING b.* INTO STRICT v_batch;
  IF p_item_id IS NOT NULL THEN
    SELECT * INTO STRICT v_item FROM public.notes_import_items
     WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = p_item_id;
  END IF;
  v_action := CASE p_kind
    WHEN 'import_batch_create' THEN 'import.batch_create'
    WHEN 'import_batch_run' THEN 'import.batch_run'
    WHEN 'import_batch_cancel' THEN 'import.batch_cancel'
    WHEN 'import_item_correct' THEN 'import.item_correct'
    WHEN 'import_item_resolve' THEN 'import.item_resolve' END;
  v_outcome := CASE WHEN p_kind = 'import_item_resolve' THEN 'resolved'
                    WHEN v_batch.status IN ('running','paused') THEN 'staged'
                    ELSE v_batch.status END;
  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest, result_outcome,
    result_batch_id, result_revision, result_batch_status, result_item_id, result_item_revision, result_page_id
  ) VALUES (p_user_id,p_operation_id,p_kind,p_digest,v_outcome,
            p_batch_id,v_batch.revision,v_batch.status,p_item_id,v_item.revision,v_item.page_id);
  PERFORM public.notes_audit_write(p_user_id,v_batch.target_notebook_id,v_action,
    CASE WHEN p_item_id IS NULL THEN 'import_batch' ELSE 'import_item' END,
    coalesce(p_item_id,p_batch_id),p_request_id,p_operation_id,v_outcome,p_ip);
  PERFORM public.app_notify('notes:' || p_user_id, jsonb_build_object(
    'event',v_action,'batchId',p_batch_id,'revision',v_batch.revision,'status',v_batch.status)::text);
  -- Only creation returns a new batch ID without a corresponding path ID.
  RETURN public.notes_authorized_replay(p_user_id,p_operation_id,p_kind,p_digest,
    jsonb_strip_nulls(jsonb_build_object(
      'batchId', CASE WHEN p_kind <> 'import_batch_create' THEN p_batch_id END,
      'itemId', p_item_id)));
END;
$$;

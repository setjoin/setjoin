-- notes_receipts.sql — idempotency receipt replay helper for Notes operations.
-- Receipts store only a request digest (SHA-256 hex) and identifiers/versions:
-- never title, content, search_text, categories, color or mail source.
-- audit: EXEMPT receipt lookup is a read helper; write reducers audit separately.

CREATE OR REPLACE FUNCTION public.notes_receipt_replay(
  p_owner_user_id BIGINT,
  p_operation_id  UUID,
  p_operation_kind TEXT,
  p_request_digest TEXT
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  v_row public.notes_operation_receipts%ROWTYPE;
  v_out jsonb;
BEGIN
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF p_request_digest IS NULL OR p_request_digest !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'notes request digest is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  SELECT * INTO v_row
    FROM public.notes_operation_receipts
   WHERE owner_user_id = p_owner_user_id
     AND operation_id = p_operation_id;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  IF v_row.operation_kind IS DISTINCT FROM p_operation_kind
     OR v_row.request_digest IS DISTINCT FROM p_request_digest THEN
    RAISE EXCEPTION 'notes idempotency key reused with different request'
      USING ERRCODE = 'BZ339',
            HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
  END IF;
  v_out := jsonb_strip_nulls(jsonb_build_object(
    'outcome', v_row.result_outcome,
    'pageId', v_row.result_page_id,
    'revision', v_row.result_revision,
    'currentRevision', v_row.result_current_revision,
    'conflictCopyId', v_row.result_conflict_page_id,
    'conflictCopyRevision', v_row.result_conflict_revision,
    'sourceTreeVersion', v_row.result_source_tree_version,
    'targetTreeVersion', v_row.result_target_tree_version,
    'parentPageId', v_row.result_parent_page_id,
    'position', v_row.result_position,
    'notebookId', v_row.result_notebook_id,
    'sectionId', v_row.result_section_id,
    'deletedCount', v_row.result_deleted_count,
    'id', COALESCE(v_row.result_page_id, v_row.result_section_id, v_row.result_notebook_id)
  ));
  RETURN v_out;
END;
$$;

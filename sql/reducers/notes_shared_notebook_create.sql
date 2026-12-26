CREATE OR REPLACE FUNCTION public.notes_shared_notebook_create(
  p_user_id        BIGINT,
  p_title          TEXT,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc     BIGINT;
  v_replay  jsonb;
  v_title   TEXT;
  v_id      UUID;
  v_now     TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'shared_notebook_create', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  IF v_title = '' THEN
    RAISE EXCEPTION 'notes notebook title is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_title"}';
  END IF;

  INSERT INTO public.notes_notebooks (owner_user_id, is_shared, kind, title, created_at, updated_at)
  VALUES (p_user_id, true, 'standard', v_title, v_now, v_now)
  RETURNING id INTO v_id;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'shared_notebook_create', p_request_digest,
    'created', v_id, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_id, 'notebook.shared_create', 'notebook', v_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object('event', 'notebook.created', 'notebookId', v_id)::text
  );

  RETURN jsonb_build_object(
    'outcome', 'created',
    'id', v_id,
    'notebookId', v_id,
    'title', v_title,
    'kind', 'standard', 'isShared', true, 'aclVersion', '0'
  );
END;
$$;

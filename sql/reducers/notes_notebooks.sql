-- notes_notebooks.sql — notebook list/create/rename/delete reducers (E03 / #999).
-- All mutations lock (owner, operation_id) first, write the idempotency receipt,
-- append a content-free audit row via notes_audit_write and emit a content-free
-- pg_notify on notes:{owner_user_id} in the same transaction.
-- audit: EXEMPT Notes audit is written via notes_audit_write in the same transaction.

CREATE OR REPLACE FUNCTION public.notes_notebooks_list(p_user_id BIGINT)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc   BIGINT;
  v_items jsonb;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'id', n.id,
    'title', n.title,
    'kind', n.kind,
    'sectionCount', (
      SELECT count(*)::bigint FROM public.notes_sections s
       WHERE s.notebook_id = n.id
         AND public.notes_notebook_role(p_user_id, s.notebook_id) IS NOT NULL
    )
  ) || public.notes_permissions(p_user_id, n.id) ORDER BY n.created_at, n.id), '[]'::jsonb)
    INTO v_items
    FROM public.notes_notebooks n
   WHERE n.kind = 'standard'
     AND public.notes_notebook_role(p_user_id, n.id) IS NOT NULL;
  RETURN jsonb_build_object('notebooks', v_items);
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_notebook_create(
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
SECURITY INVOKER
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'notebook_create', p_request_digest,
    jsonb_build_object()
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

  INSERT INTO public.notes_notebooks (owner_user_id, kind, title, created_at, updated_at)
  VALUES (p_user_id, 'standard', v_title, v_now, v_now)
  RETURNING id INTO v_id;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'notebook_create', p_request_digest,
    'created', v_id, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_id, 'notebook.create', 'notebook', v_id,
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
    'kind', 'standard'
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_notebook_rename(
  p_user_id        BIGINT,
  p_notebook_id    UUID,
  p_title          TEXT,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc    BIGINT;
  v_replay jsonb;
  v_title  TEXT;
  v_kind   TEXT;
  v_now    TIMESTAMPTZ := now();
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'notebook_rename', p_request_digest,
    jsonb_build_object('notebookId', p_notebook_id)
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

  SELECT n.kind INTO v_kind
    FROM public.notes_notebooks n
   WHERE n.id = p_notebook_id
     AND n.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  UPDATE public.notes_notebooks n
     SET title = v_title, updated_at = v_now
   WHERE n.id = p_notebook_id
     AND n.owner_user_id = p_user_id
     AND n.kind = 'standard'
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'notebook_rename', p_request_digest,
    'renamed', p_notebook_id, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, p_notebook_id, 'notebook.rename', 'notebook', p_notebook_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object('event', 'notebook.renamed', 'notebookId', p_notebook_id)::text
  );

  RETURN jsonb_build_object(
    'outcome', 'renamed',
    'id', p_notebook_id,
    'notebookId', p_notebook_id,
    'title', v_title,
    'kind', 'standard'
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_notebook_delete(
  p_user_id        BIGINT,
  p_notebook_id    UUID,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc     BIGINT;
  v_replay  jsonb;
  v_kind    TEXT;
  v_sections BIGINT;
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'notebook_delete', p_request_digest,
    jsonb_build_object('notebookId', p_notebook_id)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  SELECT n.kind INTO v_kind
    FROM public.notes_notebooks n
   WHERE n.id = p_notebook_id
     AND n.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  SELECT count(*)::bigint INTO v_sections
    FROM public.notes_sections s
   WHERE s.notebook_id = p_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';
  IF v_sections > 0 THEN
    RAISE EXCEPTION 'notes notebook is not empty'
      USING ERRCODE = 'BZ340',
            HINT = '{"type":"conflict","slug":"notes_notebook_not_empty"}';
  END IF;

  DELETE FROM public.notes_notebooks n
   WHERE n.id = p_notebook_id
     AND n.owner_user_id = p_user_id
     AND n.kind = 'standard'
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'notebook_delete', p_request_digest,
    'deleted', p_notebook_id, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, p_notebook_id, 'notebook.delete', 'notebook', p_notebook_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object('event', 'notebook.deleted', 'notebookId', p_notebook_id)::text
  );

  RETURN jsonb_build_object(
    'outcome', 'deleted',
    'id', p_notebook_id,
    'notebookId', p_notebook_id
  );
END;
$$;

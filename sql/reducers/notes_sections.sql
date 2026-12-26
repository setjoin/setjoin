-- notes_sections.sql — section create/rename/delete reducers (E03 / #999).
-- Lock order: ① (owner, operation_id) advisory xact lock → ③ notebook row lock
-- for standard-notebook section creation → ④ section row lock. Quick containers
-- (quick notebook / default section) return BZ342 to the owner; non-owners see
-- BZ334 uniformly.
-- audit: EXEMPT Notes audit is written via notes_audit_write in the same transaction.

CREATE OR REPLACE FUNCTION public.notes_section_create(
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
  v_guc        BIGINT;
  v_replay     jsonb;
  v_title      TEXT;
  v_kind       TEXT;
  v_position   BIGINT;
  v_id         UUID;
  v_now        TIMESTAMPTZ := now();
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
    p_user_id, p_operation_id, 'section_create', p_request_digest,
    jsonb_build_object('notebookId', p_notebook_id)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  IF v_title = '' THEN
    RAISE EXCEPTION 'notes section title is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_title"}';
  END IF;

  -- Lock order ③: notebook row lock for standard notebook structural writes.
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

  SELECT COALESCE(MAX(s.position), 0) + 1024 INTO v_position
    FROM public.notes_sections s
   WHERE s.notebook_id = p_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';

  INSERT INTO public.notes_sections (
    notebook_id, title, position, is_default, created_at, updated_at
  ) VALUES (
    p_notebook_id, v_title, v_position, false, v_now, v_now
  )
  RETURNING id INTO v_id;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_section_id, result_notebook_id,
    result_position, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'section_create', p_request_digest,
    'created', v_id, p_notebook_id, v_position, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, p_notebook_id, 'section.create', 'section', v_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'section.created',
      'notebookId', p_notebook_id,
      'sectionId', v_id
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'created',
    'id', v_id,
    'sectionId', v_id,
    'notebookId', p_notebook_id,
    'title', v_title,
    'position', v_position,
    'isDefault', false,
    'treeVersion', 0
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_section_rename(
  p_user_id        BIGINT,
  p_section_id     UUID,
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
  v_guc        BIGINT;
  v_replay     jsonb;
  v_title      TEXT;
  v_notebook   UUID;
  v_is_default boolean;
  v_kind       TEXT;
  v_now        TIMESTAMPTZ := now();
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
    p_user_id, p_operation_id, 'section_rename', p_request_digest,
    jsonb_build_object('sectionId', p_section_id)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  IF v_title = '' THEN
    RAISE EXCEPTION 'notes section title is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_title"}';
  END IF;

  SELECT s.notebook_id, s.is_default, n.kind
    INTO v_notebook, v_is_default, v_kind
    FROM public.notes_sections s
    JOIN public.notes_notebooks n ON n.id = s.notebook_id
   WHERE s.id = p_section_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
   FOR UPDATE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' OR v_is_default THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  UPDATE public.notes_sections s
     SET title = v_title, updated_at = v_now
   WHERE s.id = p_section_id
     AND s.notebook_id = v_notebook
     AND s.is_default = false
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_section_id, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'section_rename', p_request_digest,
    'renamed', p_section_id, v_notebook, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_notebook, 'section.rename', 'section', p_section_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'section.renamed',
      'notebookId', v_notebook,
      'sectionId', p_section_id
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'renamed',
    'id', p_section_id,
    'sectionId', p_section_id,
    'notebookId', v_notebook,
    'title', v_title
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_section_delete(
  p_user_id        BIGINT,
  p_section_id     UUID,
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
  v_guc        BIGINT;
  v_replay     jsonb;
  v_notebook   UUID;
  v_is_default boolean;
  v_kind       TEXT;
  v_pages      BIGINT;
  v_now        TIMESTAMPTZ := now();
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
    p_user_id, p_operation_id, 'section_delete', p_request_digest,
    jsonb_build_object('sectionId', p_section_id)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  SELECT s.notebook_id, s.is_default, n.kind
    INTO v_notebook, v_is_default, v_kind
    FROM public.notes_sections s
    JOIN public.notes_notebooks n ON n.id = s.notebook_id
   WHERE s.id = p_section_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
   FOR UPDATE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' OR v_is_default THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  SELECT count(*)::bigint INTO v_pages
    FROM public.notes_pages p
   WHERE p.section_id = p_section_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF v_pages > 0 THEN
    RAISE EXCEPTION 'notes section is not empty'
      USING ERRCODE = 'BZ341',
            HINT = '{"type":"conflict","slug":"notes_section_not_empty"}';
  END IF;

  DELETE FROM public.notes_sections s
   WHERE s.id = p_section_id
     AND s.notebook_id = v_notebook
     AND s.is_default = false
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_section_id, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'section_delete', p_request_digest,
    'deleted', p_section_id, v_notebook, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_notebook, 'section.delete', 'section', p_section_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'section.deleted',
      'notebookId', v_notebook,
      'sectionId', p_section_id
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'deleted',
    'id', p_section_id,
    'sectionId', p_section_id,
    'notebookId', v_notebook
  );
END;
$$;

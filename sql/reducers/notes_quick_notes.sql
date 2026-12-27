-- notes_quick_notes.sql — per-user quick-notes container ensure and the quick
-- page create seam consumed by E01 (#998). Depends on migration V012 (#999).
-- No ON CONFLICT anywhere: per-user advisory xact lock serializes ensure and
-- plain INSERTs rely on the partial unique indexes only as a defensive backstop.
-- audit: EXEMPT quick page create audits through notes_audit_write in the same transaction.

CREATE OR REPLACE FUNCTION public.notes_quick_notes_ensure(p_user_id BIGINT)
RETURNS TABLE (notebook_id UUID, section_id UUID)
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc        BIGINT;
  v_notebook   UUID;
  v_section    UUID;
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

  -- Lock order ②: per-user quick ensure advisory lock.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes_quick_ensure:' || p_user_id::text, 0)
  );

  SELECT n.id INTO v_notebook
    FROM public.notes_notebooks n
   WHERE n.owner_user_id = p_user_id
     AND n.kind = 'quick_notes'
   FOR UPDATE;
  IF v_notebook IS NULL THEN
    INSERT INTO public.notes_notebooks (owner_user_id, kind, title)
    VALUES (p_user_id, 'quick_notes', 'Quick Notes')
    RETURNING id INTO v_notebook;
  END IF;

  -- Separate statement so the STABLE definer helper sees the notebook inserted
  -- earlier in this transaction (command counter progression).
  SELECT s.id INTO v_section
    FROM public.notes_sections s
   WHERE s.notebook_id = v_notebook
     AND s.is_default
   FOR UPDATE;
  IF v_section IS NULL THEN
    INSERT INTO public.notes_sections (notebook_id, title, position, is_default)
    VALUES (v_notebook, 'Quick Notes', 0, true)
    RETURNING id INTO v_section;
  END IF;

  RETURN QUERY SELECT v_notebook, v_section;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_quick_page_create(
  p_user_id        BIGINT,
  p_title          TEXT,
  p_content        JSONB,
  p_categories     TEXT[],
  p_color          TEXT,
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
  v_guc           BIGINT;
  v_replay        jsonb;
  v_notebook_id   UUID;
  v_section_id    UUID;
  v_title         TEXT;
  v_categories    TEXT[];
  v_color         TEXT;
  v_search_text   TEXT;
  v_position      BIGINT;
  v_page_id       UUID;
  v_tree_version  BIGINT;
  v_now           TIMESTAMPTZ := now();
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

  -- Lock order ①: (owner, operation_id) advisory xact lock, then receipt lookup.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'quick_page_create', p_request_digest,
    jsonb_build_object()
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  PERFORM public.notes_content_validate(p_content);
  v_search_text := public.notes_content_search_text(p_content);
  v_categories := public.notes_categories_normalize(p_categories);
  v_color := public.notes_color_validate(p_color);

  -- Lock order ②: shared quick ensure seam (does not take a notebook lock
  -- beyond the quick notebook row it already owns; no section re-lock order).
  SELECT e.notebook_id, e.section_id
    INTO v_notebook_id, v_section_id
    FROM public.notes_quick_notes_ensure(p_user_id) AS e;

  PERFORM 1 FROM public.notes_sections s
   WHERE s.id = v_section_id
     AND s.notebook_id = v_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  SELECT COALESCE(MAX(p.position), 0) + 1024 INTO v_position
    FROM public.notes_pages p
   WHERE p.section_id = v_section_id
     AND p.parent_page_id IS NULL
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';

  INSERT INTO public.notes_pages (
    owner_user_id, notebook_id, section_id, parent_page_id, position,
    title, content, content_schema_version, search_text, revision,
    categories, color, updated_by_user_id, created_at, updated_at
  ) VALUES (
    p_user_id, v_notebook_id, v_section_id, NULL, v_position,
    v_title, p_content, 1, v_search_text, 1,
    v_categories, v_color, p_user_id, v_now, v_now
  )
  RETURNING id INTO v_page_id;

  UPDATE public.notes_sections s
     SET tree_version = s.tree_version + 1,
         updated_at = v_now
   WHERE s.id = v_section_id
     AND s.notebook_id = v_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
  RETURNING s.tree_version INTO v_tree_version;
  IF v_tree_version IS NULL THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision,
    result_notebook_id, result_section_id, result_parent_page_id, result_position,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'quick_page_create', p_request_digest,
    'created', v_page_id, 1,
    v_notebook_id, v_section_id, NULL, v_position,
    v_tree_version, v_tree_version, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_notebook_id, 'page.create', 'page', v_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.created',
      'pageId', v_page_id,
      'notebookId', v_notebook_id,
      'sectionId', v_section_id,
      'revision', 1,
      'treeVersion', v_tree_version
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'created',
    'id', v_page_id,
    'pageId', v_page_id,
    'notebookId', v_notebook_id,
    'sectionId', v_section_id,
    'parentPageId', NULL,
    'position', v_position,
    'revision', 1,
    'sourceTreeVersion', v_tree_version,
    'targetTreeVersion', v_tree_version
  );
END;
$$;

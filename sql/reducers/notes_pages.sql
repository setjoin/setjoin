-- notes_pages.sql — page create/save/move/copy/delete reducers (E03 / #999).
-- Global lock order (plan §3.2 L): ① (owner, operation_id) advisory xact lock
-- → ② quick ensure per-user advisory lock (quick path only) → ④ every section
-- row lock touched by the operation, in ascending UUID order → ⑤ page/parent/
-- subtree/referencing page row locks in ascending UUID order → ⑥ receipt/audit/
-- notify. PATCH reads the page unlocked for its section id, locks that section,
-- then re-reads the page FOR UPDATE and rechecks section_id/revision; a
-- concurrent move is reported as retryable BZ338 instead of upgrading locks.
-- Move tree-version expectations (including the same-section shorthand) are
-- resolved inside the transaction after receipt replay and row locks. Content
-- save never bumps tree_version.
-- audit: EXEMPT Notes audit is written via notes_audit_write in the same transaction.

CREATE OR REPLACE FUNCTION public.notes_page_create(
  p_user_id             BIGINT,
  p_section_id          UUID,
  p_title               TEXT,
  p_content             JSONB,
  p_parent_page_id      UUID,
  p_before_page_id      UUID,
  p_after_page_id       UUID,
  p_operation_id        UUID,
  p_request_digest      TEXT,
  p_request_id          TEXT DEFAULT NULL,
  p_ip                  INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc          BIGINT;
  v_replay       jsonb;
  v_title        TEXT;
  v_content      JSONB;
  v_search_text  TEXT;
  v_notebook_id  UUID;
  v_kind         TEXT;
  v_is_default   boolean;
  v_tree_version BIGINT;
  v_parent_depth integer := 0;
  v_position     BIGINT;
  v_page_id      UUID;
  v_now          TIMESTAMPTZ := now();
  v_lock_id      UUID;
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
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'page_create', p_request_digest,
    jsonb_build_object('sectionId', p_section_id, 'parent', p_parent_page_id, 'before', p_before_page_id, 'after', p_after_page_id)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  v_content := COALESCE(p_content, '{"type":"doc","content":[]}'::jsonb);
  PERFORM public.notes_content_validate(v_content);
  v_search_text := public.notes_content_search_text(v_content);

  -- Lock order ④: section row lock.
  SELECT s.notebook_id, n.kind, s.is_default, s.tree_version
    INTO v_notebook_id, v_kind, v_is_default, v_tree_version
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

  IF p_before_page_id IS NOT NULL AND p_after_page_id IS NOT NULL THEN
    RAISE EXCEPTION 'notes move accepts at most one anchor'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;

  -- Lock order ⑤: parent/anchor page rows in ascending UUID order.
  FOR v_lock_id IN
    SELECT p.id FROM public.notes_pages p
     WHERE p.id = ANY(ARRAY[p_parent_page_id, p_before_page_id, p_after_page_id])
       AND p.id IS NOT NULL
       AND p.section_id = p_section_id
       AND p.notebook_id = v_notebook_id
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     ORDER BY p.id
     FOR UPDATE
  LOOP
    NULL;
  END LOOP;

  IF p_parent_page_id IS NOT NULL THEN
    IF NOT EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_parent_page_id
         AND p.section_id = p_section_id
         AND p.notebook_id = v_notebook_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) THEN
      RAISE EXCEPTION 'notes parent page is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    v_parent_depth := COALESCE(cardinality(
      public.notes_page_ancestor_ids(p_user_id, p_parent_page_id)
    ), 0) + 1;
    IF v_parent_depth + 1 > 8 THEN
      RAISE EXCEPTION 'notes tree depth limit exceeded'
        USING ERRCODE = 'BZ343',
              HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
    END IF;
  END IF;

  v_position := public.notes_page_anchor_position(
    p_user_id, p_section_id, p_parent_page_id,
    p_before_page_id, p_after_page_id, NULL
  );

  INSERT INTO public.notes_pages (
    owner_user_id, notebook_id, section_id, parent_page_id, position,
    title, content, content_schema_version, search_text, revision,
    categories, color, updated_by_user_id, created_at, updated_at
  ) VALUES (
    p_user_id, v_notebook_id, p_section_id, p_parent_page_id, v_position,
    v_title, v_content, 1, v_search_text, 1,
    ARRAY[]::text[], NULL, p_user_id, v_now, v_now
  )
  RETURNING id INTO v_page_id;

  UPDATE public.notes_sections s
     SET tree_version = s.tree_version + 1, updated_at = v_now
   WHERE s.id = p_section_id
     AND s.notebook_id = v_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
  RETURNING s.tree_version INTO v_tree_version;
  IF NOT FOUND THEN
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
    p_user_id, p_operation_id, 'page_create', p_request_digest,
    'created', v_page_id, 1,
    v_notebook_id, p_section_id, p_parent_page_id, v_position,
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
      'sectionId', p_section_id,
      'revision', 1,
      'treeVersion', v_tree_version
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'created',
    'id', v_page_id,
    'pageId', v_page_id,
    'notebookId', v_notebook_id,
    'sectionId', p_section_id,
    'parentPageId', p_parent_page_id,
    'position', v_position,
    'revision', 1,
    'sourceTreeVersion', v_tree_version,
    'targetTreeVersion', v_tree_version
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_save(
  p_user_id        BIGINT,
  p_page_id        UUID,
  p_base_revision  BIGINT,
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
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc            BIGINT;
  v_replay         jsonb;
  v_section_id     UUID;
  v_notebook_id    UUID;
  v_tree_version   BIGINT;
  v_grant         UUID;
  v_cur            RECORD;
  v_title          TEXT;
  v_content        JSONB;
  v_search_text    TEXT;
  v_categories     TEXT[];
  v_color          TEXT;
  v_new_revision   BIGINT;
  v_new_updated    TIMESTAMPTZ;
  v_conflict_id    UUID;
  v_conflict_pos   BIGINT;
  v_conflict_time  TIMESTAMPTZ;
  v_new_tree       BIGINT;
  v_now            TIMESTAMPTZ := now();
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
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF p_base_revision IS NULL OR p_base_revision < 1 THEN
    RAISE EXCEPTION 'notes base revision is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );


  SELECT n.id INTO v_notebook_id
    FROM public.notes_notebooks n JOIN public.notes_pages p ON p.notebook_id = n.id
   WHERE p.id = p_page_id AND p.owner_user_id = n.owner_user_id
     AND public.notes_notebook_role(p_user_id, n.id) IN ('owner', 'editor') FOR SHARE OF n;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT m.grant_id INTO v_grant FROM public.notes_notebook_members m
   WHERE m.notebook_id = v_notebook_id AND m.member_user_id = p_user_id AND m.role = 'editor' FOR SHARE;
  IF p_content IS NULL OR p_categories IS NULL THEN
    RAISE EXCEPTION 'notes save requires a full editable snapshot'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  v_title := public.notes_title_normalize(p_title);
  PERFORM public.notes_content_validate(p_content);
  v_content := p_content;
  v_search_text := public.notes_content_search_text(v_content);
  v_categories := public.notes_categories_normalize(p_categories);
  v_color := public.notes_color_validate(p_color);

  -- Lock order: unlocked section lookup → section row lock → page FOR UPDATE
  -- re-read and recheck (never page → section lock upgrade).
  SELECT p.section_id INTO v_section_id
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT s.tree_version, s.notebook_id
    INTO v_tree_version, v_notebook_id
    FROM public.notes_sections s
   WHERE s.id = v_section_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) IN ('owner', 'editor')
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT * INTO v_cur
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.section_id = v_section_id
     AND p.notebook_id = v_notebook_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IN ('owner', 'editor')
   FOR UPDATE;
  IF NOT FOUND THEN
    IF EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) IN ('owner', 'editor')
    ) THEN
      RAISE EXCEPTION 'notes page moved concurrently'
        USING ERRCODE = 'BZ338',
              HINT = jsonb_build_object(
                'type', 'conflict',
                'slug', 'notes_tree_conflict',
                'currentSourceTreeVersion', v_tree_version,
                'currentTargetTreeVersion', v_tree_version
              )::text;
    END IF;
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'page_save', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    IF (v_replay->>'pageId')::uuid IS DISTINCT FROM p_page_id THEN
      RAISE EXCEPTION 'notes idempotency conflict'
      USING ERRCODE = 'BZ339', HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
    END IF;
    RETURN v_replay;
  END IF;
  IF p_base_revision > v_cur.revision THEN
    RAISE EXCEPTION 'notes base revision is ahead of current revision'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;

  IF v_cur.title = v_title
     AND v_cur.content = v_content
     AND v_cur.categories = v_categories
     AND v_cur.color IS NOT DISTINCT FROM v_color THEN
    INSERT INTO public.notes_operation_receipts (
      actor_grant_id, owner_user_id, operation_id, operation_kind, request_digest,
      result_outcome, result_page_id, result_revision, result_current_revision,
      result_notebook_id, result_section_id, result_parent_page_id, result_position,
      result_source_tree_version, result_target_tree_version, created_at
    ) VALUES (
      v_grant, p_user_id, p_operation_id, 'page_save', p_request_digest,
      'unchanged', p_page_id, v_cur.revision, v_cur.revision,
      v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_cur.position,
      v_tree_version, v_tree_version, v_now
    );
    RETURN jsonb_build_object(
      'outcome', 'unchanged',
      'pageId', p_page_id,
      'revision', v_cur.revision,
      'updatedAt', public.notes_iso_utc(v_cur.updated_at),
      'sourceTreeVersion', v_tree_version,
      'targetTreeVersion', v_tree_version,
      'sectionId', v_cur.section_id,
      'notebookId', v_cur.notebook_id,
      'parentPageId', v_cur.parent_page_id,
      'position', v_cur.position
    );
  END IF;

  IF p_base_revision = v_cur.revision THEN
    UPDATE public.notes_pages p
       SET title = v_title,
           content = v_content,
           content_schema_version = 1,
           search_text = v_search_text,
           categories = v_categories,
           color = v_color,
           revision = p.revision + 1,
           updated_at = v_now,
           updated_by_user_id = p_user_id
     WHERE p.id = p_page_id
       AND p.notebook_id = v_cur.notebook_id
       AND p.revision = p_base_revision
       AND p.section_id = v_cur.section_id
       AND public.notes_notebook_role(p_user_id, p.notebook_id) IN ('owner', 'editor')
    RETURNING p.revision, p.updated_at INTO v_new_revision, v_new_updated;
    IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;

    INSERT INTO public.notes_operation_receipts (
      actor_grant_id, owner_user_id, operation_id, operation_kind, request_digest,
      result_outcome, result_page_id, result_revision, result_current_revision,
      result_notebook_id, result_section_id, result_parent_page_id, result_position,
      result_source_tree_version, result_target_tree_version, created_at
    ) VALUES (
      v_grant, p_user_id, p_operation_id, 'page_save', p_request_digest,
      'saved', p_page_id, v_new_revision, v_new_revision,
      v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_cur.position,
      v_tree_version, v_tree_version, v_now
    );

    PERFORM public.notes_audit_write(
      p_user_id, v_cur.notebook_id, 'page.save', 'page', p_page_id,
      p_request_id, p_operation_id, 'success', p_ip
    );
    PERFORM public.notes_notify_edit(v_cur.owner_user_id, p_user_id,
      jsonb_build_object(
        'event', 'page.saved',
        'pageId', p_page_id,
        'notebookId', v_cur.notebook_id,
        'sectionId', v_cur.section_id,
        'revision', v_new_revision,
        'treeVersion', v_tree_version
      )::text
    );

    RETURN jsonb_build_object(
      'outcome', 'saved',
      'pageId', p_page_id,
      'revision', v_new_revision,
      'updatedAt', public.notes_iso_utc(v_new_updated),
      'sourceTreeVersion', v_tree_version,
      'targetTreeVersion', v_tree_version,
      'sectionId', v_cur.section_id,
      'notebookId', v_cur.notebook_id,
      'parentPageId', v_cur.parent_page_id,
      'position', v_cur.position
    );
  END IF;

  -- Stale revision: keep both versions. The head page is untouched (revision
  -- unchanged); append a conflict copy in the same scope and bump tree_version.
  v_conflict_pos := public.notes_scope_next_position(
    p_user_id, v_cur.section_id, v_cur.parent_page_id, NULL
  );
  INSERT INTO public.notes_pages (
    owner_user_id, notebook_id, section_id, parent_page_id, position,
    title, content, content_schema_version, search_text, revision,
    categories, color, conflict_of_page_id, conflict_base_revision,
    copied_from_page_id, updated_by_user_id, created_at, updated_at
  ) VALUES (
    v_cur.owner_user_id, v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_conflict_pos,
    v_title, v_content, 1, v_search_text, 1,
    v_categories, v_color, p_page_id, p_base_revision,
    NULL, p_user_id, v_now, v_now
  )
  RETURNING id, updated_at INTO v_conflict_id, v_conflict_time;

  UPDATE public.notes_sections s
     SET tree_version = s.tree_version + 1, updated_at = v_now
   WHERE s.id = v_cur.section_id
     AND s.notebook_id = v_cur.notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) IN ('owner', 'editor')
  RETURNING s.tree_version INTO v_new_tree;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    actor_grant_id, owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision, result_current_revision,
    result_conflict_page_id, result_conflict_revision,
    result_notebook_id, result_section_id, result_parent_page_id, result_position,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    v_grant, p_user_id, p_operation_id, 'page_save', p_request_digest,
    'conflict_copy', p_page_id, v_cur.revision, v_cur.revision,
    v_conflict_id, 1,
    v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_conflict_pos,
    v_new_tree, v_new_tree, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_cur.notebook_id, 'page.conflict_copy', 'page', v_conflict_id,
    p_request_id, p_operation_id, 'conflict', p_ip
  );
  PERFORM public.notes_notify_edit(v_cur.owner_user_id, p_user_id,
    jsonb_build_object(
      'event', 'page.conflict_copy',
      'pageId', p_page_id,
      'conflictCopyId', v_conflict_id,
      'conflictCopyRevision', 1,
      'currentRevision', v_cur.revision,
      'notebookId', v_cur.notebook_id,
      'sectionId', v_cur.section_id,
      'treeVersion', v_new_tree
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'conflict_copy',
    'pageId', p_page_id,
    'currentRevision', v_cur.revision,
    'conflictCopyId', v_conflict_id,
    'conflictCopyRevision', 1,
    'conflictOfPageId', p_page_id,
    'conflictBaseRevision', p_base_revision,
    'revision', v_cur.revision,
    'updatedAt', public.notes_iso_utc(v_conflict_time),
    'sectionId', v_cur.section_id,
    'notebookId', v_cur.notebook_id,
    'parentPageId', v_cur.parent_page_id,
    'position', v_conflict_pos,
    'sourceTreeVersion', v_new_tree,
    'targetTreeVersion', v_new_tree
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_move(
  p_user_id                        BIGINT,
  p_page_id                        UUID,
  p_target_section_id              UUID,
  p_target_parent_page_id          UUID,
  p_before_page_id                 UUID,
  p_after_page_id                  UUID,
  p_expected_source_tree_version   BIGINT,
  p_expected_target_tree_version   BIGINT,
  p_operation_id                   UUID,
  p_request_digest                 TEXT,
  p_request_id                     TEXT DEFAULT NULL,
  p_ip                             INET DEFAULT NULL,
  p_expected_tree_version          BIGINT DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc               BIGINT;
  v_replay            jsonb;
  v_source_section    UUID;
  v_page_nb           UUID;
  v_target_section    UUID := p_target_section_id;
  v_source_nb         UUID;
  v_target_nb         UUID;
  v_source_tree       BIGINT;
  v_target_tree       BIGINT;
  v_expected_source   BIGINT;
  v_expected_target   BIGINT;
  v_source_kind       TEXT;
  v_target_kind       TEXT;
  v_source_default    boolean;
  v_target_default    boolean;
  v_locked_source     boolean := FALSE;
  v_locked_target     boolean := FALSE;
  v_sec               RECORD;
  v_page              RECORD;
  v_desc_ids          UUID[];
  v_lock_ids          UUID[];
  v_lock_id           UUID;
  v_parent_depth      integer := 0;
  v_subtree_height    integer := 1;
  v_ancestors         UUID[];
  v_new_position      BIGINT;
  v_same_container    boolean;
  v_prev_sib          UUID;
  v_next_sib          UUID;
  v_unchanged         boolean := FALSE;
  v_new_source_tree   BIGINT;
  v_new_target_tree   BIGINT;
  v_now               TIMESTAMPTZ := now();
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
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF p_target_section_id IS NULL THEN
    RAISE EXCEPTION 'notes move requires a target section'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'page_move', p_request_digest,
    jsonb_build_object('sectionId', p_target_section_id, 'pageId', p_page_id, 'parent', p_target_parent_page_id, 'before', p_before_page_id, 'after', p_after_page_id)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  IF p_before_page_id IS NOT NULL AND p_after_page_id IS NOT NULL THEN
    RAISE EXCEPTION 'notes move accepts at most one anchor'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;

  -- Unlocked read only to discover the source section for the ascending
  -- section lock order; the page is re-read FOR UPDATE after locking.
  SELECT p.section_id, p.notebook_id INTO v_source_section, v_page_nb
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  FOR v_sec IN
    SELECT s.id, s.notebook_id, s.tree_version, s.is_default, n.kind
      FROM public.notes_sections s
      JOIN public.notes_notebooks n ON n.id = s.notebook_id
     WHERE s.id = ANY(ARRAY[v_source_section, v_target_section])
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
     ORDER BY s.id
     FOR UPDATE OF s
  LOOP
    IF v_sec.id = v_source_section THEN
      v_source_nb := v_sec.notebook_id;
      v_source_tree := v_sec.tree_version;
      v_source_kind := v_sec.kind;
      v_source_default := v_sec.is_default;
      v_locked_source := TRUE;
    END IF;
    IF v_sec.id = v_target_section THEN
      v_target_nb := v_sec.notebook_id;
      v_target_tree := v_sec.tree_version;
      v_target_kind := v_sec.kind;
      v_target_default := v_sec.is_default;
      v_locked_target := TRUE;
    END IF;
  END LOOP;
  IF NOT v_locked_source OR NOT v_locked_target THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_target_nb IS DISTINCT FROM v_source_nb OR v_page_nb IS DISTINCT FROM v_source_nb THEN
    RAISE EXCEPTION 'notes pages cannot move across notebooks'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;
  IF v_source_kind = 'quick_notes' OR v_source_default
     OR v_target_kind = 'quick_notes' OR v_target_default THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  SELECT * INTO v_page
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.section_id = v_source_section
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    IF EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) THEN
      RAISE EXCEPTION 'notes page moved concurrently'
        USING ERRCODE = 'BZ338',
              HINT = jsonb_build_object(
                'type', 'conflict',
                'slug', 'notes_tree_conflict',
                'currentSourceTreeVersion', v_source_tree,
                'currentTargetTreeVersion', v_target_tree
              )::text;
    END IF;
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  v_expected_source := COALESCE(p_expected_source_tree_version, p_expected_tree_version);
  IF v_expected_source IS NULL THEN
    RAISE EXCEPTION 'notes move requires an expected source tree version'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF v_target_section = v_source_section THEN
    v_expected_target := COALESCE(p_expected_target_tree_version, p_expected_tree_version);
  ELSE
    v_expected_target := p_expected_target_tree_version;
  END IF;
  IF v_expected_target IS NULL THEN
    RAISE EXCEPTION 'notes move requires an explicit target tree version across sections'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF v_expected_source IS DISTINCT FROM v_source_tree
     OR v_expected_target IS DISTINCT FROM v_target_tree THEN
    RAISE EXCEPTION 'notes tree version conflict'
      USING ERRCODE = 'BZ338',
            HINT = jsonb_build_object(
              'type', 'conflict',
              'slug', 'notes_tree_conflict',
              'currentSourceTreeVersion', v_source_tree,
              'currentTargetTreeVersion', v_target_tree
            )::text;
  END IF;

  v_parent_depth := 0;
  IF p_target_parent_page_id IS NOT NULL THEN
    IF p_target_parent_page_id = p_page_id THEN
      RAISE EXCEPTION 'notes page cannot be its own parent'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_target_parent_page_id
         AND p.section_id = v_target_section
         AND p.notebook_id = v_source_nb
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) THEN
      RAISE EXCEPTION 'notes target parent is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    v_ancestors := public.notes_page_ancestor_ids(p_user_id, p_target_parent_page_id);
    IF p_page_id = ANY(v_ancestors) THEN
      RAISE EXCEPTION 'notes page cannot move into its own descendant'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    v_parent_depth := COALESCE(cardinality(v_ancestors), 0) + 1;
  END IF;

  v_desc_ids := public.notes_page_descendant_ids(p_user_id, p_page_id);
  IF COALESCE(cardinality(v_desc_ids), 0) > 1000 THEN
    RAISE EXCEPTION 'notes subtree exceeds 1000 pages'
      USING ERRCODE = 'BZ343',
            HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
  END IF;

  WITH RECURSIVE st AS (
    SELECT p.id, 1 AS rel_depth
      FROM public.notes_pages p
     WHERE p.id = p_page_id
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    UNION ALL
    SELECT c.id, st.rel_depth + 1
      FROM st
      JOIN public.notes_pages c ON c.parent_page_id = st.id
     WHERE st.rel_depth < 1000
       AND public.notes_notebook_role(p_user_id, c.notebook_id) = 'owner'
  )
  SELECT COALESCE(MAX(rel_depth), 1) INTO v_subtree_height FROM st;
  IF v_parent_depth + v_subtree_height > 8 THEN
    RAISE EXCEPTION 'notes tree depth limit exceeded'
      USING ERRCODE = 'BZ343',
            HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
  END IF;

  -- Lock order ⑤: all affected page rows in ascending UUID order.
  v_lock_ids := v_desc_ids;
  IF p_target_parent_page_id IS NOT NULL THEN
    v_lock_ids := array_append(v_lock_ids, p_target_parent_page_id);
  END IF;
  IF p_before_page_id IS NOT NULL THEN
    v_lock_ids := array_append(v_lock_ids, p_before_page_id);
  END IF;
  IF p_after_page_id IS NOT NULL THEN
    v_lock_ids := array_append(v_lock_ids, p_after_page_id);
  END IF;
  FOR v_lock_id IN
    SELECT p.id FROM public.notes_pages p
     WHERE p.id = ANY(v_lock_ids)
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
       AND (
         (p.id = ANY(v_desc_ids)
          AND p.section_id = v_source_section
          AND p.notebook_id = v_source_nb)
         OR (p.id = ANY(ARRAY[p_target_parent_page_id, p_before_page_id, p_after_page_id])
             AND p.id IS NOT NULL
             AND p.section_id = v_target_section
             AND p.notebook_id = v_target_nb)
       )
     ORDER BY p.id
     FOR UPDATE
  LOOP
    NULL;
  END LOOP;

  -- Unchanged detection: container same and the requested anchor is already
  -- satisfied (append while last / before immediate next / after immediate prev).
  v_same_container := (v_target_section = v_source_section
    AND p_target_parent_page_id IS NOT DISTINCT FROM v_page.parent_page_id);
  IF v_same_container THEN
    SELECT p.id INTO v_prev_sib
      FROM public.notes_pages p
     WHERE p.section_id = v_source_section
       AND p.parent_page_id IS NOT DISTINCT FROM v_page.parent_page_id
       AND p.id <> p_page_id
       AND (p.position < v_page.position
            OR (p.position = v_page.position AND p.id < p_page_id))
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     ORDER BY p.position DESC, p.id DESC
     LIMIT 1;
    SELECT p.id INTO v_next_sib
      FROM public.notes_pages p
     WHERE p.section_id = v_source_section
       AND p.parent_page_id IS NOT DISTINCT FROM v_page.parent_page_id
       AND p.id <> p_page_id
       AND (p.position > v_page.position
            OR (p.position = v_page.position AND p.id > p_page_id))
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     ORDER BY p.position ASC, p.id ASC
     LIMIT 1;
    v_unchanged :=
      (p_before_page_id IS NULL AND p_after_page_id IS NULL AND v_next_sib IS NULL)
      OR (p_before_page_id IS NOT NULL AND p_after_page_id IS NULL
          AND p_before_page_id = v_next_sib)
      OR (p_after_page_id IS NOT NULL AND p_before_page_id IS NULL
          AND p_after_page_id = v_prev_sib);
    IF v_unchanged THEN
      INSERT INTO public.notes_operation_receipts (
        owner_user_id, operation_id, operation_kind, request_digest,
        result_outcome, result_page_id, result_revision,
        result_notebook_id, result_section_id, result_parent_page_id, result_position,
        result_source_tree_version, result_target_tree_version, created_at
      ) VALUES (
        p_user_id, p_operation_id, 'page_move', p_request_digest,
        'unchanged', p_page_id, v_page.revision,
        v_source_nb, v_source_section, v_page.parent_page_id, v_page.position,
        v_source_tree, v_target_tree, v_now
      );
      RETURN jsonb_build_object(
        'outcome', 'unchanged',
        'pageId', p_page_id,
        'revision', v_page.revision,
        'sectionId', v_source_section,
        'notebookId', v_source_nb,
        'parentPageId', v_page.parent_page_id,
        'position', v_page.position,
        'sourceTreeVersion', v_source_tree,
        'targetTreeVersion', v_target_tree
      );
    END IF;
  END IF;

  v_new_position := public.notes_page_anchor_position(
    p_user_id, v_target_section, p_target_parent_page_id,
    p_before_page_id, p_after_page_id, p_page_id
  );

  -- Update the moving root, then all descendants (same notebook, possibly new
  -- section). The deferred composite FKs validate the final subtree state.
  UPDATE public.notes_pages p
     SET section_id = v_target_section,
         parent_page_id = p_target_parent_page_id,
         position = v_new_position
   WHERE p.id = p_page_id
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_target_section IS DISTINCT FROM v_source_section THEN
    UPDATE public.notes_pages p
       SET section_id = v_target_section
     WHERE p.id = ANY(v_desc_ids)
       AND p.id <> p_page_id
       AND p.notebook_id = v_source_nb
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  END IF;

  IF v_target_section = v_source_section THEN
    UPDATE public.notes_sections s
       SET tree_version = s.tree_version + 1, updated_at = v_now
     WHERE s.id = v_source_section
       AND s.notebook_id = v_source_nb
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
    RETURNING s.tree_version INTO v_new_source_tree;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
        USING ERRCODE = 'BZ334',
              HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
    v_new_target_tree := v_new_source_tree;
  ELSE
    UPDATE public.notes_sections s
       SET tree_version = s.tree_version + 1, updated_at = v_now
     WHERE s.id = v_source_section
       AND s.notebook_id = v_source_nb
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
    RETURNING s.tree_version INTO v_new_source_tree;
    UPDATE public.notes_sections s
       SET tree_version = s.tree_version + 1, updated_at = v_now
     WHERE s.id = v_target_section
       AND s.notebook_id = v_target_nb
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
    RETURNING s.tree_version INTO v_new_target_tree;
    IF v_new_source_tree IS NULL OR v_new_target_tree IS NULL THEN
      RAISE EXCEPTION 'notes not found'
        USING ERRCODE = 'BZ334',
              HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision,
    result_notebook_id, result_section_id, result_parent_page_id, result_position,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'page_move', p_request_digest,
    'moved', p_page_id, v_page.revision,
    v_source_nb, v_target_section, p_target_parent_page_id, v_new_position,
    v_new_source_tree, v_new_target_tree, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_source_nb, 'page.move', 'page', p_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.moved',
      'pageId', p_page_id,
      'notebookId', v_source_nb,
      'sectionId', v_target_section,
      'sourceTreeVersion', v_new_source_tree,
      'targetTreeVersion', v_new_target_tree
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'moved',
    'pageId', p_page_id,
    'revision', v_page.revision,
    'notebookId', v_source_nb,
    'sectionId', v_target_section,
    'parentPageId', p_target_parent_page_id,
    'position', v_new_position,
    'sourceTreeVersion', v_new_source_tree,
    'targetTreeVersion', v_new_target_tree
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_copy(
  p_user_id              BIGINT,
  p_page_id              UUID,
  p_target_section_id    UUID,
  p_target_parent_page_id UUID,
  p_title                TEXT,
  p_operation_id         UUID,
  p_request_digest       TEXT,
  p_request_id           TEXT DEFAULT NULL,
  p_ip                   INET DEFAULT NULL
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
  v_source_section UUID;
  v_page_nb       UUID;
  v_target_section UUID := p_target_section_id;
  v_source_nb     UUID;
  v_target_nb     UUID;
  v_source_kind   TEXT;
  v_target_kind   TEXT;
  v_target_default boolean;
  v_source_tree   BIGINT;
  v_target_tree   BIGINT;
  v_locked_source boolean := FALSE;
  v_locked_target boolean := FALSE;
  v_sec           RECORD;
  v_src           RECORD;
  v_title         TEXT;
  v_position      BIGINT;
  v_new_id        UUID;
  v_new_tree      BIGINT;
  v_parent_depth  integer := 0;
  v_lock_id       UUID;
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
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF p_target_section_id IS NULL THEN
    RAISE EXCEPTION 'notes copy requires a target section'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'page_copy', p_request_digest,
    jsonb_build_object('sectionId', p_target_section_id, 'pageId', p_page_id, 'parent', p_target_parent_page_id)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  SELECT p.section_id, p.notebook_id INTO v_source_section, v_page_nb
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  FOR v_sec IN
    SELECT s.id, s.notebook_id, s.tree_version, s.is_default, n.kind
      FROM public.notes_sections s
      JOIN public.notes_notebooks n ON n.id = s.notebook_id
     WHERE s.id = ANY(ARRAY[v_source_section, v_target_section])
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
     ORDER BY s.id
     FOR UPDATE OF s
  LOOP
    IF v_sec.id = v_source_section THEN
      v_source_nb := v_sec.notebook_id;
      v_source_kind := v_sec.kind;
      v_source_tree := v_sec.tree_version;
      v_locked_source := TRUE;
    END IF;
    IF v_sec.id = v_target_section THEN
      v_target_nb := v_sec.notebook_id;
      v_target_kind := v_sec.kind;
      v_target_default := v_sec.is_default;
      v_target_tree := v_sec.tree_version;
      v_locked_target := TRUE;
    END IF;
  END LOOP;
  IF NOT v_locked_source OR NOT v_locked_target THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_target_kind = 'quick_notes' OR v_target_default THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;
  IF v_target_section IS DISTINCT FROM v_source_section
     AND v_target_nb IS DISTINCT FROM v_source_nb THEN
    -- Cross-notebook copy into another own standard notebook is allowed.
    NULL;
  END IF;

  -- Lock order ⑤: source page and target parent in ascending UUID order.
  FOR v_lock_id IN
    SELECT p.id FROM public.notes_pages p
     WHERE p.id = ANY(ARRAY[p_page_id, p_target_parent_page_id])
       AND p.id IS NOT NULL
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
       AND (
         (p.id = p_page_id
          AND p.section_id = v_source_section
          AND p.notebook_id = v_source_nb)
         OR (p.id = p_target_parent_page_id
             AND p.section_id = v_target_section
             AND p.notebook_id = v_target_nb)
       )
     ORDER BY p.id
     FOR UPDATE
  LOOP
    NULL;
  END LOOP;
  SELECT * INTO v_src
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.section_id = v_source_section
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF NOT FOUND THEN
    IF EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) THEN
      RAISE EXCEPTION 'notes page moved concurrently'
        USING ERRCODE = 'BZ338',
              HINT = jsonb_build_object(
                'type', 'conflict',
                'slug', 'notes_tree_conflict',
                'currentSourceTreeVersion', v_source_tree,
                'currentTargetTreeVersion', v_target_tree
              )::text;
    END IF;
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  IF p_title IS NULL THEN
    v_title := v_src.title;
  ELSE
    v_title := public.notes_title_normalize(p_title);
  END IF;

  IF p_target_parent_page_id IS NOT NULL THEN
    PERFORM 1 FROM public.notes_pages p
     WHERE p.id = p_target_parent_page_id
       AND p.section_id = v_target_section
       AND p.notebook_id = v_target_nb
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes target parent is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    v_parent_depth := COALESCE(cardinality(
      public.notes_page_ancestor_ids(p_user_id, p_target_parent_page_id)
    ), 0) + 1;
    IF v_parent_depth + 1 > 8 THEN
      RAISE EXCEPTION 'notes tree depth limit exceeded'
        USING ERRCODE = 'BZ343',
              HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
    END IF;
  END IF;

  v_position := public.notes_scope_next_position(
    p_user_id, v_target_section, p_target_parent_page_id, NULL
  );

  INSERT INTO public.notes_pages (
    owner_user_id, notebook_id, section_id, parent_page_id, position,
    title, content, content_schema_version, search_text, revision,
    categories, color, conflict_of_page_id, conflict_base_revision,
    copied_from_page_id, updated_by_user_id, created_at, updated_at
  ) VALUES (
    p_user_id, v_target_nb, v_target_section, p_target_parent_page_id, v_position,
    v_title, v_src.content, 1, v_src.search_text, 1,
    v_src.categories, v_src.color, NULL, NULL,
    p_page_id, p_user_id, v_now, v_now
  )
  RETURNING id INTO v_new_id;

  UPDATE public.notes_sections s
     SET tree_version = s.tree_version + 1, updated_at = v_now
   WHERE s.id = v_target_section
     AND s.notebook_id = v_target_nb
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
  RETURNING s.tree_version INTO v_new_tree;
  IF NOT FOUND THEN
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
    p_user_id, p_operation_id, 'page_copy', p_request_digest,
    'copied', v_new_id, 1,
    v_target_nb, v_target_section, p_target_parent_page_id, v_position,
    CASE WHEN v_target_section = v_source_section THEN v_new_tree ELSE v_source_tree END,
    v_new_tree, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_target_nb, 'page.copy', 'page', v_new_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.copied',
      'pageId', v_new_id,
      'copiedFromPageId', p_page_id,
      'notebookId', v_target_nb,
      'sectionId', v_target_section,
      'revision', 1,
      'treeVersion', v_new_tree
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'copied',
    'id', v_new_id,
    'pageId', v_new_id,
    'copiedFromPageId', p_page_id,
    'notebookId', v_target_nb,
    'sectionId', v_target_section,
    'parentPageId', p_target_parent_page_id,
    'position', v_position,
    'revision', 1,
    'sourceTreeVersion', CASE WHEN v_target_section = v_source_section THEN v_new_tree ELSE v_source_tree END,
    'targetTreeVersion', v_new_tree
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_delete(
  p_user_id        BIGINT,
  p_page_id        UUID,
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
  v_guc            BIGINT;
  v_replay         jsonb;
  v_source_section UUID;
  v_source_nb      UUID;
  v_source_tree    BIGINT;
  v_page           RECORD;
  v_desc_ids       UUID[];
  v_section_ids    UUID[];
  v_ref_ids        UUID[];
  v_page_lock_ids  UUID[];
  v_unlocked_ref   boolean := FALSE;
  v_locked_source  boolean := FALSE;
  v_lock_id        UUID;
  v_deleted        BIGINT := 0;
  v_new_tree       BIGINT;
  v_now            TIMESTAMPTZ := now();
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
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'page_delete', p_request_digest,
    jsonb_build_object('pageId', p_page_id)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  -- Unlocked read only to discover the source section for ascending section
  -- lock order; the page is re-read FOR UPDATE after all sections are locked.
  SELECT p.section_id, p.notebook_id INTO v_source_section, v_source_nb
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  -- Pre-compute the subtree and every affected section (the source section plus
  -- sections holding pages with conflict_of_page_id/copied_from_page_id into
  -- the subtree) so section locks are acquired in ascending UUID order (④)
  -- before any page row lock (⑤), avoiding cross-section delete deadlocks.
  v_desc_ids := public.notes_page_descendant_ids(p_user_id, p_page_id);
  IF COALESCE(cardinality(v_desc_ids), 0) = 0 THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF cardinality(v_desc_ids) > 1000 THEN
    RAISE EXCEPTION 'notes subtree exceeds 1000 pages'
      USING ERRCODE = 'BZ343',
            HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
  END IF;
  SELECT COALESCE(array_agg(affected.sid ORDER BY affected.sid), ARRAY[]::uuid[])
    INTO v_section_ids
    FROM (
      SELECT v_source_section AS sid
      UNION
      SELECT p.section_id
        FROM public.notes_pages p
       WHERE (p.conflict_of_page_id = ANY(v_desc_ids)
              OR p.copied_from_page_id = ANY(v_desc_ids))
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) AS affected;

  FOR v_lock_id IN
    SELECT s.id
      FROM public.notes_sections s
     WHERE s.id = ANY(v_section_ids)
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
     ORDER BY s.id
     FOR UPDATE
  LOOP
    IF v_lock_id = v_source_section THEN
      v_locked_source := TRUE;
    END IF;
  END LOOP;
  IF NOT v_locked_source THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT s.tree_version INTO v_source_tree
    FROM public.notes_sections s
   WHERE s.id = v_source_section
     AND s.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  SELECT * INTO v_page
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.section_id = v_source_section
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    IF EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) THEN
      RAISE EXCEPTION 'notes page moved concurrently'
        USING ERRCODE = 'BZ338',
              HINT = jsonb_build_object(
                'type', 'conflict',
                'slug', 'notes_tree_conflict',
                'currentSourceTreeVersion', v_source_tree,
                'currentTargetTreeVersion', v_source_tree
              )::text;
    END IF;
      RAISE EXCEPTION 'notes not found'
        USING ERRCODE = 'BZ334',
              HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  -- Recompute the subtree under the source section lock and verify that every
  -- referencing page lives in a section locked above.
  v_desc_ids := public.notes_page_descendant_ids(p_user_id, p_page_id);
  IF COALESCE(cardinality(v_desc_ids), 0) = 0 THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF cardinality(v_desc_ids) > 1000 THEN
    RAISE EXCEPTION 'notes subtree exceeds 1000 pages'
      USING ERRCODE = 'BZ343',
            HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
  END IF;
  SELECT COALESCE(array_agg(p.id ORDER BY p.id), ARRAY[]::uuid[]),
         COALESCE(bool_or(NOT (p.section_id = ANY(v_section_ids))), FALSE)
    INTO v_ref_ids, v_unlocked_ref
    FROM public.notes_pages p
   WHERE (p.conflict_of_page_id = ANY(v_desc_ids)
          OR p.copied_from_page_id = ANY(v_desc_ids))
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF v_unlocked_ref THEN
    RAISE EXCEPTION 'notes page delete raced with a concurrent reference'
      USING ERRCODE = 'BZ338',
            HINT = jsonb_build_object(
              'type', 'conflict',
              'slug', 'notes_tree_conflict',
              'currentSourceTreeVersion', v_source_tree,
              'currentTargetTreeVersion', v_source_tree
            )::text;
  END IF;

  -- Lock order ⑤: descendants plus every referencing page in ascending UUID.
  v_page_lock_ids := v_desc_ids || COALESCE(v_ref_ids, ARRAY[]::uuid[]);
  FOR v_lock_id IN
    SELECT p.id FROM public.notes_pages p
     WHERE p.id = ANY(v_page_lock_ids)
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     ORDER BY p.id
     FOR UPDATE
  LOOP
    NULL;
  END LOOP;

  -- Clear both conflict metadata columns together before the FK can null only
  -- conflict_of_page_id (notes_pages_conflict_pair_check).
  UPDATE public.notes_pages p
     SET conflict_of_page_id = NULL,
         conflict_base_revision = NULL
   WHERE p.conflict_of_page_id = ANY(v_desc_ids)
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';

  DELETE FROM public.notes_pages p
   WHERE p.id = ANY(v_desc_ids)
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  IF v_deleted = 0 THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  UPDATE public.notes_sections s
     SET tree_version = s.tree_version + 1, updated_at = v_now
   WHERE s.id = v_source_section
     AND s.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
  RETURNING s.tree_version INTO v_new_tree;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision,
    result_notebook_id, result_section_id, result_deleted_count,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'page_delete', p_request_digest,
    'deleted', p_page_id, v_page.revision,
    v_source_nb, v_source_section, v_deleted,
    v_new_tree, v_new_tree, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_source_nb, 'page.delete', 'page', p_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.deleted',
      'pageId', p_page_id,
      'notebookId', v_source_nb,
      'sectionId', v_source_section,
      'deletedCount', v_deleted,
      'treeVersion', v_new_tree
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'deleted',
    'pageId', p_page_id,
    'notebookId', v_source_nb,
    'sectionId', v_source_section,
    'deletedCount', v_deleted,
    'sourceTreeVersion', v_new_tree,
    'targetTreeVersion', v_new_tree
  );
END;
$$;

-- notes_receipts.sql — idempotency receipt replay helper for Notes operations.
-- Receipts store only a request digest (SHA-256 hex) and identifiers/versions:
-- never title, content, search_text, categories, color or mail source.
-- Replay rebuilds each operation's first-response JSON shape from those
-- columns (plus the current display title / copy source / conflict base while
-- the referenced row is visible) instead of dropping null or derived keys.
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
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_row RECORD;
  v_role text;
  v_grant uuid;
  v_out jsonb;
  v_title text;
  v_copied_from uuid;
  v_conflict_base bigint;
BEGIN
  IF p_owner_user_id IS NULL OR p_owner_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_owner_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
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
  -- Import receipts belong to the active owner and carry no notebook grant.
  IF v_row.operation_kind IN ('import_batch_create','import_batch_run','import_batch_cancel',
                               'import_item_correct','import_item_resolve') THEN
    IF v_row.operation_kind IS DISTINCT FROM p_operation_kind
       OR v_row.request_digest IS DISTINCT FROM p_request_digest
       OR v_row.actor_grant_id IS NOT NULL THEN
      RAISE EXCEPTION 'notes idempotency key reused with different request'
        USING ERRCODE = 'BZ339', HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
    END IF;
    -- Never reconstruct an earlier response from mutable (or pruned) batch rows.
    RETURN jsonb_strip_nulls(jsonb_build_object(
      'batchId', v_row.result_batch_id, 'revision', v_row.result_revision,
      'status', v_row.result_batch_status, 'outcome', v_row.result_outcome,
      'itemId', v_row.result_item_id, 'itemRevision', v_row.result_item_revision,
      'pageId', v_row.result_page_id
    ));
  END IF;
  v_role := public.notes_notebook_role(p_owner_user_id, v_row.result_notebook_id);
  IF v_role IS NULL OR (v_role <> 'owner' AND (
      v_role <> 'editor' OR v_row.operation_kind NOT IN ('page_save','attachment_add','attachment_remove')
      OR (v_row.operation_kind <> 'page_save'
          AND NOT public.notes_attachment_access(p_owner_user_id, v_row.result_notebook_id))
  )) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_role = 'editor' THEN
    SELECT m.grant_id INTO v_grant FROM public.notes_notebook_members m
     WHERE m.member_user_id = p_owner_user_id AND m.notebook_id = v_row.result_notebook_id;
  END IF;
  IF v_row.result_page_id IS NOT NULL AND v_row.operation_kind <> 'page_delete' AND NOT EXISTS (
    SELECT 1 FROM public.notes_pages p
     WHERE p.id = v_row.result_page_id AND p.notebook_id = v_row.result_notebook_id
       AND public.notes_notebook_role(p_owner_user_id, p.notebook_id) = v_role
  ) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF (v_role = 'editor' AND v_grant IS NULL)
     OR (v_row.operation_kind IN ('page_save','attachment_add','attachment_remove','page_create_attached',
                                  'page_share_copy','page_create','page_move','page_copy','quick_page_create',
                                  'quick_page_from_mail','page_mail_ref_attach','page_mail_ref_detach')
         AND (v_row.result_page_id IS NULL OR v_row.result_revision IS NULL))
     OR (v_row.result_outcome = 'conflict_copy' AND NOT EXISTS (
       SELECT 1 FROM public.notes_pages p WHERE p.id = v_row.result_conflict_page_id
         AND p.notebook_id = v_row.result_notebook_id AND p.conflict_of_page_id = v_row.result_page_id
         AND public.notes_notebook_role(p_owner_user_id,p.notebook_id) = v_role
     ))
     OR v_row.actor_grant_id IS DISTINCT FROM v_grant OR v_row.operation_kind IS DISTINCT FROM p_operation_kind
     OR v_row.request_digest IS DISTINCT FROM p_request_digest THEN
    RAISE EXCEPTION 'notes idempotency key reused with different request'
      USING ERRCODE = 'BZ339',
            HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
  END IF;

  IF v_row.operation_kind IN ('member_set','member_revoke') THEN
    RETURN jsonb_build_object('outcome', v_row.result_outcome, 'notebookId', v_row.result_notebook_id,
      'aclVersion', v_row.result_acl_version::text, 'memberScopeId', v_row.result_member_scope_id::text);
  ELSIF v_row.operation_kind IN ('page_share_copy','page_create_attached','attachment_add','attachment_remove') THEN
    RETURN jsonb_build_object('outcome', v_row.result_outcome, 'pageId', v_row.result_page_id,
      'notebookId', v_row.result_notebook_id, 'sectionId', v_row.result_section_id,
      'revision', v_row.result_revision, 'attachmentIds', coalesce(v_row.result_attachment_ids, ARRAY[]::uuid[]));
  ELSIF v_row.operation_kind IN ('notebook_create', 'notebook_rename', 'shared_notebook_create') THEN
    SELECT n.title INTO v_title
      FROM public.notes_notebooks n
     WHERE n.id = v_row.result_notebook_id
       AND n.owner_user_id = p_owner_user_id;
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_notebook_id,
      'notebookId', v_row.result_notebook_id,
      'title', COALESCE(v_title, ''),
      'kind', 'standard'
    );
    IF v_row.operation_kind = 'shared_notebook_create' THEN
      v_out := v_out || jsonb_build_object('isShared', true, 'aclVersion', '0');
    END IF;
  ELSIF v_row.operation_kind = 'notebook_delete' THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_notebook_id,
      'notebookId', v_row.result_notebook_id
    );
  ELSIF v_row.operation_kind IN ('section_create', 'section_rename') THEN
    SELECT s.title INTO v_title
      FROM public.notes_sections s
      JOIN public.notes_notebooks n ON n.id = s.notebook_id
     WHERE s.id = v_row.result_section_id
       AND n.owner_user_id = p_owner_user_id;
    IF v_row.operation_kind = 'section_create' THEN
      v_out := jsonb_build_object(
        'outcome', v_row.result_outcome,
        'id', v_row.result_section_id,
        'sectionId', v_row.result_section_id,
        'notebookId', v_row.result_notebook_id,
        'title', COALESCE(v_title, ''),
        'position', v_row.result_position,
        'isDefault', false,
        'treeVersion', 0
      );
    ELSE
      v_out := jsonb_build_object(
        'outcome', v_row.result_outcome,
        'id', v_row.result_section_id,
        'sectionId', v_row.result_section_id,
        'notebookId', v_row.result_notebook_id,
        'title', COALESCE(v_title, '')
      );
    END IF;
  ELSIF v_row.operation_kind = 'section_delete' THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_section_id,
      'sectionId', v_row.result_section_id,
      'notebookId', v_row.result_notebook_id
    );
  ELSIF v_row.operation_kind IN ('page_create', 'quick_page_create') THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_page_id,
      'pageId', v_row.result_page_id,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'parentPageId', v_row.result_parent_page_id,
      'position', v_row.result_position,
      'revision', v_row.result_revision,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version
    );
  ELSIF v_row.operation_kind = 'page_save' THEN
    IF v_row.result_outcome = 'conflict_copy' THEN
      SELECT p.conflict_base_revision INTO v_conflict_base
        FROM public.notes_pages p
       WHERE p.id = v_row.result_conflict_page_id
         AND p.notebook_id = v_row.result_notebook_id AND public.notes_notebook_role(p_owner_user_id, p.notebook_id) = v_role;
      v_out := jsonb_build_object(
        'outcome', v_row.result_outcome,
        'pageId', v_row.result_page_id,
        'currentRevision', v_row.result_current_revision,
        'conflictCopyId', v_row.result_conflict_page_id,
        'conflictCopyRevision', v_row.result_conflict_revision,
        'conflictOfPageId', v_row.result_page_id,
        'revision', v_row.result_revision,
        'updatedAt', public.notes_iso_utc(v_row.created_at),
        'sectionId', v_row.result_section_id,
        'notebookId', v_row.result_notebook_id,
        'parentPageId', v_row.result_parent_page_id,
        'position', v_row.result_position,
        'sourceTreeVersion', v_row.result_source_tree_version,
        'targetTreeVersion', v_row.result_target_tree_version
      ) || CASE WHEN v_conflict_base IS NOT NULL
                THEN jsonb_build_object('conflictBaseRevision', v_conflict_base)
                ELSE '{}'::jsonb END;
    ELSE
      v_out := jsonb_build_object(
        'outcome', v_row.result_outcome,
        'pageId', v_row.result_page_id,
        'revision', v_row.result_revision,
        'updatedAt', CASE WHEN v_row.result_outcome = 'saved'
                          THEN public.notes_iso_utc(v_row.created_at)
                          ELSE COALESCE(
                            (SELECT public.notes_iso_utc(p.updated_at)
                               FROM public.notes_pages p
                              WHERE p.id = v_row.result_page_id
                                AND p.notebook_id = v_row.result_notebook_id AND public.notes_notebook_role(p_owner_user_id, p.notebook_id) = v_role),
                            public.notes_iso_utc(v_row.created_at))
                     END,
        'sourceTreeVersion', v_row.result_source_tree_version,
        'targetTreeVersion', v_row.result_target_tree_version,
        'sectionId', v_row.result_section_id,
        'notebookId', v_row.result_notebook_id,
        'parentPageId', v_row.result_parent_page_id,
        'position', v_row.result_position
      );
    END IF;
  ELSIF v_row.operation_kind = 'page_move' THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'pageId', v_row.result_page_id,
      'revision', v_row.result_revision,
      'sectionId', v_row.result_section_id,
      'notebookId', v_row.result_notebook_id,
      'parentPageId', v_row.result_parent_page_id,
      'position', v_row.result_position,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version
    );
  ELSIF v_row.operation_kind = 'page_copy' THEN
    SELECT p.copied_from_page_id INTO v_copied_from
      FROM public.notes_pages p
     WHERE p.id = v_row.result_page_id
       AND p.notebook_id = v_row.result_notebook_id AND public.notes_notebook_role(p_owner_user_id, p.notebook_id) = v_role;
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_page_id,
      'pageId', v_row.result_page_id,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'parentPageId', v_row.result_parent_page_id,
      'position', v_row.result_position,
      'revision', v_row.result_revision,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version
    ) || CASE WHEN v_copied_from IS NOT NULL
              THEN jsonb_build_object('copiedFromPageId', v_copied_from)
              ELSE '{}'::jsonb END;
  ELSIF v_row.operation_kind = 'page_delete' THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'pageId', v_row.result_page_id,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'deletedCount', v_row.result_deleted_count,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version
    );
  ELSIF v_row.operation_kind = 'quick_page_from_mail' THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_page_id,
      'pageId', v_row.result_page_id,
      'refId', v_row.result_ref_id,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'parentPageId', v_row.result_parent_page_id,
      'position', v_row.result_position,
      'revision', v_row.result_revision,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version
    );
  ELSIF v_row.operation_kind IN ('page_mail_ref_attach', 'page_mail_ref_detach') THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_ref_id,
      'refId', v_row.result_ref_id,
      'pageId', v_row.result_page_id,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'revision', v_row.result_revision
    );
  ELSE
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
  END IF;
  RETURN v_out;
END;
$$;

-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_authorized_replay(
  p_user_id bigint, p_operation_id uuid, p_kind text, p_digest text, p_target jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_keys text[];
  v_page uuid := (p_target->>'pageId')::uuid;
  v_section uuid := (p_target->>'sectionId')::uuid;
  v_notebook uuid := (p_target->>'notebookId')::uuid;
  v_source uuid;
  v_target uuid;
  v_anchor uuid;
  v_replay jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  v_keys := CASE p_kind
    -- Check import targets against receipt IDs even after the batch is pruned.
    WHEN 'import_batch_create' THEN ARRAY[]::text[]
    WHEN 'import_batch_run' THEN ARRAY['batchId']::text[]
    WHEN 'import_batch_cancel' THEN ARRAY['batchId']::text[]
    WHEN 'import_item_correct' THEN ARRAY['batchId','itemId']::text[]
    WHEN 'import_item_resolve' THEN ARRAY['batchId','itemId']::text[]
    WHEN 'notebook_create' THEN ARRAY[]::text[]
    WHEN 'notebook_rename' THEN ARRAY['notebookId']::text[]
    WHEN 'notebook_delete' THEN ARRAY['notebookId']::text[]
    WHEN 'section_create' THEN ARRAY['notebookId']::text[]
    WHEN 'section_rename' THEN ARRAY['sectionId']::text[]
    WHEN 'section_delete' THEN ARRAY['sectionId']::text[]
    WHEN 'page_create' THEN ARRAY['sectionId','parent','before','after']::text[]
    WHEN 'page_move' THEN ARRAY['sectionId','pageId','parent','before','after']::text[]
    WHEN 'page_copy' THEN ARRAY['sectionId','pageId','parent']::text[]
    WHEN 'page_delete' THEN ARRAY['pageId']::text[]
    WHEN 'quick_page_create' THEN ARRAY[]::text[]
    WHEN 'quick_page_from_mail' THEN ARRAY['mailbox','message','received']::text[]
    WHEN 'page_mail_ref_attach' THEN ARRAY['mailbox','message','received','pageId']::text[]
    WHEN 'page_mail_ref_detach' THEN ARRAY['pageId','refId']::text[]
    WHEN 'page_create_attached' THEN ARRAY['sectionId']::text[]
    WHEN 'attachment_add' THEN ARRAY['pageId']::text[]
  END;
  IF v_keys IS NULL OR p_target IS NULL OR jsonb_typeof(p_target) <> 'object'
     OR NOT (p_target ?& v_keys) OR p_target - v_keys <> '{}'::jsonb THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_target ? 'notebookId' AND public.notes_notebook_role(p_user_id, v_notebook) IS DISTINCT FROM 'owner' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_target ? 'pageId' THEN
    SELECT p.notebook_id INTO v_source FROM public.notes_pages p
     WHERE p.id = v_page AND (
       (p.owner_user_id = p_user_id AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner')
       OR (p_kind = 'attachment_add' AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'editor'
           AND public.notes_attachment_access(p_user_id, p.notebook_id)));
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  END IF;
  IF p_target ? 'sectionId' THEN
    SELECT s.notebook_id INTO v_target FROM public.notes_sections s
     WHERE s.id = v_section AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
    IF p_kind = 'page_move' AND v_source <> v_target THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    IF p_kind = 'page_copy' AND v_source <> v_target AND EXISTS (
      SELECT 1 FROM public.notes_notebooks WHERE id = v_target AND owner_user_id = p_user_id AND is_shared
    ) THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    FOREACH v_anchor IN ARRAY ARRAY[(p_target->>'parent')::uuid, (p_target->>'before')::uuid,
                                     (p_target->>'after')::uuid] LOOP
      IF v_anchor IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.notes_pages p
         WHERE p.id = v_anchor AND p.section_id = v_section AND p.owner_user_id = p_user_id
           AND p.notebook_id = v_target
      ) THEN
        RAISE EXCEPTION 'notes anchor or parent is invalid'
          USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
      END IF;
    END LOOP;
  END IF;
  IF p_target ? 'mailbox' AND public.notes_mail_ref_can_read(p_user_id,
      (p_target->>'mailbox')::bigint, (p_target->>'message')::bigint,
      (p_target->>'received')::timestamptz) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_kind = 'page_mail_ref_detach' AND NOT EXISTS (
    SELECT 1 FROM public.notes_page_email_refs r WHERE r.owner_user_id = p_user_id
      AND r.id = (p_target->>'refId')::uuid AND r.page_id = v_page
  ) AND NOT EXISTS (
    SELECT 1 FROM public.notes_operation_receipts r WHERE r.owner_user_id = p_user_id
      AND r.operation_id = p_operation_id AND r.operation_kind = p_kind
      AND r.result_page_id = v_page AND r.result_ref_id = (p_target->>'refId')::uuid
  ) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  v_replay := public.notes_receipt_replay(p_user_id, p_operation_id, p_kind, p_digest);
  IF v_replay IS NOT NULL AND (
      (p_target ? 'batchId' AND v_replay->>'batchId' IS DISTINCT FROM p_target->>'batchId')
      OR (p_target ? 'itemId' AND v_replay->>'itemId' IS DISTINCT FROM p_target->>'itemId')
      OR (v_page IS NOT NULL AND p_kind <> 'page_copy' AND (v_replay->>'pageId')::uuid IS DISTINCT FROM v_page)
      OR (v_section IS NOT NULL AND (v_replay->>'sectionId')::uuid IS DISTINCT FROM v_section)
      OR (v_notebook IS NOT NULL AND (v_replay->>'notebookId')::uuid IS DISTINCT FROM v_notebook)
      OR (p_kind = 'page_copy' AND (v_replay->>'copiedFromPageId')::uuid IS DISTINCT FROM v_page)
      OR (p_kind = 'page_mail_ref_detach' AND v_replay->>'refId' IS DISTINCT FROM p_target->>'refId')
      OR (p_target ? 'mailbox' AND NOT EXISTS (
        SELECT 1 FROM public.notes_page_email_refs r
         WHERE r.owner_user_id = p_user_id AND r.id = (v_replay->>'refId')::uuid
           AND r.page_id = (v_replay->>'pageId')::uuid
           AND r.source_mailbox_id = (p_target->>'mailbox')::bigint
           AND r.source_message_id = (p_target->>'message')::bigint
           AND r.source_received_at = (p_target->>'received')::timestamptz))
  ) THEN
    RAISE EXCEPTION 'notes idempotency conflict'
      USING ERRCODE = 'BZ339', HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
  END IF;
  RETURN v_replay;
END;
$$;

-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_publish(
  p_user_id bigint, p_kind text, p_page_id uuid, p_section_id uuid, p_page jsonb,
  p_files jsonb, p_selected uuid[], p_revision bigint, p_acl bigint,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_copy boolean := p_kind = 'page_share_copy';
  v_create boolean := p_kind IN ('page_share_copy','page_create_attached');
  v_remove boolean := p_kind = 'attachment_remove';
  v_notebook uuid;
  v_source_section uuid;
  v_section uuid;
  v_owner bigint;
  v_source public.notes_pages%ROWTYPE;
  v_target public.notes_notebooks%ROWTYPE;
  v_grant uuid;
  v_page uuid;
  v_revision bigint;
  v_title text;
  v_content jsonb;
  v_ids uuid[];
  v_replay jsonb;
  v_action text;
  v_outcome text;
  v_files jsonb := p_files;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0));
  IF v_create THEN
    SELECT s.notebook_id, s.id INTO v_notebook, v_section FROM public.notes_sections s
     WHERE s.id = p_section_id AND NOT s.is_default
       AND public.notes_notebook_role(p_user_id,s.notebook_id) = 'owner';
  ELSE
    SELECT p.notebook_id, p.section_id INTO v_notebook, v_section FROM public.notes_pages p
     WHERE p.id = p_page_id AND public.notes_attachment_access(p_user_id,p.notebook_id)
       AND public.notes_notebook_role(p_user_id,p.notebook_id) IN ('owner','editor');
  END IF;
  IF v_notebook IS NULL THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  -- Share locks conflict with ACL updates. Re-read authority after waiting.
  PERFORM 1 FROM public.notes_notebooks n
   WHERE (n.id = v_notebook AND public.notes_notebook_role(p_user_id,n.id) IN ('owner','editor'))
      OR (v_copy AND n.owner_user_id = p_user_id AND n.id IN (
        SELECT notebook_id FROM public.notes_pages WHERE id = p_page_id AND owner_user_id = p_user_id))
   ORDER BY n.id FOR SHARE;
  SELECT n.* INTO v_target FROM public.notes_notebooks n
   WHERE n.id = v_notebook AND public.notes_attachment_access(p_user_id,n.id)
     AND public.notes_notebook_role(p_user_id,n.id) IN ('owner','editor');
  IF NOT FOUND OR (v_create AND (v_target.kind <> 'standard' OR v_target.owner_user_id <> p_user_id))
     OR (v_copy AND NOT v_target.is_shared) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  v_owner := v_target.owner_user_id;
  IF v_owner <> p_user_id THEN
    SELECT m.grant_id INTO v_grant FROM public.notes_notebook_members m
     WHERE m.notebook_id = v_notebook AND m.member_user_id = p_user_id AND m.role = 'editor'
       AND m.can_download_attachments FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  END IF;
  IF v_copy THEN
    SELECT p.section_id INTO v_source_section FROM public.notes_pages p
     WHERE p.id = p_page_id AND p.owner_user_id = p_user_id
       AND public.notes_notebook_role(p_user_id,p.notebook_id) = 'owner';
  END IF;
  PERFORM 1 FROM public.notes_sections s
   WHERE ((s.id = v_section AND s.notebook_id = v_notebook)
          OR (v_copy AND s.id = v_source_section))
     AND public.notes_notebook_role(p_user_id,s.notebook_id) IN ('owner','editor')
   ORDER BY s.id FOR UPDATE;
  IF NOT EXISTS (SELECT 1 FROM public.notes_sections s WHERE s.id = v_section AND s.notebook_id = v_notebook
                  AND public.notes_notebook_role(p_user_id,s.notebook_id) IN ('owner','editor')) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_copy OR NOT v_create THEN
    SELECT p.* INTO v_source FROM public.notes_pages p
     WHERE p.id = p_page_id AND public.notes_attachment_access(p_user_id,p.notebook_id)
       AND ((v_copy AND p.owner_user_id = p_user_id AND p.notebook_id <> v_notebook AND p.section_id = v_source_section)
          OR (NOT v_copy AND p.notebook_id = v_notebook AND p.section_id = v_section AND p.owner_user_id = v_owner))
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  END IF;
  IF v_copy THEN
    IF p_selected IS NULL OR cardinality(p_selected) > 8 THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    SELECT coalesce(jsonb_agg(jsonb_build_object(
      'filename', a.filename, 'contentType', a.content_type, 'sizeBytes', a.size_bytes, 'sha256', a.blob_sha256)
      ORDER BY a.id), '[]'::jsonb) INTO v_files
      FROM (
        SELECT x.* FROM public.notes_page_attachments x
         WHERE x.id = ANY(p_selected) AND x.page_id = p_page_id AND x.notebook_id = v_source.notebook_id
           AND public.notes_attachment_access(p_user_id,x.notebook_id)
         ORDER BY x.id FOR UPDATE
      ) a;
    IF jsonb_array_length(v_files) <> cardinality(p_selected) THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  ELSIF v_remove THEN
    PERFORM 1 FROM public.notes_page_attachments a
     WHERE a.page_id = p_page_id AND a.id = p_selected[1] AND a.notebook_id = v_notebook
       AND (v_owner = p_user_id OR a.uploaded_by_user_id = p_user_id) FOR UPDATE;
    IF NOT FOUND AND NOT EXISTS (
      SELECT 1 FROM public.notes_operation_receipts r WHERE r.owner_user_id = p_user_id
        AND r.operation_id = p_operation_id AND r.operation_kind = p_kind
        AND r.result_page_id = p_page_id AND r.result_attachment_ids = p_selected
    ) THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  END IF;
  v_replay := public.notes_receipt_replay(p_user_id, p_operation_id, p_kind, p_request_digest);
  IF v_replay IS NOT NULL THEN
    IF (v_replay->>'notebookId')::uuid IS DISTINCT FROM v_notebook
       OR (v_create AND (v_replay->>'sectionId')::uuid IS DISTINCT FROM v_section)
       OR (NOT v_create AND (v_replay->>'pageId')::uuid IS DISTINCT FROM p_page_id)
       OR (v_remove AND v_replay->'attachmentIds' IS DISTINCT FROM to_jsonb(p_selected)) THEN
      RAISE EXCEPTION 'notes idempotency conflict'
      USING ERRCODE = 'BZ339', HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
    END IF;
    RETURN v_replay;
  END IF;
  IF ((v_copy OR NOT v_create) AND p_revision IS DISTINCT FROM v_source.revision)
     OR (v_copy AND p_acl IS DISTINCT FROM v_target.acl_version) THEN
    RAISE EXCEPTION 'notes precondition failed'
      USING ERRCODE = 'BZ344', HINT = '{"type":"preconditionFailed","slug":"notes_precondition_failed"}';
  END IF;
  IF v_create THEN
    v_content := CASE WHEN v_copy THEN v_source.content ELSE p_page->'content' END;
    v_title := CASE WHEN v_copy THEN v_source.title ELSE public.notes_title_normalize(p_page->>'title') END;
    PERFORM public.notes_content_validate(v_content);
  END IF;
  IF NOT v_remove THEN
    PERFORM public.notes_lock_blobs(p_user_id, v_files, v_copy);
  END IF;
  IF v_create THEN
    INSERT INTO public.notes_pages(owner_user_id, notebook_id, section_id, position, title,
      content, search_text, categories, color, created_by_user_id, updated_by_user_id)
    VALUES (p_user_id, v_notebook, v_section, public.notes_scope_next_position(p_user_id,v_section,NULL),
      v_title, v_content, public.notes_content_search_text(v_content),
      coalesce(v_source.categories, ARRAY[]::text[]), v_source.color, p_user_id, p_user_id)
    RETURNING id, revision INTO v_page, v_revision;
    UPDATE public.notes_sections s SET tree_version = tree_version + 1, updated_at = now()
     WHERE s.id = v_section AND s.notebook_id = v_notebook
       AND public.notes_notebook_role(p_user_id,s.notebook_id) = 'owner';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
    v_action := CASE WHEN v_copy THEN 'page.share_copy' ELSE 'page.create_attached' END;
    v_outcome := CASE WHEN v_copy THEN 'copied' ELSE 'created' END;
  ELSE
    UPDATE public.notes_pages p SET revision = p.revision + 1, updated_at = now()
     WHERE p.id = p_page_id AND p.notebook_id = v_notebook AND p.section_id = v_section
       AND p.revision = p_revision AND public.notes_attachment_access(p_user_id,p.notebook_id)
       AND public.notes_notebook_role(p_user_id,p.notebook_id) IN ('owner','editor')
    RETURNING id, revision INTO v_page, v_revision;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
    v_action := CASE WHEN v_remove THEN 'attachment.remove' ELSE 'attachment.add' END;
    v_outcome := CASE WHEN v_remove THEN 'detached' ELSE 'attached' END;
  END IF;
  IF v_remove THEN
    DELETE FROM public.notes_page_attachments a
     WHERE a.id = p_selected[1] AND a.page_id = p_page_id AND a.notebook_id = v_notebook
       AND public.notes_attachment_access(p_user_id,a.notebook_id)
       AND (v_owner = p_user_id OR a.uploaded_by_user_id = p_user_id);
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
    v_ids := p_selected;
  ELSE
    WITH added AS (
      INSERT INTO public.notes_page_attachments(page_id, notebook_id, blob_sha256, filename,
        content_type, size_bytes, uploaded_by_user_id)
      SELECT v_page, v_notebook, f->>'sha256', f->>'filename', f->>'contentType',
             (f->>'sizeBytes')::bigint, CASE WHEN NOT v_copy THEN p_user_id END
        FROM jsonb_array_elements(v_files) f
      RETURNING id
    ) SELECT array_agg(id ORDER BY id) INTO v_ids FROM added;
  END IF;
  INSERT INTO public.notes_operation_receipts(owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_notebook_id, result_page_id, result_section_id, result_revision,
    result_attachment_ids, actor_grant_id)
  VALUES (p_user_id, p_operation_id, p_kind, p_request_digest, v_outcome, v_notebook, v_page,
          v_section, v_revision, v_ids, v_grant);
  PERFORM public.notes_audit_write(p_user_id, v_notebook, v_action, 'page', v_page,
    p_request_id, p_operation_id, 'success', p_ip);
  PERFORM public.notes_notify_edit(v_owner, p_user_id, jsonb_build_object(
    'event', v_action, 'pageId', v_page, 'notebookId', v_notebook, 'revision', v_revision)::text);
  RETURN jsonb_build_object('outcome', v_outcome, 'pageId', v_page, 'notebookId', v_notebook,
    'sectionId', v_section, 'revision', v_revision, 'attachmentIds', coalesce(v_ids, ARRAY[]::uuid[]));
END;
$$;

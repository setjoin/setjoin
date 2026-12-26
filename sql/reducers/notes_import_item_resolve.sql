CREATE OR REPLACE FUNCTION public.notes_import_item_resolve(
  p_user_id bigint, p_batch_id uuid, p_item_id uuid, p_expected_revision bigint,
  p_resolution text, p_expected_page_revision bigint, p_operation_id uuid, p_request_digest text,
  p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
  v_item public.notes_import_items;
  v_batch public.notes_import_batches;
  v_page public.notes_pages;
  v_section uuid;
  v_notebook uuid;
  v_payload jsonb;
  v_state text;
  v_copy_of uuid;
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_item_resolve',p_request_digest,p_batch_id,p_item_id);
  IF v_result IS NOT NULL THEN RETURN v_result; END IF;
  v_item := public.notes_import_item_open(p_user_id,p_batch_id,p_item_id,p_expected_revision);
  IF v_item.state <> 'conflict_diff' OR p_resolution IS NULL
     OR p_resolution NOT IN ('keep_existing','save_as_copy','apply_update') THEN
    RAISE EXCEPTION 'invalid resolution' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(public.notes_import_source_lock(p_user_id,v_item.raw_payload));
  v_payload := public.notes_import_normalize(v_item.raw_payload);
  IF v_payload ? 'reason' THEN
    RAISE EXCEPTION 'invalid import record' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;
  IF p_resolution = 'save_as_copy' THEN
    SELECT * INTO STRICT v_batch FROM public.notes_import_batches WHERE owner_user_id = p_user_id AND id = p_batch_id;
    SELECT * INTO v_notebook,v_section FROM public.notes_import_target(
      p_user_id,v_batch.target_mode,v_batch.target_notebook_id,v_batch.target_section_id);
  ELSIF p_resolution = 'apply_update' THEN
    SELECT section_id INTO v_section FROM public.notes_pages WHERE id = v_item.page_id AND owner_user_id = p_user_id;
    PERFORM 1 FROM public.notes_sections s
     WHERE s.id = v_section AND public.notes_notebook_role(p_user_id,s.notebook_id) = 'owner' FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'section changed' USING ERRCODE = 'BZ338', HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
    END IF;
  END IF;
  SELECT p.* INTO v_page FROM public.notes_pages p
    JOIN public.notes_page_import_sources s ON s.owner_user_id = p_user_id AND s.page_id = p.id
   WHERE p.id = v_item.page_id AND p.owner_user_id = p_user_id
     AND s.source_account_key = v_payload->>'sourceAccountKey' AND s.source_item_id = v_payload->>'sourceItemId'
     AND public.notes_notebook_role(p_user_id,p.notebook_id) = 'owner' FOR UPDATE OF p;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_resolution = 'apply_update' THEN
    IF v_page.section_id IS DISTINCT FROM v_section THEN
      RAISE EXCEPTION 'section changed' USING ERRCODE = 'BZ338', HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
    END IF;
    IF v_page.revision IS DISTINCT FROM p_expected_page_revision THEN
      RAISE EXCEPTION 'stale page' USING ERRCODE = 'BZ337', HINT = '{"type":"conflict","slug":"notes_revision_conflict"}';
    END IF;
    UPDATE public.notes_pages SET title = v_payload->>'title', content = v_payload->'content',
      categories = ARRAY(SELECT jsonb_array_elements_text(v_payload->'categories')), color = v_payload->>'color',
      updated_at = now(), updated_by_user_id = p_user_id, revision = revision + 1
     WHERE owner_user_id = p_user_id AND id = v_page.id AND section_id = v_section AND revision = p_expected_page_revision
     RETURNING revision INTO STRICT v_page.revision;
    UPDATE public.notes_page_import_sources SET source_payload_digest = v_payload->>'digest',
      last_imported_revision = v_page.revision, last_import_batch_id = p_batch_id,
      source_created_at = coalesce(source_created_at,(v_payload->>'sourceCreatedAt')::timestamptz),
      source_modified_at = (v_payload->>'sourceModifiedAt')::timestamptz
     WHERE owner_user_id = p_user_id AND page_id = v_page.id;
    v_state := 'resolved_updated';
  ELSIF p_resolution = 'save_as_copy' THEN
    -- Shared notebooks cannot reference pages outside their own notebook.
    v_copy_of := v_page.id;
    IF v_page.notebook_id <> v_notebook AND EXISTS (
      SELECT 1 FROM public.notes_notebooks n
       WHERE n.id = v_notebook AND n.owner_user_id = p_user_id AND n.is_shared
    ) THEN
      v_copy_of := NULL;
    END IF;
    v_page.id := public.notes_import_insert_page(p_user_id,v_notebook,v_section,v_payload,v_copy_of);
    v_page.revision := 1;
    v_state := 'resolved_copied';
  ELSE
    v_state := 'resolved_kept';
  END IF;
  UPDATE public.notes_import_items SET raw_payload = NULL, revision = revision + 1, state = v_state,
    diff_summary = diff_summary - ARRAY['locallyModified','temporalDirection'],
    page_id = v_page.id, page_revision = v_page.revision
   WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = p_item_id;
  RETURN public.notes_import_finish(p_user_id,p_batch_id,'import_item_resolve',p_operation_id,p_request_digest,p_request_id,p_ip,p_item_id);
END;
$$;

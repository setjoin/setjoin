CREATE OR REPLACE FUNCTION public.notes_import_batch_run(
  p_user_id bigint, p_batch_id uuid, p_expected_revision bigint, p_limit integer,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
  v_batch public.notes_import_batches;
  v_ids uuid[];
  v_lock bigint;
  v_notebook uuid;
  v_section uuid;
  v_item public.notes_import_items;
  v_source public.notes_page_import_sources;
  v_page public.notes_pages;
  v_payload jsonb;
  v_state text;
  v_diff jsonb;
  v_modified timestamptz;
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_batch_run',p_request_digest,p_batch_id);
  IF v_result IS NOT NULL THEN RETURN v_result; END IF;
  v_batch := public.notes_import_batch_open(p_user_id,p_batch_id,p_expected_revision);
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 50 OR v_batch.pending_count = 0 THEN
    RAISE EXCEPTION 'invalid run' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  v_ids := ARRAY(SELECT id FROM public.notes_import_items
    WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND state = 'pending'
    ORDER BY ordinal LIMIT p_limit);
  -- Serialize overlapping imports even when records arrive in reverse order.
  FOR v_lock IN SELECT DISTINCT public.notes_import_source_lock(p_user_id,raw_payload)
    FROM public.notes_import_items WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = ANY(v_ids)
    ORDER BY 1
  LOOP
    PERFORM pg_advisory_xact_lock(v_lock);
  END LOOP;
  SELECT * INTO v_notebook,v_section FROM public.notes_import_target(
    p_user_id,v_batch.target_mode,v_batch.target_notebook_id,v_batch.target_section_id);
  -- Only the destination changes structurally. Lock existing pages in UUID order
  -- before touching item/source rows. A committed deletion releases its identity.
  PERFORM p.id FROM public.notes_pages p
    JOIN public.notes_page_import_sources s ON s.page_id = p.id AND s.owner_user_id = p_user_id
    JOIN public.notes_import_items i ON i.owner_user_id = p_user_id AND i.batch_id = p_batch_id
      AND i.id = ANY(v_ids) AND s.source_account_key = btrim(i.raw_payload->>'sourceAccountKey')
      AND s.source_item_id = btrim(i.raw_payload->>'sourceItemId')
   WHERE p.owner_user_id = p_user_id ORDER BY p.id FOR UPDATE OF p;
  FOR v_item IN SELECT * FROM public.notes_import_items
    WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = ANY(v_ids) ORDER BY ordinal
  LOOP
    v_payload := public.notes_import_normalize(v_item.raw_payload);
    v_diff := NULL;
    v_page := NULL;
    IF v_payload ? 'reason' THEN
      v_state := CASE WHEN v_payload->>'reason' = 'missing_identity' THEN 'missing_identity' ELSE 'invalid_record' END;
    ELSE
      v_modified := (v_payload->>'sourceModifiedAt')::timestamptz;
      SELECT * INTO v_source FROM public.notes_page_import_sources
       WHERE owner_user_id = p_user_id AND source_account_key = v_payload->>'sourceAccountKey'
         AND source_item_id = v_payload->>'sourceItemId';
      IF NOT FOUND THEN
        v_page.id := public.notes_import_insert_page(p_user_id,v_notebook,v_section,v_payload,NULL);
        v_page.revision := 1;
        INSERT INTO public.notes_page_import_sources(page_id,owner_user_id,source_account_key,source_item_id,
          source_created_at,source_modified_at,source_payload_digest,last_imported_revision,last_import_batch_id)
        VALUES (v_page.id,p_user_id,v_payload->>'sourceAccountKey',v_payload->>'sourceItemId',
          (v_payload->>'sourceCreatedAt')::timestamptz,v_modified,v_payload->>'digest',1,p_batch_id);
        v_state := 'imported';
      ELSE
        SELECT * INTO STRICT v_page FROM public.notes_pages WHERE owner_user_id = p_user_id AND id = v_source.page_id;
        IF v_source.source_payload_digest = v_payload->>'digest' THEN
          v_state := 'duplicate';
        ELSE
          v_state := 'conflict_diff';
          v_diff := jsonb_build_object(
            'temporalDirection', CASE WHEN v_modified IS NULL OR v_source.source_modified_at IS NULL THEN 'unknown'
                                      WHEN v_modified > v_source.source_modified_at THEN 'newer'
                                      WHEN v_modified < v_source.source_modified_at THEN 'older' ELSE 'same' END,
            'locallyModified',v_page.revision > v_source.last_imported_revision,
            'title',v_page.title IS DISTINCT FROM v_payload->>'title',
            'content',v_page.content IS DISTINCT FROM v_payload->'content',
            'categories',to_jsonb(v_page.categories) IS DISTINCT FROM v_payload->'categories',
            'color',v_page.color IS DISTINCT FROM v_payload->>'color');
        END IF;
      END IF;
    END IF;
    UPDATE public.notes_import_items SET state = v_state, revision = revision + 1,
      raw_payload = CASE WHEN v_state IN ('duplicate','imported') THEN NULL ELSE raw_payload END,
      diff_summary = v_diff, reason = v_payload->>'reason', page_id = v_page.id, page_revision = v_page.revision
     WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = v_item.id;
  END LOOP;
  RETURN public.notes_import_finish(p_user_id,p_batch_id,'import_batch_run',p_operation_id,p_request_digest,p_request_id,p_ip);
END;
$$;

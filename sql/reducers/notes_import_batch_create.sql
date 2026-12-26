CREATE OR REPLACE FUNCTION public.notes_import_batch_create(
  p_user_id bigint, p_package jsonb, p_package_sha256 text, p_operation_id uuid, p_request_digest text,
  p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
  v_batch uuid;
  v_mode text := p_package->>'targetMode';
  v_notebook uuid;
  v_section uuid;
  v_count integer;
  v_total integer;
  v_max integer;
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_batch_create',p_request_digest,NULL);
  IF v_result IS NOT NULL THEN RETURN v_result; END IF;
  IF jsonb_typeof(p_package) IS DISTINCT FROM 'object' OR jsonb_typeof(p_package->'items') IS DISTINCT FROM 'array'
     OR v_mode IS NULL OR v_mode NOT IN ('quick_notes','section')
     OR p_package_sha256 IS NULL OR p_package_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid import' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  v_count := jsonb_array_length(p_package->'items');
  IF v_count NOT BETWEEN 1 AND 500 OR p_package - ARRAY['items','targetMode','targetNotebookId','targetSectionId'] <> '{}' THEN
    RAISE EXCEPTION 'invalid package' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  BEGIN
    v_notebook := (p_package->>'targetNotebookId')::uuid;
    v_section := (p_package->>'targetSectionId')::uuid;
  EXCEPTION WHEN invalid_text_representation THEN
    RAISE EXCEPTION 'invalid target' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END;
  IF (v_mode = 'quick_notes' AND p_package ?| ARRAY['targetNotebookId','targetSectionId'])
     OR (v_mode = 'section' AND (v_notebook IS NULL OR v_section IS NULL
         OR v_notebook = '00000000-0000-0000-0000-000000000000'::uuid
         OR v_section = '00000000-0000-0000-0000-000000000000'::uuid)) THEN
    RAISE EXCEPTION 'invalid target' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  SELECT sum(octet_length(value::text)), max(octet_length(value::text)) INTO v_total, v_max
    FROM jsonb_array_elements(p_package->'items');
  IF v_total > 2097152 OR v_max > 262144 THEN
    RAISE EXCEPTION 'import too large' USING ERRCODE = 'BZ336', HINT = '{"type":"invalidArguments","slug":"notes_document_too_large"}';
  END IF;
  PERFORM public.notes_import_check_json(p_package);
  IF (SELECT count(*) FROM public.notes_import_batches
       WHERE owner_user_id = p_user_id AND status IN ('staged','running','paused')) >= 5 THEN
    RAISE EXCEPTION 'too many open imports' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_import_open_limit"}';
  END IF;
  IF v_mode = 'section' THEN
    PERFORM public.notes_import_target(p_user_id,v_mode,v_notebook,v_section);
  END IF;
  INSERT INTO public.notes_import_batches(owner_user_id,package_sha256,target_mode,target_notebook_id,
    target_section_id,total_items,pending_count,raw_bytes_total)
  VALUES (p_user_id,p_package_sha256,v_mode,v_notebook,v_section,v_count,v_count,v_total)
  RETURNING id INTO v_batch;
  INSERT INTO public.notes_import_items(owner_user_id,batch_id,ordinal,raw_payload)
    SELECT p_user_id,v_batch,ordinality,value FROM jsonb_array_elements(p_package->'items') WITH ORDINALITY;
  RETURN public.notes_import_finish(p_user_id,v_batch,'import_batch_create',p_operation_id,p_request_digest,p_request_id,p_ip);
END;
$$;

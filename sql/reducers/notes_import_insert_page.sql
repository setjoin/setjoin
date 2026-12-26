-- The caller owns the target section lock. No mail refs or provenance are copied.
CREATE OR REPLACE FUNCTION public.notes_import_insert_page(
  p_user_id bigint, p_notebook uuid, p_section uuid, p_payload jsonb, p_copy_of uuid
) RETURNS uuid LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_position bigint;
  v_page uuid;
  v_kind text;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  SELECT n.kind INTO v_kind FROM public.notes_notebooks n
    JOIN public.notes_sections s ON s.notebook_id = n.id AND s.id = p_section
   WHERE n.id = p_notebook AND n.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id,n.id) = 'owner'
     AND (p_copy_of IS NULL OR EXISTS (
       SELECT 1 FROM public.notes_pages p WHERE p.id = p_copy_of AND p.owner_user_id = p_user_id
         AND public.notes_notebook_role(p_user_id,p.notebook_id) = 'owner'
     ));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' THEN
    SELECT coalesce(max(position),0) + 1024 INTO v_position FROM public.notes_pages
     WHERE owner_user_id = p_user_id AND section_id = p_section AND parent_page_id IS NULL;
  ELSE
    v_position := public.notes_scope_next_position(p_user_id,p_section,NULL);
  END IF;
  INSERT INTO public.notes_pages(owner_user_id,notebook_id,section_id,position,title,content,
    categories,color,updated_by_user_id,copied_from_page_id,created_at,updated_at)
  VALUES (p_user_id,p_notebook,p_section,v_position,p_payload->>'title',p_payload->'content',
    ARRAY(SELECT jsonb_array_elements_text(p_payload->'categories')),p_payload->>'color',p_user_id,p_copy_of,now(),now())
  RETURNING id INTO v_page;
  UPDATE public.notes_sections s SET tree_version = tree_version + 1, updated_at = now()
   WHERE s.id = p_section AND s.notebook_id = p_notebook AND public.notes_notebook_role(p_user_id,s.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  RETURN v_page;
END;
$$;

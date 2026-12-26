CREATE OR REPLACE FUNCTION public.notes_import_target(
  p_user_id bigint, p_mode text, p_notebook uuid, p_section uuid
) RETURNS TABLE (notebook_id uuid, section_id uuid)
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_kind text;
BEGIN
  IF p_mode = 'quick_notes' THEN
    RETURN QUERY SELECT * FROM public.notes_quick_notes_ensure(p_user_id);
    RETURN;
  END IF;
  SELECT n.kind INTO v_kind FROM public.notes_sections s
    JOIN public.notes_notebooks n ON n.id = s.notebook_id
   WHERE n.id = p_notebook AND s.id = p_section AND n.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id,n.id) = 'owner' FOR UPDATE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind <> 'standard' THEN
    RAISE EXCEPTION 'protected target' USING ERRCODE = 'BZ342', HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;
  RETURN QUERY SELECT p_notebook,p_section;
END;
$$;

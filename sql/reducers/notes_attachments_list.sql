-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_attachments_list(
  p_user_id bigint, p_page_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_page public.notes_pages%ROWTYPE;
  v_generation text;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  SELECT p.* INTO v_page FROM public.notes_pages p
   WHERE p.id = p_page_id AND public.notes_attachment_access(p_user_id, p.notebook_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_page.owner_user_id = p_user_id THEN
    v_generation := 'owner';
  ELSE
    SELECT m.grant_id::text INTO STRICT v_generation FROM public.notes_notebook_members m
     WHERE m.notebook_id = v_page.notebook_id AND m.member_user_id = p_user_id AND m.can_download_attachments;
  END IF;
  RETURN jsonb_build_object('revision', v_page.revision, 'etag', format('"page-%s"', v_page.revision),
    'attachments', coalesce((
      SELECT jsonb_agg(jsonb_build_object(
        'id', a.id, 'filename', a.filename, 'contentType', a.content_type, 'sizeBytes', a.size_bytes,
        'generation', v_generation, 'uploadedBy', public.notes_author_projection(p_user_id, a.notebook_id, a.uploaded_by_user_id),
        'canRemove', v_page.owner_user_id = p_user_id OR (
          public.notes_notebook_role(p_user_id, a.notebook_id) = 'editor'
          AND a.uploaded_by_user_id IS NOT DISTINCT FROM p_user_id)) ORDER BY a.created_at, a.id)
        FROM public.notes_page_attachments a
       WHERE a.page_id = p_page_id AND a.notebook_id = v_page.notebook_id
         AND public.notes_attachment_access(p_user_id, a.notebook_id)
    ), '[]'::jsonb));
END;
$$;

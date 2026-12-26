-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.notes_attachment_resolve(
  p_user_id bigint, p_page_id uuid, p_attachment_id uuid, p_generation text
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_out jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  SELECT jsonb_build_object('notebookId', a.notebook_id,
      'memberScopeId', m.scope_id::text, 'aclVersion', coalesce(m.acl_version, n.acl_version)::text,
      'sha256', a.blob_sha256, 'sizeBytes', a.size_bytes, 'filename', a.filename)
    INTO v_out
    FROM public.notes_page_attachments a
    JOIN public.notes_pages p ON p.id = a.page_id AND p.notebook_id = a.notebook_id
    JOIN public.notes_notebooks n ON n.id = p.notebook_id
    LEFT JOIN public.notes_notebook_members m ON m.notebook_id = n.id AND m.member_user_id = p_user_id
   WHERE a.page_id = p_page_id AND a.id = p_attachment_id
     AND public.notes_attachment_access(p_user_id, n.id)
     AND ((p_generation = 'owner' AND n.owner_user_id = p_user_id)
          OR (m.can_download_attachments AND p_generation = m.grant_id::text));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  RETURN v_out;
END;
$$;

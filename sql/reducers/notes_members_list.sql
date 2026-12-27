-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_members_list(
  p_user_id bigint, p_notebook_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_acl bigint;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  SELECT acl_version INTO v_acl FROM public.notes_notebooks n
   WHERE n.owner_user_id = p_user_id AND n.id = p_notebook_id AND n.is_shared
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  RETURN jsonb_build_object('aclVersion', v_acl::text, 'etag', format('"acl-%s"', v_acl),
    'members', coalesce((
      SELECT jsonb_agg(jsonb_build_object(
        'userId', m.member_user_id::text, 'role', m.role, 'displayName', d.display_name,
        'canDownloadAttachments', m.can_download_attachments) ORDER BY m.scope_id)
        FROM public.notes_notebook_members m
        LEFT JOIN public.directory_visible_users((
          SELECT id FROM public.mailboxes WHERE user_id = p_user_id AND enabled AND is_primary
        )) d ON d.id = m.member_user_id
       WHERE m.notebook_id = p_notebook_id AND public.notes_notebook_role(p_user_id,m.notebook_id) = 'owner'
    ), '[]'::jsonb));
END;
$$;

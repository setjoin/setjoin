-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_permissions(
  p_user_id bigint, p_notebook_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_role text := public.notes_notebook_role(p_user_id, p_notebook_id);
  v_download boolean := public.notes_attachment_access(p_user_id, p_notebook_id);
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  RETURN (
    SELECT jsonb_build_object(
      'role', v_role, 'isShared', n.is_shared, 'memberScopeId', m.scope_id::text,
      'aclVersion', coalesce(m.acl_version, n.acl_version)::text,
      'permissions', jsonb_build_object(
        'canEdit', v_role IN ('owner','editor'), 'canManage', v_role = 'owner',
        'canDownloadAttachments', v_download,
        'canAddAttachments', v_download AND v_role IN ('owner','editor')))
      FROM public.notes_notebooks n
      LEFT JOIN public.notes_notebook_members m
        ON m.notebook_id = n.id AND m.member_user_id = p_user_id
     WHERE n.id = p_notebook_id AND v_role IS NOT NULL
       AND (n.owner_user_id = p_user_id OR m.scope_id IS NOT NULL)
  );
END;
$$;

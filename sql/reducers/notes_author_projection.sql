-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_author_projection(
  p_actor_user_id bigint, p_notebook_id uuid, p_author_user_id bigint
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_actor_user_id IS NULL OR p_author_user_id IS NULL
     OR p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
     OR public.notes_notebook_role(p_actor_user_id, p_notebook_id) IS NULL THEN
    RETURN NULL;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.notes_pages p
     WHERE p.notebook_id = p_notebook_id
       AND public.notes_notebook_role(p_actor_user_id, p.notebook_id) IS NOT NULL
       AND p_author_user_id IN (p.created_by_user_id, p.updated_by_user_id)
  ) AND NOT EXISTS (
    SELECT 1 FROM public.notes_page_attachments a
    JOIN public.notes_pages p ON p.id = a.page_id AND p.notebook_id = a.notebook_id
     WHERE a.notebook_id = p_notebook_id AND a.uploaded_by_user_id = p_author_user_id
       AND public.notes_attachment_access(p_actor_user_id, a.notebook_id)
  ) THEN
    RETURN NULL;
  END IF;
  RETURN (
    SELECT jsonb_build_object('displayName', d.display_name, 'isMe', d.id = p_actor_user_id)
      FROM public.mailboxes b
      JOIN LATERAL public.account_scope(b.id) s ON s.user_id = p_actor_user_id
      JOIN LATERAL public.directory_visible_users(s.mailbox_id) d ON d.id = p_author_user_id
     WHERE b.user_id = p_actor_user_id AND b.is_primary AND b.enabled
       AND NULLIF(btrim(d.display_name), '') IS NOT NULL
  );
END;
$$;

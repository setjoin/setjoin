-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_attachment_access(
  p_user_id bigint, p_notebook_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_role text := public.notes_notebook_role(p_user_id, p_notebook_id);
BEGIN
  RETURN v_role IS NOT NULL AND (v_role = 'owner' OR EXISTS (
    SELECT 1 FROM public.notes_notebook_members m
     WHERE m.notebook_id = p_notebook_id AND m.member_user_id = p_user_id
       AND m.can_download_attachments
  ));
END;
$$;

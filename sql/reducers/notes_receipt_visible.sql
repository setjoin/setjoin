-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_receipt_visible(
  p_user_id bigint, p_notebook_id uuid, p_grant uuid
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN p_user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
    AND public.notes_account_active(p_user_id) = 'active'
    AND (p_grant IS NULL OR EXISTS (
      SELECT 1 FROM public.notes_notebook_members m
       WHERE m.member_user_id = p_user_id AND m.grant_id = p_grant AND m.notebook_id = p_notebook_id
         AND public.notes_notebook_role(p_user_id,m.notebook_id) = 'editor'
    ));
END;
$$;

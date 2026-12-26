CREATE OR REPLACE FUNCTION public.notes_account_active_internal(p_user_id BIGINT)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT CASE
    WHEN p_user_id IS NULL THEN NULL
    WHEN NOT EXISTS (
      SELECT 1 FROM public.users u
       WHERE u.id = p_user_id AND u.enabled
    ) THEN NULL
    WHEN EXISTS (
      SELECT 1 FROM public.guest_accounts g WHERE g.user_id = p_user_id
    ) THEN NULL
    WHEN NOT EXISTS (
      SELECT 1 FROM public.feature_toggles ft
       WHERE ft.key = 'feature.notes' AND ft.enabled
    ) THEN NULL
    WHEN NOT EXISTS (
      SELECT 1 FROM public.user_app_entitlements e
       WHERE e.user_id = p_user_id AND e.app = 'notes' AND e.enabled
    ) THEN NULL
    ELSE 'active'
  END
$$;

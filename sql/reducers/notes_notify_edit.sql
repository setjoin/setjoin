-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_notify_edit(
  p_owner bigint, p_actor bigint, p_payload text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM public.app_notify('notes:' || p_owner::text, p_payload);
  IF p_actor <> p_owner THEN
    PERFORM public.app_notify('notes:' || p_actor::text, p_payload);
  END IF;
END;
$$;

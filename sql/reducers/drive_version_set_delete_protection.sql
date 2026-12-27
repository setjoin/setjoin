CREATE OR REPLACE FUNCTION public.drive_version_set_delete_protection(
  p_user_id bigint, p_version_id bigint, p_protected boolean
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
  IF p_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
     p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE = '42501';
  END IF;
  RETURN public.drive_version_delete_protection_write(p_user_id, p_version_id, p_protected);
END;
$$;
REVOKE ALL ON FUNCTION public.drive_version_set_delete_protection(bigint,bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_version_set_delete_protection(bigint,bigint,boolean)
  TO setjoin_app, setjoin_worker, setjoin_owner;

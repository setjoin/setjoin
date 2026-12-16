CREATE OR REPLACE FUNCTION office_app_operation_recover_request(
  p_user_id bigint,p_operation_id uuid,p_expected_generation bigint,p_reason text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
BEGIN
  IF NOT public.drive_has_admin_perm(p_user_id,'apps.manage') THEN
    RAISE EXCEPTION 'application management forbidden' USING ERRCODE='BZ323';
  END IF;
  RAISE EXCEPTION 'managed Office delivery is retired' USING ERRCODE='BZ327',
    HINT='{"type":"providerUnavailable","detail":"managed Collabora CODE recovery is retired"}';
END;
$$;
SELECT apply_worker_ownership('office_app_operation_recover_request(bigint,uuid,bigint,text)'::regprocedure);

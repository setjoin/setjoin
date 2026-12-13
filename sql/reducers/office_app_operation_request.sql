CREATE OR REPLACE FUNCTION office_app_operation_request(
  p_user_id bigint,
  p_kind text,
  p_provider_id text,
  p_expected_provider_generation bigint,
  p_idempotency_key uuid,
  p_request jsonb,
  p_reason text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
BEGIN
  IF NOT public.drive_has_admin_perm(p_user_id,'apps.manage') THEN
    RAISE EXCEPTION 'application management forbidden' USING ERRCODE='BZ323',
      HINT='{"type":"forbidden","detail":"apps.manage is required"}';
  END IF;
  RAISE EXCEPTION 'managed Office delivery is retired' USING ERRCODE='BZ327',
    HINT='{"type":"providerUnavailable","detail":"managed Collabora CODE installation is retired"}';
END;
$$;
SELECT apply_worker_ownership('office_app_operation_request(bigint,text,text,bigint,uuid,jsonb,text)'::regprocedure);

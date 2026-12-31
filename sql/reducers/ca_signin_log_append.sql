-- The auth worker records one server-built evaluation. A failed insert
-- does not change the sign-in decision or emit a notification.
CREATE OR REPLACE FUNCTION public.ca_signin_log_append(p_row jsonb) RETURNS void AS $$
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'insufficient privilege for worker-only reducer' USING ERRCODE = '42501';
  END IF;

  INSERT INTO public.ca_signin_log (
    user_id, source_ip, protocol, client_type, device_fp, country,
    matched_policy_id, decision, would_decision, report_only, correlation_id, evaluated)
  VALUES (
    (p_row->>'user_id')::bigint,
    (p_row->>'source_ip')::inet,
    p_row->>'protocol',
    p_row->>'client_type',
    p_row->>'device_fp',
    p_row->>'country',
    (p_row->>'matched_policy_id')::bigint,
    p_row->>'decision',                              -- NOT NULL in schema; no COALESCE — let the constraint fire on bad payload
    p_row->>'would_decision',
    coalesce((p_row->>'report_only')::boolean, false),
    p_row->>'correlation_id',
    coalesce(p_row->'evaluated', '[]'::jsonb));
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp;

REVOKE ALL ON FUNCTION public.ca_signin_log_append(jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.ca_signin_log_append(jsonb) TO setjoin_worker;

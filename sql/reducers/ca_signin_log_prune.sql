-- The retention worker sets the transaction-local flag required by the
-- append-only trigger only after validating the retention period (BZ040).
CREATE OR REPLACE FUNCTION public.ca_signin_log_prune(p_retain_days int) RETURNS bigint AS $$
DECLARE
  v_deleted bigint;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'insufficient privilege for worker-only reducer' USING ERRCODE = '42501';
  END IF;

  IF p_retain_days IS NULL OR p_retain_days <= 0 THEN
    RAISE EXCEPTION 'ca_signin_log_prune: p_retain_days must be a positive day count (got %)',
      COALESCE(p_retain_days, -1)
      USING ERRCODE = 'BZ040',
      HINT = '{"type":"invalidArguments","param":"p_retain_days"}'::TEXT;
  END IF;

  -- Arm the txn-local flag the append-only trigger requires.
  PERFORM set_config('ca.signin_log_prune', 'on', true);
  DELETE FROM public.ca_signin_log
   WHERE occurred_at < now() - make_interval(days => p_retain_days);
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp;

REVOKE ALL ON FUNCTION public.ca_signin_log_prune(integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.ca_signin_log_prune(integer) TO setjoin_worker;

-- The global queue is gated by the gateway's queue.write grant. Both
-- operations recheck status in the mutation after waiting for any sender.
-- A protected item returns false without scheduling a DSN.
CREATE OR REPLACE FUNCTION public.rust_mailsec_queue_retry(p_id bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 UPDATE public.outbound_queue SET status = 'pending', next_attempt_at = now()
  WHERE id = p_id AND status IN ('deferred','pending')
    AND coalesce(last_error,'') NOT IN ('reset by startup_recovery after crash','failed to mark delivered')
    AND coalesce(last_error,'') NOT LIKE 'failed to mark delivered:%';
 RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION public.rust_mailsec_queue_bounce(p_id bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 -- Keep the existing BZ012 for a delivered item and the idempotent
 -- repeated bounce. An in-flight or unknown delivery can never be bounced.
 UPDATE public.outbound_queue SET status = 'bounced', delivered_at = now()
  WHERE id = p_id AND status IN ('pending','deferred','bounced','delivered')
    AND coalesce(last_error,'') NOT IN ('reset by startup_recovery after crash','failed to mark delivered')
    AND coalesce(last_error,'') NOT LIKE 'failed to mark delivered:%';
 RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION public.rust_mailsec_queue_retry(bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.rust_mailsec_queue_bounce(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.rust_mailsec_queue_retry(bigint) TO setjoin_worker;
GRANT EXECUTE ON FUNCTION public.rust_mailsec_queue_bounce(bigint) TO setjoin_worker;

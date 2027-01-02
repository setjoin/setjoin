-- audit: EXEMPT internal SMTP transport checkpoints, no mailbox mutation.
-- Always lock queue then lease. A body may leave the process only after
-- 'begin' has committed. Clear it only for a complete final SMTP response
-- or if shutdown arrived before the first body write was attempted.
CREATE OR REPLACE FUNCTION public.smtp_outbound_progress(
  p_queue_id bigint, p_mailbox_id bigint, p_attempt integer, p_claim text,
  p_action text, p_position integer, p_host text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_size integer;
  v_accepted boolean[];
  v_in_flight integer;
  v_first_host text;
  v_lease_until timestamptz;
BEGIN
  SELECT cardinality(q.rcpt_addrs) INTO v_size
    FROM public.outbound_queue q
   WHERE q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND q.status = 'sending' AND q.attempt_count = p_attempt
   FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT c.accepted, c.in_flight, c.first_host, c.lease_until
    INTO v_accepted, v_in_flight, v_first_host, v_lease_until
    FROM public.smtp_outbound_claims c
   WHERE c.queue_id = p_queue_id AND c.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND c.attempt = p_attempt AND c.token::text = p_claim
   FOR UPDATE;
  IF NOT FOUND OR v_lease_until <= clock_timestamp() OR
     cardinality(v_accepted) <> v_size THEN RETURN false; END IF;

  IF p_action = 'renew' THEN
    IF p_position IS NOT NULL OR p_host IS NOT NULL THEN RETURN false; END IF;
  ELSIF p_position IS NULL OR p_position NOT BETWEEN 1 AND v_size OR
        v_accepted[p_position] IS DISTINCT FROM false THEN
    RETURN false;
  ELSIF p_action = 'begin' AND v_in_flight IS NULL AND p_host IS NULL THEN
    v_in_flight := p_position;
  ELSIF p_action = 'accepted' AND v_in_flight = p_position AND coalesce(p_host,'') <> '' THEN
    v_accepted[p_position] := true;
    v_first_host := coalesce(v_first_host, p_host);
    v_in_flight := NULL;
  ELSIF p_action IN ('refused','unsent') AND v_in_flight = p_position AND p_host IS NULL THEN
    v_in_flight := NULL;
  ELSE
    RETURN false;
  END IF;

  -- A function-level SET would be restored before COMMIT. Keep the WAL
  -- flush request through the enclosing transaction, including autocommit.
  PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  UPDATE public.smtp_outbound_claims c
     SET lease_until = clock_timestamp() + interval '5 minutes',
         in_flight = v_in_flight, accepted = v_accepted, first_host = v_first_host
   WHERE c.queue_id = p_queue_id AND c.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND c.attempt = p_attempt AND c.token::text = p_claim AND c.lease_until > clock_timestamp();
  RETURN FOUND;
END $$;

ALTER FUNCTION public.smtp_outbound_progress(bigint,bigint,integer,text,text,integer,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.smtp_outbound_progress(bigint,bigint,integer,text,text,integer,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.smtp_outbound_progress(bigint,bigint,integer,text,text,integer,text) TO setjoin_worker;

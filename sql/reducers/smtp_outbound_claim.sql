-- audit: EXEMPT internal SMTP delivery lease, no mailbox mutation.
-- The selected xmin protects the original envelope only until this transaction.
-- Every subsequent transition needs the independent per-attempt token.
CREATE OR REPLACE FUNCTION public.smtp_outbound_claim(
  p_queue_id bigint, p_mailbox_id bigint, p_attempt integer, p_version text
) RETURNS TABLE(raw_ref text, claim text)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_queue record;
BEGIN
  PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  -- A restored legacy row can surface after the upgrade quarantine. Its
  -- diagnostic is the remaining evidence of possible remote acceptance.
  UPDATE public.outbound_queue q SET status = CASE
       WHEN q.last_error IN ('reset by startup_recovery after crash','failed to mark delivered')
         OR q.last_error LIKE 'failed to mark delivered:%' THEN 'uncertain'
       ELSE 'sending' END
   WHERE q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND q.attempt_count = p_attempt AND q.xmin::text = p_version
     AND q.status IN ('pending','deferred') AND q.next_attempt_at <= now()
   RETURNING q.raw_ref, q.mailbox_id, q.attempt_count, q.status,
             cardinality(q.rcpt_addrs) AS recipients INTO v_queue;
  IF NOT FOUND THEN RETURN; END IF;
  IF v_queue.status = 'uncertain' THEN RETURN; END IF;
  IF v_queue.status <> 'sending' OR v_queue.attempt_count <> p_attempt OR
     v_queue.mailbox_id IS DISTINCT FROM p_mailbox_id THEN
    RAISE EXCEPTION 'Invalid SMTP claim transition'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;

  RETURN QUERY
    INSERT INTO public.smtp_outbound_claims AS c
      (queue_id, mailbox_id, attempt, lease_until, accepted)
    VALUES (p_queue_id, v_queue.mailbox_id, v_queue.attempt_count,
            clock_timestamp() + interval '5 minutes',
            array_fill(false, ARRAY[v_queue.recipients]))
    RETURNING v_queue.raw_ref, c.token::text;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing SMTP claim'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
END $$;

ALTER FUNCTION public.smtp_outbound_claim(bigint,bigint,integer,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.smtp_outbound_claim(bigint,bigint,integer,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.smtp_outbound_claim(bigint,bigint,integer,text) TO setjoin_worker;

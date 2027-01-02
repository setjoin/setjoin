-- audit: EXEMPT internal SMTP worker recovery. Accepted positions go through
-- smtp_outbound_settle, including its atomic trace and receipt.
-- All NULL arguments select a bounded sweep. Shutdown may instead release
-- exactly one live claim it still owns. The worker never holds locks over SMTP.
CREATE OR REPLACE FUNCTION public.smtp_outbound_recover(
  p_queue_id bigint, p_mailbox_id bigint, p_attempt integer, p_claim text
) RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_sweep boolean := p_queue_id IS NULL;
  v_queue record;
  v_claim record;
  v_recovered integer := 0;
  v_operation uuid;
BEGIN
  IF v_sweep AND (p_mailbox_id IS NOT NULL OR p_attempt IS NOT NULL OR p_claim IS NOT NULL) THEN
    RETURN 0;
  END IF;
  PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  FOR v_queue IN
    SELECT q.id, q.mailbox_id, q.attempt_count, q.status, q.last_error
      FROM public.outbound_queue q
      LEFT JOIN public.smtp_outbound_claims c ON c.queue_id = q.id
     WHERE (q.status = 'sending' AND
             ((v_sweep AND (c.queue_id IS NULL OR c.lease_until <= statement_timestamp()))
              OR (q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
                  AND q.attempt_count = p_attempt AND c.token::text = p_claim)))
        OR (v_sweep AND q.status IN ('pending','deferred')
            AND (q.last_error IN ('reset by startup_recovery after crash','failed to mark delivered')
                 OR q.last_error LIKE 'failed to mark delivered:%'))
     ORDER BY q.queued_at, q.id LIMIT 32
     FOR UPDATE OF q SKIP LOCKED
  LOOP
    IF v_queue.status <> 'sending' THEN
      -- An older gateway may already have reset or deferred an accepted
      -- envelope. Keep its diagnostic, attempt and original retry timestamp.
      UPDATE public.outbound_queue q SET status = 'uncertain'
       WHERE q.id = v_queue.id AND q.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
         AND q.status = v_queue.status AND q.attempt_count = v_queue.attempt_count
         AND q.last_error IS NOT DISTINCT FROM v_queue.last_error;
      IF FOUND THEN v_recovered := v_recovered + 1; END IF;
      CONTINUE;
    END IF;
    -- A renewal can commit between the candidate scan and the queue lock.
    -- Re-read the lease under that lock, in the same order as the sender.
    SELECT c.mailbox_id, c.attempt, c.token, c.lease_until, c.accepted, c.first_host, c.in_flight
      INTO v_claim FROM public.smtp_outbound_claims c WHERE c.queue_id = v_queue.id
      FOR UPDATE;
    IF NOT v_sweep AND (NOT FOUND OR v_claim.token::text IS DISTINCT FROM p_claim OR
                        v_claim.lease_until <= clock_timestamp() OR
                        v_claim.mailbox_id IS DISTINCT FROM p_mailbox_id OR
                        v_claim.attempt IS DISTINCT FROM p_attempt) THEN
      CONTINUE;
    END IF;
    IF v_sweep AND FOUND AND v_claim.lease_until > clock_timestamp() THEN CONTINUE; END IF;

    IF NOT FOUND OR v_claim.mailbox_id IS DISTINCT FROM v_queue.mailbox_id OR
       v_claim.attempt IS DISTINCT FROM v_queue.attempt_count THEN
      -- A pre-upgrade sender left no evidence about the last DATA reply.
      -- A changed mailbox or attempt also invalidates the old authority.
      UPDATE public.outbound_queue q
         SET status = 'uncertain',
             last_error = coalesce(nullif(q.last_error,''),
               'SMTP delivery uncertain without a matching claim. Manual reconciliation required.')
       WHERE q.id = v_queue.id AND q.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
         AND q.attempt_count = v_queue.attempt_count AND q.status = 'sending';
      IF FOUND THEN v_recovered := v_recovered + 1; END IF;
      CONTINUE;
    END IF;

    IF v_claim.in_flight IS NULL AND NOT (true = ANY(v_claim.accepted)) THEN
      -- A pre-transfer cancellation has spent no delivery attempt.
      DELETE FROM public.smtp_outbound_claims c
       WHERE c.queue_id = v_queue.id AND c.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
         AND c.token = v_claim.token AND c.attempt = v_queue.attempt_count;
      IF NOT FOUND THEN CONTINUE; END IF;
      UPDATE public.outbound_queue q
         SET status = 'pending', next_attempt_at = now(),
             last_error = 'SMTP claim released before acceptance'
       WHERE q.id = v_queue.id AND q.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
         AND q.attempt_count = v_queue.attempt_count AND q.status = 'sending';
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Missing SMTP recovery transition'
          USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
      END IF;
    ELSE
      -- The expired lease can only be consumed inside this locked transaction.
      -- Never publish a renewed token to the old sender.
      IF v_sweep THEN
        UPDATE public.smtp_outbound_claims c
           SET lease_until = clock_timestamp() + interval '5 minutes'
         WHERE c.queue_id = v_queue.id AND c.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
           AND c.token = v_claim.token AND c.attempt = v_queue.attempt_count
           AND c.lease_until <= clock_timestamp();
        IF NOT FOUND THEN CONTINUE; END IF;
      END IF;
      v_operation := public.smtp_outbound_settle(
        v_queue.id, v_queue.mailbox_id, v_queue.attempt_count, v_claim.token::text,
        v_claim.accepted, v_claim.first_host,
        CASE WHEN false = ANY(v_claim.accepted) THEN 'SMTP worker interrupted during delivery' END);
      IF (true = ANY(v_claim.accepted) AND v_operation IS NULL) OR EXISTS (
        SELECT 1 FROM public.smtp_outbound_claims c
         WHERE c.queue_id = v_queue.id AND c.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
           AND c.token = v_claim.token AND c.attempt = v_queue.attempt_count
      ) THEN
        RAISE EXCEPTION 'Incomplete SMTP recovery'
          USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
      END IF;
    END IF;
    v_recovered := v_recovered + 1;
  END LOOP;
  RETURN v_recovered;
END $$;

ALTER FUNCTION public.smtp_outbound_recover(bigint,bigint,integer,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.smtp_outbound_recover(bigint,bigint,integer,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.smtp_outbound_recover(bigint,bigint,integer,text) TO setjoin_worker;

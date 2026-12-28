-- Only the outbound worker can report a remote DATA acceptance. The queue
-- supplies the envelope. One bit per recipient preserves order and duplicates.
-- audit: EXEMPT internal SMTP transport settlement emits message_trace
CREATE OR REPLACE FUNCTION public.smtp_outbound_settle(
  p_queue_id bigint,
  p_mailbox_id bigint,
  p_attempt integer,
  p_claim text,
  p_accepted boolean[],
  p_first_host text,
  p_error text
) RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_queue record;
  v_operation uuid;
  v_attempt integer;
  v_total integer;
  v_delivered integer;
  v_first text;
  v_remaining text[];
  v_status text;
  v_accepted boolean[];
  v_first_host text;
  v_in_flight integer;
  v_error text := p_error;
BEGIN
  -- Only a failure before the claim exists may use the selected xmin.
  -- A sending row always needs the live, independently generated token.
  SELECT q.status, q.rcpt_addrs, q.message_id, q.from_addr
    INTO v_queue FROM public.outbound_queue q
   WHERE q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND q.attempt_count = p_attempt
     AND (q.status = 'sending' OR
          (q.status IN ('pending', 'deferred') AND q.next_attempt_at <= now()
           AND coalesce(q.last_error,'') NOT IN ('reset by startup_recovery after crash','failed to mark delivered')
           AND coalesce(q.last_error,'') NOT LIKE 'failed to mark delivered:%'
           AND q.xmin::text = p_claim AND NOT (true = ANY(p_accepted))))
   FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_queue.status = 'sending' THEN
    SELECT c.accepted, c.first_host, c.in_flight
      INTO v_accepted, v_first_host, v_in_flight
      FROM public.smtp_outbound_claims c
     WHERE c.queue_id = p_queue_id AND c.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
       AND c.attempt = p_attempt AND c.token::text = p_claim
       AND c.lease_until > clock_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
  END IF;

  v_total := cardinality(v_queue.rcpt_addrs);
  IF cardinality(p_accepted) IS DISTINCT FROM v_total OR
     (v_total > 0 AND (array_ndims(p_accepted) <> 1 OR array_lower(p_accepted,1) <> 1)) THEN
    RAISE EXCEPTION 'Invalid SMTP settlement shape'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
  IF array_position(p_accepted,NULL) IS NOT NULL OR
     ((true = ANY(p_accepted)) <> (coalesce(p_first_host,'') <> '')) OR
     ((v_total = 0 OR false = ANY(p_accepted)) <> (coalesce(p_error,'') <> '')) OR
     (v_queue.status = 'sending' AND
      (p_accepted IS DISTINCT FROM v_accepted OR p_first_host IS DISTINCT FROM v_first_host)) THEN
    RAISE EXCEPTION 'Invalid SMTP settlement'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;

  SELECT count(*) FILTER (WHERE accepted),
         (array_agg(address ORDER BY ordinal) FILTER (WHERE accepted))[1],
         array_agg(address ORDER BY ordinal) FILTER (WHERE NOT accepted)
    INTO v_delivered, v_first, v_remaining
    FROM unnest(v_queue.rcpt_addrs, p_accepted) WITH ORDINALITY AS r(address, accepted, ordinal);
  v_attempt := p_attempt + 1;
  v_status := CASE WHEN v_in_flight IS NOT NULL THEN 'uncertain'
                   WHEN v_delivered > 0 AND v_delivered = v_total THEN 'delivered'
                   WHEN v_attempt >= 20 THEN 'bounced' ELSE 'deferred' END;
  IF v_status = 'uncertain' THEN
    -- Identify the ambiguous position in the *remaining* ordered vector.
    -- Never report a bounce or schedule replay of this envelope.
    v_error := format('SMTP delivery uncertain at remaining recipient %s. Manual reconciliation required.',
        v_in_flight - cardinality(array_positions(v_accepted[1:v_in_flight], true)));
  END IF;

  PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  IF v_queue.status = 'sending' THEN
    DELETE FROM public.smtp_outbound_claims c
     WHERE c.queue_id = p_queue_id AND c.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
       AND c.attempt = p_attempt AND c.token::text = p_claim AND c.lease_until > clock_timestamp();
    IF NOT FOUND THEN RETURN NULL; END IF;
  END IF;

  UPDATE public.outbound_queue q
     SET status = v_status, attempt_count = v_attempt,
         rcpt_addrs = coalesce(v_remaining, q.rcpt_addrs),
         delivered_at = CASE WHEN v_status = 'delivered' THEN now() END,
         last_error = v_error,
         next_attempt_at = CASE WHEN v_status IN ('delivered','uncertain') THEN q.next_attempt_at
           ELSE now() + make_interval(mins => CASE WHEN v_attempt >= 10 THEN 1440
                     WHEN v_attempt >= 5 THEN 240 WHEN v_attempt >= 2 THEN 15 ELSE 1 END) END
   WHERE q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND q.status = v_queue.status AND q.attempt_count = p_attempt;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing SMTP queue transition'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;

  IF v_status = 'bounced' AND coalesce(v_remaining[1],'') <> '' THEN
    INSERT INTO public.message_trace(message_id, event, from_addr, rcpt_addr, details)
    VALUES (v_queue.message_id, 'bounced', v_queue.from_addr, v_remaining[1],
            jsonb_build_object('error', p_error));
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Missing SMTP bounce trace'
        USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
    END IF;
  END IF;

  IF v_delivered = 0 THEN RETURN NULL; END IF;

  INSERT INTO public.message_trace(message_id, event, from_addr, rcpt_addr, remote_host, details)
  VALUES (v_queue.message_id, 'delivered', v_queue.from_addr, v_first, p_first_host,
          jsonb_build_object('delivered', v_delivered, 'total', v_total));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing SMTP delivery trace'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
  v_operation := substr(encode(sha256(convert_to(
      format('setjoin-smtp-outbound:%s:%s:%s', p_queue_id, v_attempt, p_claim),
      'UTF8')), 'hex'), 1, 32)::uuid;
  INSERT INTO public.rust_operation_receipts(operation_id, family, command)
  VALUES (v_operation, 'smtp', 'outbound');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing SMTP settlement receipt'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
  RETURN v_operation;
END $$;

ALTER FUNCTION public.smtp_outbound_settle(bigint,bigint,integer,text,boolean[],text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.smtp_outbound_settle(bigint,bigint,integer,text,boolean[],text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.smtp_outbound_settle(bigint,bigint,integer,text,boolean[],text,text) TO setjoin_worker;

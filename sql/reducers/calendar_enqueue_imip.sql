-- JMAP only. The request actor is bound again in the detached transaction.
-- Lock the live grant until the queue insert commits. A booking page never
-- calls this function and retains its own message and queue identity.
CREATE OR REPLACE FUNCTION public.calendar_enqueue_imip(
  p_actor_user_id bigint, p_uid text, p_from text, p_recipients text[],
  p_raw_ref text, p_context jsonb
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public SET timezone = 'UTC' AS $$
DECLARE
  v_calendar_id bigint := (p_context->>'calendarId')::bigint;
  v_event_id bigint := (p_context->>'eventId')::bigint;
  v_method text := p_context->>'method';
  v_sequence integer := coalesce((p_context->>'sequence')::integer, 0);
  v_recurrence timestamptz := (p_context->>'recurrenceId')::timestamptz;
  v_dedup_key text;
  v_actor_mbox bigint;
BEGIN
  IF p_actor_user_id IS NULL OR p_actor_user_id IS DISTINCT FROM
       nullif(current_setting('app.current_user_id', true), '')::bigint
     OR v_method IS NULL OR v_method NOT IN ('REQUEST','CANCEL','COUNTER')
     OR coalesce(cardinality(p_recipients), 0) = 0
     OR p_raw_ref IS NULL OR p_raw_ref !~ '^imip/[0-9a-f]{64}[.]eml$' THEN
    RAISE EXCEPTION 'Invalid invitation scope' USING ERRCODE = '42501';
  END IF;
  SELECT m.id INTO v_actor_mbox FROM public.mailboxes m
   WHERE m.user_id = p_actor_user_id AND m.is_primary AND m.enabled FOR KEY SHARE;
  IF NOT FOUND OR NOT EXISTS (
    SELECT 1 FROM public.resolve_identity(p_from) ri WHERE ri.user_id = p_actor_user_id
       OR EXISTS (SELECT 1 FROM public.mailbox_delegates d
                   WHERE d.mailbox_id = ri.primary_mailbox AND d.user_id = p_actor_user_id
                     AND d.permission='send_as' FOR SHARE)
  ) THEN
    RAISE EXCEPTION 'Sender no longer authorized' USING ERRCODE = '42501';
  END IF;

  IF p_context->>'sentBy' IS NOT NULL THEN
    PERFORM 1 FROM public.calendar_acls a
      JOIN public.calendars c ON c.id = a.calendar_id
      JOIN public.calendar_events e ON e.calendar_id = c.id
      JOIN public.mailboxes m ON m.id = c.mailbox_id
     WHERE a.user_id = p_actor_user_id AND a.permission IN ('write','admin')
       AND c.id = v_calendar_id AND e.id = v_event_id AND e.uid = p_uid
       AND e.classification = 'PUBLIC'
       AND lower(p_context->>'sentBy') = lower(p_from)
       AND EXISTS (SELECT 1 FROM public.resolve_identity(p_from) ri
                    WHERE ri.user_id = p_actor_user_id AND ri.primary_mailbox = v_actor_mbox)
       AND lower(coalesce(e.organizer_email, m.email)) = lower(p_context->>'organizerEmail')
       AND EXISTS (SELECT 1 FROM public.resolve_identity(p_context->>'organizerEmail') ri
                    WHERE ri.primary_mailbox = m.id)
       AND ((v_method = 'REQUEST' AND e.sequence = v_sequence AND e.recurrence_override = v_recurrence)
         OR (v_method = 'CANCEL' AND e.recurrence_override IS NULL
             AND v_sequence = (
               SELECT max((log.details->>'sequence')::integer) FROM public.mailbox_audit_log log
                WHERE log.mailbox_id = m.id AND log.action = 'calendar_occurrence_cancelled'
                  AND log.details @> jsonb_build_object('calendarId', c.id, 'masterId', e.id,
                                                        'originalEpoch', extract(epoch FROM v_recurrence)))
             AND v_recurrence = ANY(e.exdate) AND NOT EXISTS (
               SELECT 1 FROM public.calendar_events o WHERE o.calendar_id = c.id
                 AND o.uid = e.uid AND o.recurrence_override = v_recurrence)))
       AND NOT EXISTS (
         SELECT 1 FROM unnest(p_recipients) r(email) WHERE NOT EXISTS (
           SELECT 1 FROM public.event_attendees ea WHERE ea.event_id = e.id
             AND lower(ea.email) = lower(r.email) AND ea.role <> 'resource'))
     FOR SHARE OF a, e;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar grant or occurrence changed' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- One revision per event, method and original instant. COUNTER proposals
  -- may change times without advancing the organizer's sequence.
  v_dedup_key := 'imip:' || encode(sha256(convert_to(jsonb_build_array(
    lower(p_from), p_uid, v_calendar_id, v_event_id, v_method, v_sequence,
    extract(epoch FROM v_recurrence), p_context->'proposal'
  )::text, 'UTF8')), 'hex');
  -- Bound the unindexed dedup_key probe by outbound_queue_mailbox_idx.
  -- Queue attribution comes from the authenticated actor, including SENT-BY.
  PERFORM pg_advisory_xact_lock(hashtextextended(v_dedup_key, 0));
  IF NOT EXISTS (SELECT 1 FROM public.outbound_queue
                  WHERE mailbox_id = v_actor_mbox AND dedup_key = v_dedup_key) THEN
    INSERT INTO public.outbound_queue(mailbox_id, message_id, from_addr, rcpt_addrs, raw_ref, status, dedup_key)
    VALUES (v_actor_mbox, p_uid, p_from, p_recipients, p_raw_ref, 'pending', v_dedup_key);
    RETURN true;
  END IF;
  RETURN false;
END;
$$;

ALTER FUNCTION public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb) TO setjoin_app, setjoin_worker;

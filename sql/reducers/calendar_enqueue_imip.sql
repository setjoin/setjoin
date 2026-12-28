-- JMAP only. The request actor is bound again in the detached transaction.
-- Lock the live grant until the queue insert commits. A booking page never
-- calls this function and retains its own message and queue identity.
CREATE OR REPLACE FUNCTION public.calendar_enqueue_imip(
  p_actor_user_id bigint, p_uid text, p_from text, p_recipients text[],
  p_raw_ref text, p_context jsonb
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_calendar_id bigint := (p_context->>'calendarId')::bigint;
  v_event_id bigint := (p_context->>'eventId')::bigint;
  v_method text := p_context->>'method';
  v_sequence integer := coalesce((p_context->>'sequence')::integer, 0);
  v_recurrence timestamptz := (p_context->>'recurrenceId')::timestamptz;
  v_dedup_key text;
  v_actor_mbox bigint;
  v_grants uuid[];
  v_organizer text := p_context->>'organizerEmail';
  v_organizer_mbox bigint;
  v_calendar_mbox bigint;
  v_sender bigint;
  v_mode text;
  v_delegate record;
BEGIN
  IF p_actor_user_id IS NULL OR p_actor_user_id IS DISTINCT FROM
       nullif(current_setting('app.current_user_id', true), '')::bigint
     OR v_method IS NULL OR v_method NOT IN ('REQUEST','CANCEL','COUNTER')
     OR coalesce(cardinality(p_recipients), 0) = 0
     OR p_raw_ref IS NULL OR p_raw_ref !~ '^imip/[0-9a-f]{64}[.]eml$' THEN
    RAISE EXCEPTION 'Invalid invitation scope' USING ERRCODE = '42501';
  END IF;
  SELECT ri.user_id INTO v_sender FROM public.resolve_identity(p_from) ri;
  IF v_sender IS NULL OR (v_method = 'COUNTER' AND
      (v_sender <> p_actor_user_id OR p_context->>'sentBy' IS NOT NULL)) THEN
    RAISE EXCEPTION 'Sender no longer authorized' USING ERRCODE = '42501';
  END IF;
  IF p_context->>'sentBy' IS NOT NULL THEN
    v_mode := 'send_on_behalf';
  ELSIF v_sender <> p_actor_user_id THEN
    v_mode := 'send_as';
  ELSIF v_method <> 'COUNTER' AND lower(v_organizer) <> lower(p_from) THEN
    RAISE EXCEPTION 'Organizer does not match sender' USING ERRCODE = '42501';
  END IF;

  IF v_mode IS NOT NULL THEN
    SELECT ri.primary_mailbox INTO v_organizer_mbox FROM public.resolve_identity(v_organizer) ri
     WHERE ri.user_id <> p_actor_user_id
       AND EXISTS (SELECT 1 FROM public.mailbox_delegates d
                    WHERE d.mailbox_id = ri.primary_mailbox AND d.user_id = p_actor_user_id
                      AND d.permission = v_mode);
    IF NOT FOUND OR v_calendar_id IS NULL OR v_event_id IS NULL
       OR (v_mode = 'send_as' AND lower(p_from) IS DISTINCT FROM lower(v_organizer))
       OR (v_mode = 'send_on_behalf' AND (v_sender <> p_actor_user_id
           OR lower(p_from) IS DISTINCT FROM lower(p_context->>'sentBy'))) THEN
      RAISE EXCEPTION 'Invalid delegated invitation' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT m.id INTO v_actor_mbox FROM public.mailboxes m
   WHERE m.user_id = p_actor_user_id AND m.is_primary AND m.enabled;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Sender no longer authorized' USING ERRCODE = '42501';
  END IF;
  IF v_mode IS NOT NULL THEN
    SELECT g.grant_instances INTO v_grants
      FROM public.calendar_lock_delegate_grants(v_actor_mbox, p_actor_user_id, ARRAY[v_organizer]) g
     WHERE g.actor_mailbox_id = v_actor_mbox;
    IF NOT EXISTS (SELECT 1 FROM public.mailbox_delegates d
                    WHERE d.mailbox_id = v_organizer_mbox AND d.user_id = p_actor_user_id
                      AND d.permission = v_mode AND d.grant_instance = ANY(v_grants)) THEN
      RAISE EXCEPTION 'Calendar grant changed' USING ERRCODE = '42501';
    END IF;
  ELSE
    PERFORM 1 FROM public.mailboxes m WHERE m.id = v_actor_mbox FOR SHARE;
  END IF;
  PERFORM 1 FROM public.mailboxes m
   WHERE m.id = v_actor_mbox AND m.user_id = p_actor_user_id AND m.is_primary AND m.enabled
     AND public.mailbox_lifecycle_access_allowed(m.id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Sender no longer authorized' USING ERRCODE = '42501';
  END IF;

  IF v_mode IS NOT NULL THEN
    SELECT c.mailbox_id INTO v_calendar_mbox FROM public.calendars c
     WHERE c.id = v_calendar_id AND c.mailbox_id IN (v_actor_mbox, v_organizer_mbox)
     ORDER BY c.id FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar unavailable' USING ERRCODE = '42501';
    END IF;
    -- A shared occurrence still requires its original calendar-specific
    -- write grant even if a broader mailbox grant has since been added.
    IF v_recurrence IS NOT NULL THEN
      PERFORM 1 FROM public.calendar_acls a
       WHERE v_calendar_mbox = v_organizer_mbox AND a.calendar_id = v_calendar_id
         AND a.user_id = p_actor_user_id AND a.permission IN ('write','admin')
       FOR SHARE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Calendar grant changed' USING ERRCODE = '42501';
      END IF;
    END IF;
    SELECT * INTO v_delegate FROM public.calendar_delegate_invitation(
      v_calendar_mbox, v_calendar_id, p_actor_user_id, v_organizer, v_mode, v_actor_mbox, v_grants);
    IF NOT FOUND OR lower(v_delegate.sent_by) IS DISTINCT FROM lower(p_context->>'sentBy') THEN
      RAISE EXCEPTION 'Calendar delegation unavailable' USING ERRCODE = '42501';
    END IF;

    -- Recheck the exact master or detached revision and its recipients.
    -- A deleted occurrence is represented by the master's cancellation log.
    PERFORM 1 FROM public.calendar_events e
      JOIN public.calendars c ON c.id = e.calendar_id AND c.mailbox_id = v_calendar_mbox
      JOIN public.mailboxes m ON m.id = c.mailbox_id
     WHERE c.id = v_calendar_id AND e.id = v_event_id AND e.uid = p_uid
       AND e.classification = 'PUBLIC'
       AND lower(coalesce(e.organizer_email, m.email)) = lower(v_organizer)
       AND ((v_method = 'REQUEST' AND e.sequence = v_sequence
             AND e.recurrence_override IS NOT DISTINCT FROM v_recurrence
             AND (v_recurrence IS NOT NULL OR (e.is_meeting AND EXISTS (
               SELECT 1 FROM public.mailbox_audit_log l
                WHERE l.mailbox_id = v_calendar_mbox AND l.actor_user_id = p_actor_user_id
                  AND l.occurred_at >= e.created_at AND l.action = 'calendar_delegated_create'
                  AND l.details @> jsonb_build_object('calendarId', c.id, 'eventId', e.id,
                    'organizerEmail', e.organizer_email, 'mode', v_mode,
                    'grantInstance', v_delegate.grant_instance)))))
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
             AND lower(ea.email) = lower(r.email) AND (v_recurrence IS NULL OR ea.role <> 'resource')))
     FOR SHARE OF e;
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

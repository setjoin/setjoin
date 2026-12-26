-- Cross-tenant SMTP iMIP; no request-owned user/mailbox IDs. Gate commits the
-- rate charge before the later import, matching Go's separate statements.
-- #544 (owner-approved security fix 2026-11-05): the attendee must be the owner of
-- the mailbox the delivered envelope recipient resolves to (alias, direct mailbox
-- address or catch-all, as deliver() resolves it). The body's attendee list is
-- sender-controlled and must not pick another tenant's calendar.
DROP FUNCTION IF EXISTS rust_smtp_imip_request_gate(jsonb);
CREATE OR REPLACE FUNCTION rust_smtp_imip_request_gate(p_attendees jsonb, p_recipient text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_attendee jsonb; v_user bigint; v_mailbox bigint; v_email text; v_owner bigint; v_rcpt_mailbox bigint;
BEGIN
 IF coalesce(p_recipient,'')='' THEN RETURN NULL; END IF;
 SELECT mb.id INTO v_rcpt_mailbox FROM public.mailboxes mb JOIN public.aliases a ON a.mailbox_id=mb.id
  WHERE lower(a.email)=lower(p_recipient) AND mailbox_lifecycle_delivery_mode(mb.id)<>'rejecting' LIMIT 1;
 IF v_rcpt_mailbox IS NULL THEN
  SELECT id INTO v_rcpt_mailbox FROM public.mailboxes
   WHERE lower(email)=lower(p_recipient) AND mailbox_lifecycle_delivery_mode(id)<>'rejecting' LIMIT 1;
 END IF;
 IF v_rcpt_mailbox IS NULL THEN
  SELECT mb.id INTO v_rcpt_mailbox FROM public.mailboxes mb JOIN public.domains d ON d.catch_all_mailbox_id=mb.id
   WHERE lower(d.name)=lower(split_part(p_recipient,'@',2)) AND mailbox_lifecycle_delivery_mode(mb.id)<>'rejecting' LIMIT 1;
 END IF;
 IF v_rcpt_mailbox IS NULL THEN RETURN NULL; END IF;
 SELECT user_id INTO v_owner FROM public.mailboxes WHERE id=v_rcpt_mailbox;
 IF v_owner IS NULL THEN RETURN NULL; END IF;
 FOR v_attendee IN SELECT value FROM jsonb_array_elements(p_attendees) LOOP
  v_email:=v_attendee->>'email';
  IF coalesce(v_email,'')<>'' THEN
   SELECT ri.user_id INTO v_user FROM public.resolve_identity(v_email) ri
    WHERE ri.user_id=v_owner LIMIT 1;
   EXIT WHEN v_user IS NOT NULL;
  END IF;
 END LOOP;
 IF v_user IS NULL THEN RETURN NULL; END IF;
 IF NOT rate_limit_check('itip:recipient:'||v_user,20,60) THEN RETURN NULL; END IF;
 SELECT id INTO v_mailbox FROM public.mailboxes WHERE user_id=v_user AND is_primary=TRUE LIMIT 1;
 IF v_mailbox IS NULL THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('user',v_user,'mailbox',v_mailbox,'email',v_email,
   'domain',(SELECT lower(d.name) FROM public.mailboxes m JOIN public.domains d ON d.id=m.domain_id
             WHERE m.id=v_mailbox AND m.user_id=v_user));
END $$;
CREATE OR REPLACE FUNCTION rust_smtp_imip_request_apply(p_context jsonb,p_event jsonb,p_recurrence timestamptz)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
 v_user bigint;
 v_mailbox bigint;
 v_master bigint;
 v_incoming_seq integer;
 v_sender text := p_context->>'authenticatedSender';
 v_cal_id bigint;
 v_event_id bigint;
 v_old_state bigint;
 v_new_state bigint;
 v_rrule_err text;
 v_org_email text;
 v_org_name text;
 v_exdates timestamptz[];
 v_is_meeting boolean;
 v_attendee jsonb;
 v_att_email text;
 v_att_role text;
 v_att_status text;
BEGIN
 IF NOT public.calendar_valid_timezone(p_event->>'timeZone')
    OR coalesce(p_event->>'sequence', '0') !~ '^[0-9]{1,10}$' THEN RETURN NULL; END IF;
 IF coalesce((p_event->>'sequence')::bigint, 0) >= 2147483647 THEN RETURN NULL; END IF;
 v_incoming_seq := coalesce((p_event->>'sequence')::integer, 0);
 -- The verified address arrives separately from the parsed calendar body.
 IF p_recurrence IS NOT NULL OR v_incoming_seq > 0 OR v_sender IS NOT NULL THEN
   IF NOT public.rust_smtp_imip_sender_authorized(
      p_event->>'uid', p_event->>'organizerEmail', v_sender,
      p_recurrence IS NOT NULL, (p_context->>'mailbox')::bigint)
   THEN RETURN NULL; END IF;
 END IF;
 SELECT m.id,u.id INTO v_mailbox,v_user FROM public.mailboxes m JOIN public.users u ON u.id=m.user_id
 WHERE m.id=(p_context->>'mailbox')::bigint AND u.id=(p_context->>'user')::bigint
 AND EXISTS (SELECT 1 FROM public.resolve_identity(p_context->>'email') ri
             WHERE ri.user_id=u.id AND ri.primary_mailbox=m.id)
 AND m.is_primary=TRUE AND u.enabled AND m.enabled
 AND EXISTS (SELECT 1 FROM public.domains d WHERE d.id=m.domain_id AND lower(d.name)=p_context->>'domain')
 ORDER BY m.id FOR SHARE OF m;
 IF v_mailbox IS NULL THEN RETURN NULL; END IF;
 IF p_recurrence IS NOT NULL AND EXISTS (
    SELECT 1 FROM public.calendar_events e JOIN public.calendars c ON c.id = e.calendar_id
     WHERE c.mailbox_id = v_mailbox AND e.uid = p_event->>'uid'
 ) THEN
  SELECT ce.id, c.id INTO v_master, v_cal_id FROM public.calendar_events ce JOIN public.calendars c ON c.id=ce.calendar_id
   WHERE ce.uid=p_event->>'uid' AND c.mailbox_id=v_mailbox AND ce.recurrence_override IS NULL
     AND lower(ce.organizer_email)=lower(p_event->>'organizerEmail') AND ce.status <> 'cancelled'
   ORDER BY c.is_default DESC, ce.id LIMIT 1 FOR NO KEY UPDATE OF c;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM 1 FROM public.calendar_events
   WHERE id=v_master AND calendar_id=v_cal_id AND uid=p_event->>'uid' AND recurrence_override IS NULL
     AND lower(organizer_email)=lower(p_event->>'organizerEmail') AND status <> 'cancelled'
   FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN jmap_calendar_event_set_occurrence(v_mailbox,v_master,p_recurrence,'this',
    (p_event-'uid'-'timeZone'-'recurrenceRule'-'organizerEmail'-'organizerName'-'attendees'-'exdates')
    || jsonb_build_object('timeZone',coalesce(nullif(p_event->>'timeZone',''),'UTC'))
    || jsonb_build_object('description',coalesce(p_event->>'description',''),'location',coalesce(p_event->>'location','')),
    p_explicit_sequence => v_incoming_seq, p_suppress_invite => true);
 END IF;
 IF EXISTS(SELECT 1 FROM public.calendar_events ce JOIN public.calendars c ON c.id=ce.calendar_id
  WHERE ce.uid=p_event->>'uid' AND c.mailbox_id=v_mailbox) THEN RETURN NULL; END IF;

 -- Canonical lock order: mailbox (SHARE above) -> default calendar (NO KEY UPDATE).
 SELECT id INTO v_cal_id FROM public.calendars
  WHERE mailbox_id=v_mailbox AND is_default=TRUE
  ORDER BY id LIMIT 1 FOR NO KEY UPDATE;
 v_old_state := entity_state(v_mailbox, 'CalendarEvent');
 IF v_cal_id IS NULL THEN
  RETURN jsonb_build_object(
   'accountId', v_mailbox::TEXT,
   'oldState', v_old_state::TEXT,
   'newState', v_old_state::TEXT,
   'created', '{}'::jsonb,
   'notCreated', jsonb_build_object('k1', jsonb_build_object('type','invalidArguments','description','No default calendar'))
  );
 END IF;

 -- Recheck after acquiring the creation lock. A first, authenticated
 -- RECURRENCE-ID invitation with no series is one standalone meeting.
 IF EXISTS (SELECT 1 FROM public.calendar_events e JOIN public.calendars c ON c.id=e.calendar_id
             WHERE c.mailbox_id=v_mailbox AND e.uid=p_event->>'uid') THEN RETURN NULL; END IF;
 IF p_recurrence IS NOT NULL THEN
   p_event := p_event - 'recurrenceRule' - 'exdates';
 END IF;
 v_rrule_err := validate_rrule(p_event->>'recurrenceRule');
 IF v_rrule_err IS NOT NULL THEN
  RETURN jsonb_build_object(
   'accountId', v_mailbox::TEXT,
   'oldState', v_old_state::TEXT,
   'newState', v_old_state::TEXT,
   'created', '{}'::jsonb,
   'notCreated', jsonb_build_object('k1', jsonb_build_object('type','invalidArguments','description',v_rrule_err))
  );
 END IF;

 -- #325: preserve organizer, attendees, is_meeting, and EXDATE from iMIP REQUEST.
 v_org_email := NULLIF(btrim(p_event->>'organizerEmail'), '');
 v_org_name := NULLIF(btrim(p_event->>'organizerName'), '');
 IF jsonb_typeof(p_event->'exdates') = 'array' AND jsonb_array_length(p_event->'exdates') > 0 THEN
  SELECT array_agg(elem::timestamptz) INTO v_exdates
   FROM jsonb_array_elements_text(p_event->'exdates') AS elem;
 END IF;
 v_is_meeting := (v_org_email IS NOT NULL)
  OR (jsonb_typeof(p_event->'attendees') = 'array' AND jsonb_array_length(p_event->'attendees') > 0);

 INSERT INTO public.calendar_events (
  calendar_id, uid, title, description, location,
  start_at, end_at, all_day, timezone, status, transp, classification,
  rrule, exdate, is_meeting, organizer_email, organizer_name, sequence, etag, jmap_state
 ) VALUES (
  v_cal_id,
  coalesce(p_event->>'uid', gen_random_uuid()::TEXT),
  coalesce(p_event->>'title', 'Untitled'),
  p_event->>'description',
  p_event->>'location',
  coalesce((p_event->>'start')::TIMESTAMPTZ, now()),
  coalesce((p_event->>'end')::TIMESTAMPTZ, now() + interval '1 hour'),
  coalesce((p_event->>'isAllDay')::BOOL, FALSE),
  -- A UTC wire value has no TZID. Persist a valid zone for new imports.
  coalesce(nullif(p_event->>'timeZone', ''), 'UTC'),
  coalesce(p_event->>'status', 'tentative'),
  'OPAQUE',
  'PUBLIC',
  p_event->>'recurrenceRule',
  v_exdates,
  v_is_meeting,
  v_org_email,
  v_org_name,
  v_incoming_seq,
  generate_etag(),
  (SELECT coalesce(MAX(ce2.jmap_state), 0) + 1
     FROM public.calendar_events ce2
     JOIN public.calendars c2 ON c2.id = ce2.calendar_id
    WHERE c2.mailbox_id = v_mailbox)
 ) RETURNING id INTO v_event_id;

 IF jsonb_typeof(p_event->'attendees') = 'array' THEN
  FOR v_attendee IN SELECT * FROM jsonb_array_elements(p_event->'attendees')
  LOOP
   v_att_email := NULLIF(btrim(v_attendee->>'email'), '');
   IF v_att_email IS NULL THEN CONTINUE; END IF;
   v_att_role := CASE lower(coalesce(v_attendee->>'role', ''))
    WHEN 'organizer' THEN 'organizer'
    WHEN 'optional' THEN 'optional'
    WHEN 'resource' THEN 'resource'
    ELSE 'required'
   END;
   v_att_status := CASE lower(coalesce(v_attendee->>'participationStatus', ''))
    WHEN 'accepted' THEN 'accepted'
    WHEN 'declined' THEN 'declined'
    WHEN 'tentative' THEN 'tentative'
    ELSE 'needs-action'
   END;
   INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
   VALUES (
    v_event_id,
    v_att_email,
    coalesce(v_attendee->>'name', ''),
    v_att_role,
    v_att_status,
    coalesce((v_attendee->>'expectReply')::BOOL, TRUE)
   ) ON CONFLICT (event_id, lower(email)) DO NOTHING;
  END LOOP;
 END IF;

 PERFORM notify_calendar_state(v_mailbox, v_event_id, v_cal_id, 'event_created');
 v_new_state := entity_state(v_mailbox, 'CalendarEvent');

 RETURN jsonb_build_object(
  'accountId', v_mailbox::TEXT,
  'oldState', v_old_state::TEXT,
  'newState', v_new_state::TEXT,
  'created', jsonb_build_object('k1', v_event_id::TEXT),
  'notCreated', '{}'::jsonb
 );
END $$;
ALTER FUNCTION rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz) TO setjoin_worker;

ALTER FUNCTION rust_smtp_imip_request_gate(jsonb,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_request_gate(jsonb,text) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_request_gate(jsonb,text) TO setjoin_worker;

-- The transport wrapper below verifies organizer or authorized SENT-BY. Re-prove the target under
-- that same organizer and recipient mailbox, locking it through the mutation.
CREATE OR REPLACE FUNCTION rust_smtp_imip_cancel_occurrence(p_uid text,p_mailbox_id bigint,p_organizer text,p_recurrence timestamptz,p_sequence integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_master bigint; v_cal_id bigint;
BEGIN
 PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id FOR KEY SHARE;
 SELECT ce.id, ce.calendar_id INTO v_master, v_cal_id
  FROM public.calendar_events ce JOIN public.calendars c ON c.id=ce.calendar_id
  WHERE ce.uid=p_uid AND c.mailbox_id=p_mailbox_id AND ce.recurrence_override IS NULL
  AND lower(ce.organizer_email)=lower(p_organizer) LIMIT 1;
 IF v_master IS NULL THEN RETURN NULL; END IF;
 PERFORM 1 FROM public.calendars WHERE id=v_cal_id AND mailbox_id=p_mailbox_id FOR NO KEY UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM 1 FROM public.calendar_events
  WHERE id=v_master AND calendar_id=v_cal_id AND uid=p_uid
    AND recurrence_override IS NULL AND lower(organizer_email)=lower(p_organizer)
  FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN jmap_calendar_event_set_occurrence(p_mailbox_id,v_master,p_recurrence,'this','{"excluded":true}'::jsonb,
   p_explicit_sequence => coalesce(p_sequence, 0), p_suppress_invite => true);
END $$;
ALTER FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer) TO setjoin_worker;

-- Older transports omitted SEQUENCE (RFC default zero).
CREATE OR REPLACE FUNCTION rust_smtp_imip_cancel_occurrence(p_uid text,p_mailbox_id bigint,p_organizer text,p_recurrence timestamptz)
RETURNS jsonb LANGUAGE sql VOLATILE AS $$
 SELECT public.rust_smtp_imip_cancel_occurrence(p_uid,p_mailbox_id,p_organizer,p_recurrence,0);
$$;
ALTER FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz) TO setjoin_worker;

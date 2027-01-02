-- iTIP/iMIP: RSVP and invite sending reducers.
-- Canonical lock order: calendar -> event -> attendee (cascade order).
-- Take calendar and event row locks in separate statements to enforce it.

-- FOR SHARE also applies the owner-only UPDATE policy. Elevate only the
-- grant lock, leaving calendar, event and attendee access under caller RLS.
CREATE OR REPLACE FUNCTION public.calendar_lock_rsvp_grant(
  p_mailbox_id BIGINT, p_actor_user_id BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF NOT public.rls_caller_is_privileged() AND (
    public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE OR
    p_actor_user_id IS NULL OR
    p_actor_user_id IS DISTINCT FROM
      NULLIF(current_setting('app.current_user_id', true), '')::bigint
  ) THEN
    RETURN FALSE;
  END IF;

  PERFORM 1 FROM public.mailbox_delegates d
   WHERE d.mailbox_id = p_mailbox_id AND d.user_id = p_actor_user_id
     AND d.permission IN ('full_access', 'manage_calendar')
   ORDER BY d.permission FOR SHARE;
  RETURN FOUND;
END;
$$;

ALTER FUNCTION public.calendar_lock_rsvp_grant(bigint,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_lock_rsvp_grant(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_lock_rsvp_grant(bigint,bigint)
  TO setjoin_app, setjoin_worker, setjoin_owner;

-- jmap_calendar_event_rsvp: update attendee participation status.
--
-- p_on_behalf_of (optional): the users.id of a delegate responding on the calendar
-- owner's behalf. When set, the delegate must hold a mailbox_delegates grant
-- (full_access or manage_calendar) on the owner's primary mailbox, else the call is
-- forbidden and no attendee row is flipped. Lock the event, its calendar and any
-- authorizing grant through both writes. NULL uses the caller's own account.
CREATE OR REPLACE FUNCTION jmap_calendar_event_rsvp(
  p_mailbox_id     BIGINT,
  p_event_id       BIGINT,
  p_attendee_email TEXT,
  p_status         TEXT,
  p_on_behalf_of   BIGINT DEFAULT NULL
) RETURNS JSONB SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_calendar_id BIGINT;
  v_new_state   BIGINT;
BEGIN
  IF p_status NOT IN ('accepted', 'tentative', 'declined') THEN
    RETURN jsonb_build_object('type', 'invalidArguments',
      'description', 'status must be accepted, tentative, or declined');
  END IF;

  PERFORM 1 FROM public.mailboxes
   WHERE id = p_mailbox_id
     AND (p_on_behalf_of IS NULL OR (is_primary AND lower(email) = lower(p_attendee_email)))
   FOR KEY SHARE;

  -- Match the mailbox -> grant -> calendar lock order of delegated edits.
  IF p_on_behalf_of IS NOT NULL THEN
    IF NOT FOUND OR public.calendar_lock_rsvp_grant(p_mailbox_id, p_on_behalf_of) IS NOT TRUE THEN
      RETURN jsonb_build_object('type', 'forbidden',
        'description', 'Not authorized to respond on behalf of this mailbox');
    END IF;
  END IF;

  SELECT c.id INTO v_calendar_id
  FROM calendars c
  JOIN calendar_events ce ON ce.calendar_id = c.id
  WHERE ce.id = p_event_id AND c.mailbox_id = p_mailbox_id
  FOR SHARE OF c;

  IF FOUND THEN
    PERFORM 1 FROM calendar_events
    WHERE id = p_event_id AND calendar_id = v_calendar_id
    FOR NO KEY UPDATE;
  END IF;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound',
      'description', 'Event not found in this account');
  END IF;

  UPDATE event_attendees SET status = p_status
  WHERE event_id = p_event_id AND lower(email) = lower(p_attendee_email);

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound',
      'description', 'Attendee not found for this event');
  END IF;

  UPDATE calendar_events SET
    jmap_state = jmap_state + 1,
    updated_at = now(),
    etag = generate_etag()
  WHERE id = p_event_id AND calendar_id = v_calendar_id;

  PERFORM app_notify(
    'calendar:' || p_mailbox_id,
    json_build_object(
      'event', 'rsvp',
      'event_id', p_event_id,
      'attendee', p_attendee_email,
      'status', p_status
    )::text
  );

  -- A4: the CalendarEvent /changes token is the monotonic entity_state counter
  -- (the UPDATE above fired trg_journal_calendar_event → journaled 'updated' at a
  -- fresh bump), not MAX(calendar_events.jmap_state).
  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', to_jsonb(p_event_id)
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION jmap_calendar_event_rsvp(bigint,bigint,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION jmap_calendar_event_rsvp(bigint,bigint,text,text,bigint) TO setjoin_app, setjoin_worker;

-- calendar_send_invite: generate iMIP email payload for event attendees.
-- Returns JSONB with the email details for the gateway to send.
CREATE OR REPLACE FUNCTION calendar_send_invite(
  p_event_id        BIGINT,
  p_organizer_email TEXT,
  p_mailbox_id      BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_event     RECORD;
  v_attendees JSONB;
  v_ical_uid  TEXT;
  v_result    JSONB;
BEGIN
  IF p_mailbox_id IS NOT NULL THEN
    -- p_mailbox_id is the caller's primary mailbox id (parseAccountID), so the organizer
    -- address must belong to THIS mailbox (id), not be a user_id of some other mailbox.
    PERFORM 1 FROM mailboxes WHERE email = p_organizer_email AND id = p_mailbox_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Organizer mailbox not found' USING ERRCODE = 'BZ001';
    END IF;
  END IF;

  SELECT ce.*, c.mailbox_id INTO v_event
  FROM calendar_events ce
  JOIN calendars c ON c.id = ce.calendar_id
  WHERE ce.id = p_event_id AND c.mailbox_id = p_mailbox_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'Event not found');
  END IF;

  IF NOT v_event.is_meeting THEN
    RETURN jsonb_build_object('type', 'notMeeting', 'description', 'Event is not a meeting');
  END IF;

  SELECT jsonb_agg(jsonb_build_object(
    'email', ea.email,
    'name', ea.name,
    'role', ea.role,
    'participationStatus', ea.status,
    'expectReply', ea.rsvp
  )) INTO v_attendees
  FROM event_attendees ea
  WHERE ea.event_id = p_event_id
    AND ea.role != 'resource'
    AND ea.email != v_event.organizer_email;

  IF v_attendees IS NULL OR jsonb_array_length(v_attendees) = 0 THEN
    RETURN jsonb_build_object('type', 'noRecipients', 'description', 'No external attendees to invite');
  END IF;

  v_ical_uid := v_event.uid;

  v_result := jsonb_build_object(
    'eventId', p_event_id::TEXT,
    'uid', v_ical_uid,
    'organizerEmail', v_event.organizer_email,
    'organizerName', v_event.organizer_name,
    'title', v_event.title,
    'description', v_event.description,
    'location', v_event.location,
    'start', v_event.start_at,
    'end', v_event.end_at,
    'allDay', v_event.all_day,
    'timezone', v_event.timezone,
    'status', v_event.status,
    'sequence', v_event.sequence,
    'rrule', v_event.rrule,
    'attendees', v_attendees,
    'meetingUrl', v_event.meeting_url
  );

  RETURN v_result;
END;
$$ LANGUAGE plpgsql;

-- calendar_process_itip_reply: process an incoming iTIP REPLY.
-- Called by the gateway when an iMIP email with METHOD:REPLY is received.
DROP FUNCTION IF EXISTS calendar_process_itip_reply(text,text,text,text,integer,bigint);
CREATE OR REPLACE FUNCTION calendar_process_itip_reply(
  p_uid             TEXT,
  p_attendee_email  TEXT,
  p_attendee_name   TEXT,
  p_status          TEXT,
  p_sequence        INT DEFAULT 0,
  p_mailbox_id      BIGINT DEFAULT NULL,
  p_recurrence_id   TIMESTAMPTZ DEFAULT NULL
) RETURNS JSONB SET search_path = pg_catalog, public AS $$
DECLARE
  v_master            public.calendar_events%ROWTYPE;
  v_override_sequence integer;
  v_override_status   text;
  v_occ_end           timestamptz;
  v_attendee_id       bigint;
  v_event_id          BIGINT;
  v_calendar_id       BIGINT;
  v_account_id        BIGINT;
BEGIN
  IF p_mailbox_id IS NOT NULL THEN
    PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
    -- p_mailbox_id (when a JMAP caller ever supplies it) is a mailbox id, so scope by
    -- mb.id, consistent with the c.mailbox_id = p_mailbox_id filter used just below.
    PERFORM 1 FROM public.calendar_events ce
    JOIN public.calendars c ON c.id = ce.calendar_id
    JOIN public.mailboxes mb ON mb.id = c.mailbox_id
    WHERE ce.uid = p_uid AND mb.id = p_mailbox_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Event not found' USING ERRCODE = 'BZ001';
    END IF;
  END IF;

  SELECT ce.id, c.id, c.mailbox_id INTO v_event_id, v_calendar_id, v_account_id
  FROM public.calendars c
  JOIN public.calendar_events ce ON ce.calendar_id = c.id
  WHERE ce.uid = p_uid
    AND ce.recurrence_override IS NULL
    AND (ce.is_meeting OR EXISTS (
      SELECT 1 FROM public.event_attendees ea WHERE ea.event_id = ce.id
        AND lower(ea.email) = lower(p_attendee_email)))
    AND (p_mailbox_id IS NULL OR c.mailbox_id = p_mailbox_id)
  ORDER BY
    CASE
      WHEN p_mailbox_id IS NULL AND EXISTS (
        SELECT 1 FROM resolve_identity(p_attendee_email) ri
        WHERE ri.primary_mailbox = c.mailbox_id
      ) THEN 0
      ELSE 1
    END,
    ce.id ASC
  LIMIT 1;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'No matching event for UID');
  END IF;

  PERFORM 1 FROM public.mailboxes WHERE id = v_account_id FOR KEY SHARE;
  PERFORM 1 FROM public.calendars WHERE id = v_calendar_id AND mailbox_id = v_account_id FOR SHARE;

  IF FOUND THEN
    SELECT * INTO v_master FROM public.calendar_events
    WHERE id = v_event_id AND calendar_id = v_calendar_id AND uid = p_uid
      AND recurrence_override IS NULL
    FOR NO KEY UPDATE;
  END IF;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'No matching event for UID');
  END IF;

  -- For legacy unscoped callers, verify the attendee email
  -- belongs to a local user whose primary mailbox owns this calendar event.
  -- Address-aware (ADR-004): resolve the attendee by ANY of their addresses
  -- (primary ∪ alias ∪ UPN) through the one seam, so an attendee who replied from
  -- an alias or whose UPN differs from their SMTP address is still authorized —
  -- the bug class that previously refused a legitimate REPLY as "not authorized".
  IF p_mailbox_id IS NULL THEN
    IF NOT EXISTS (
      SELECT 1 FROM resolve_identity(p_attendee_email) ri
      WHERE ri.primary_mailbox = v_account_id
    ) THEN
      RETURN jsonb_build_object('type', 'forbidden',
        'description', 'Attendee is not authorized to modify this event');
    END IF;
  END IF;

  IF p_recurrence_id IS NOT NULL THEN
    -- Both edits and cancellations add EXDATE. A surviving exact override
    -- takes precedence. Never apply an occurrence reply to the entire series.
    SELECT id, sequence, status INTO v_event_id, v_override_sequence, v_override_status
      FROM public.calendar_events
     WHERE calendar_id = v_calendar_id AND uid = p_uid
       AND recurrence_override = p_recurrence_id
     FOR NO KEY UPDATE;
    IF v_master.status = 'cancelled' OR v_override_status = 'cancelled'
       OR (v_event_id IS NULL AND p_recurrence_id = ANY(v_master.exdate)) THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'cancelled_occurrence');
    END IF;
  END IF;
  IF coalesce(p_sequence, 0) < coalesce(v_override_sequence, v_master.sequence) THEN
    RETURN jsonb_build_object('ignored', true, 'reason', 'stale_sequence');
  END IF;

  IF p_status IS NULL OR p_status NOT IN ('accepted', 'tentative', 'declined') THEN
    -- Preserve the existing no-op response for an already stored event.
    IF v_event_id IS NOT NULL THEN
      RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'processed', TRUE);
    END IF;
    RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_occurrence');
  END IF;

  IF p_recurrence_id IS NOT NULL AND v_event_id IS NULL THEN
    -- The locked master serializes first replies with edits and cancellations.
    -- Verify the responder and the exact scheduled instant before detaching it.
    SELECT id INTO v_attendee_id FROM public.event_attendees
     WHERE event_id = v_master.id AND lower(email) = lower(p_attendee_email)
     FOR SHARE;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_attendee');
    END IF;

    IF v_master.component_type <> 'VEVENT' OR NOT isfinite(p_recurrence_id)
       OR (nullif(btrim(v_master.rrule), '') IS NULL AND coalesce(cardinality(v_master.rdate), 0) = 0) THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_occurrence');
    END IF;
    BEGIN
      SELECT occ_end INTO v_occ_end
        FROM public.expand_recurrence_tz(v_master.start_at, v_master.end_at, v_master.rrule,
          p_recurrence_id, p_recurrence_id + interval '1 second', v_master.timezone,
          v_master.rdate, v_master.exdate)
       WHERE occ_start = p_recurrence_id;
    EXCEPTION WHEN data_exception THEN
      -- Invalid stored timing or an instant beyond the expansion bound.
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_occurrence');
    END;
    IF v_occ_end IS NULL THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_occurrence');
    END IF;

    -- A REPLY changes tracking only. Keep the organizer's revision and
    -- replace the generated slot with a single instance at the same time.
    UPDATE public.calendar_events SET
      exdate = array_append(exdate, p_recurrence_id),
      jmap_state = jmap_state + 1, updated_at = now(), etag = generate_etag()
    WHERE id = v_master.id AND calendar_id = v_calendar_id;

    INSERT INTO public.calendar_events (
      calendar_id, uid, component_type, title, description, location, url,
      start_at, end_at, all_day, timezone, status, transp, priority,
      is_meeting, meeting_url, organizer_email, organizer_name, color, classification, valarm,
      recurrence_override, parent_event_uid, etag, jmap_state, sequence
    ) VALUES (
      v_calendar_id, v_master.uid, v_master.component_type, v_master.title,
      v_master.description, v_master.location, v_master.url,
      p_recurrence_id, v_occ_end, v_master.all_day, v_master.timezone,
      v_master.status, v_master.transp, v_master.priority,
      v_master.is_meeting, v_master.meeting_url, v_master.organizer_email, v_master.organizer_name,
      v_master.color, v_master.classification, v_master.valarm,
      p_recurrence_id, v_master.uid, generate_etag(), 1, v_master.sequence
    ) RETURNING id INTO v_event_id;

    INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
    SELECT v_event_id, ea.email,
           CASE WHEN ea.id = v_attendee_id THEN coalesce(p_attendee_name, ea.name) ELSE ea.name END,
           ea.role, CASE WHEN ea.id = v_attendee_id THEN p_status ELSE ea.status END, ea.rsvp
      FROM public.event_attendees ea WHERE ea.event_id = v_master.id;
  ELSE
    UPDATE public.event_attendees SET
      status = p_status,
      name = COALESCE(p_attendee_name, name)
    WHERE event_id = v_event_id AND lower(email) = lower(p_attendee_email);

    IF NOT FOUND THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_attendee');
    END IF;

    UPDATE public.calendar_events SET
      jmap_state = jmap_state + 1,
      updated_at = now(),
      etag = generate_etag()
    WHERE id = v_event_id AND calendar_id = v_calendar_id;
  END IF;

  PERFORM app_notify(
    'calendar:' || v_account_id,
    json_build_object(
      'event', 'itip_reply',
      'event_id', v_event_id,
      'attendee', p_attendee_email,
      'status', p_status
    )::text
  );

  RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'processed', TRUE);
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION calendar_process_itip_reply(text,text,text,text,integer,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION calendar_process_itip_reply(text,text,text,text,integer,bigint,timestamptz)
  TO setjoin_app, setjoin_worker;

-- calendar_process_itip_cancel: process an incoming iTIP CANCEL.
-- Drop the pre-organizer-scope 2-arg signature AND the pre-tenant-binding 3-arg
-- signature so no unscoped overload survives an incremental reload (a survivor
-- would let a 3-arg call reach the UNRESTRICTED sweep instead of failing).
DROP FUNCTION IF EXISTS calendar_process_itip_cancel(TEXT, BIGINT);
DROP FUNCTION IF EXISTS calendar_process_itip_cancel(TEXT, BIGINT, TEXT);
--
-- p_organizer_email (iMIP/SMTP path only): the verified organizer of the cancelled
-- meeting (SMTP verifies the organizer or authorized SENT-BY before calling). It
-- BOUNDS the blast radius: only copies whose organizer_email matches are cancelled,
-- so a cross-tenant UID collision (RFC-5545 UIDs are *meant* to be globally unique,
-- but nothing enforces it across tenants) cannot let one org's CANCEL nuke an
-- unrelated event that happens to share the UID. Required on the iMIP path.
--
-- p_signer_domain (iMIP/SMTP path only, round 4 tenant binding — Astra HOLD,
-- D-MAILSERVER-INTERNAL-CALDAV-004): the DNS domain of the transport evidence that
-- authenticated the sender (the transport derives it from the verified DKIM
-- alignment / S/MIME signer email / SPF'd envelope). organizer_email matching alone
-- still sweeps EVERY tenant whose copies share the uid+organizer, so trust earned
-- under one tenant's S/MIME anchor pool could cancel another tenant's copies. The
-- sweep below therefore joins through the calendar owner mailbox and cancels only
-- copies whose owner domain == p_signer_domain. Required on the iMIP path (BZ002).
DROP FUNCTION IF EXISTS public.calendar_process_itip_cancel(text,bigint,text,text);
CREATE OR REPLACE FUNCTION calendar_process_itip_cancel(
  p_uid             TEXT,
  p_mailbox_id      BIGINT DEFAULT NULL,
  p_organizer_email TEXT DEFAULT NULL,
  p_signer_domain   TEXT DEFAULT NULL,
  p_sequence        integer DEFAULT 0
) RETURNS JSONB AS $$
DECLARE
  v_event_id     BIGINT;
  v_calendar_id  BIGINT;
  v_account_id   BIGINT;
  v_mailbox_ids  BIGINT[];
  v_calendar_ids BIGINT[];
  v_event_ids    BIGINT[];
  v_rec          RECORD;
  v_count        INT := 0;
BEGIN
  IF p_mailbox_id IS NOT NULL THEN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

    -- JMAP caller: p_mailbox_id is a mailbox id; cancel ONLY the caller's own copy.
    SELECT ce.id, ce.calendar_id, c.mailbox_id INTO v_event_id, v_calendar_id, v_account_id
    FROM calendar_events ce
    JOIN calendars c ON c.id = ce.calendar_id
    WHERE ce.uid = p_uid AND c.mailbox_id = p_mailbox_id
    LIMIT 1;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Event not found' USING ERRCODE = 'BZ001';
    END IF;

    PERFORM 1 FROM calendars WHERE id = v_calendar_id AND mailbox_id = p_mailbox_id FOR SHARE;
    IF FOUND THEN
      PERFORM 1 FROM calendar_events WHERE id = v_event_id AND calendar_id = v_calendar_id FOR NO KEY UPDATE;
    END IF;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Event not found' USING ERRCODE = 'BZ001';
    END IF;

    UPDATE calendar_events SET
      status = 'cancelled', jmap_state = jmap_state + 1, updated_at = now(), etag = generate_etag()
    WHERE id = v_event_id AND calendar_id = v_calendar_id;

    PERFORM app_notify('calendar:' || v_account_id,
      json_build_object('event', 'itip_cancel', 'event_id', v_event_id)::text);

    RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'cancelled', TRUE);
  END IF;

  -- iMIP (SMTP) path: the organizer cancelled the meeting (organizer authority is
  -- verified by the transport and worker before this is invoked). EVERY local copy of this UID
  -- that shares the SAME organizer_email — the organizer's and each attendee's —
  -- belongs to the cancelled meeting. Cancel them ALL and push per mailbox. The old
  -- `LIMIT 1` without ORDER BY cancelled an arbitrary storage-order copy, leaving the
  -- others active (e.g. cancelled for the organizer but not the invitees).
  --
  -- Scope by organizer_email: a UID is only globally unique by RFC convention, not by
  -- DB constraint across tenants, so an unrelated event in another org that collides
  -- on UID must NOT be cancelled. Legitimate attendee copies all carry the meeting's
  -- organizer_email, so the real blast radius is unchanged; a colliding event with a
  -- different organizer is left untouched. The organizer is mandatory here.
  --
  -- Round 4 additionally bounds the sweep by the SIGNER's tenant domain: only copies
  -- whose calendar owner mailbox belongs to p_signer_domain are cancellable, so a
  -- signer trusted via one tenant's evidence (S/MIME anchors / DKIM key / SPF) can
  -- never cancel another tenant's copies, whatever uid+organizer pair they carry.
  IF p_organizer_email IS NULL THEN
    RAISE EXCEPTION 'iMIP CANCEL requires the verified organizer email'
      USING ERRCODE = 'BZ002',
            HINT = jsonb_build_object('type', 'invalidArguments', 'uid', p_uid)::TEXT;
  END IF;

  -- Tenant binding (round 4): the signer's trust domain bounds the sweep.
  -- Without it, evidence authenticated under one tenant's trust pool (its
  -- S/MIME anchors, its DKIM key) authorizes cancelling copies owned by every
  -- other tenant that happens to share the uid+organizer pair.
  IF p_signer_domain IS NULL THEN
    RAISE EXCEPTION 'iMIP CANCEL requires the authenticated signer domain'
      USING ERRCODE = 'BZ002',
            HINT = jsonb_build_object('type', 'invalidArguments', 'uid', p_uid)::TEXT;
  END IF;

  IF p_sequence IS NULL OR p_sequence NOT BETWEEN 0 AND 2147483646 THEN
    RETURN jsonb_build_object('ignored', true, 'reason', 'invalid_sequence');
  END IF;
  SELECT array_agg(DISTINCT c.mailbox_id ORDER BY c.mailbox_id),
         array_agg(DISTINCT c.id ORDER BY c.id),
         array_agg(ce.id ORDER BY ce.id)
    INTO v_mailbox_ids, v_calendar_ids, v_event_ids
  FROM calendar_events ce
  JOIN calendars c ON c.id = ce.calendar_id
  JOIN mailboxes mb ON mb.id = c.mailbox_id
  JOIN domains d ON d.id = mb.domain_id
  WHERE ce.uid = p_uid
    AND lower(ce.organizer_email) = lower(p_organizer_email)
    AND lower(d.name) = lower(p_signer_domain)
    AND ce.status <> 'cancelled';

  IF v_event_ids IS NULL THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'No matching event for UID');
  END IF;

  -- No source event lock precedes the sweep. Acquire each set once in
  -- ascending order and take write locks directly for the affected events.
  PERFORM 1 FROM public.mailboxes WHERE id = ANY(v_mailbox_ids) ORDER BY id FOR KEY SHARE;
  PERFORM 1 FROM public.calendars WHERE id = ANY(v_calendar_ids) AND mailbox_id = ANY(v_mailbox_ids)
    ORDER BY id FOR NO KEY UPDATE;
  PERFORM 1 FROM public.calendar_events WHERE id = ANY(v_event_ids) AND calendar_id = ANY(v_calendar_ids)
    ORDER BY id FOR NO KEY UPDATE;

  FOR v_rec IN
    UPDATE calendar_events ce SET
      status = 'cancelled', sequence = p_sequence, jmap_state = ce.jmap_state + 1, updated_at = now(), etag = generate_etag()
    FROM calendars c
    JOIN mailboxes mb ON mb.id = c.mailbox_id
    JOIN domains d ON d.id = mb.domain_id
    WHERE c.id = ce.calendar_id
      AND ce.id = ANY(v_event_ids)
      AND c.id = ANY(v_calendar_ids) AND c.mailbox_id = ANY(v_mailbox_ids)
      AND ce.uid = p_uid
      AND lower(ce.organizer_email) = lower(p_organizer_email)
      AND lower(d.name) = lower(p_signer_domain)
      AND ce.status <> 'cancelled'
      AND ce.sequence <= p_sequence
      AND NOT EXISTS (
        SELECT 1 FROM public.calendar_events sibling
         WHERE sibling.calendar_id = ce.calendar_id AND sibling.uid = ce.uid
           AND sibling.status <> 'cancelled' AND sibling.sequence > p_sequence
      )
    RETURNING ce.id AS event_id, c.mailbox_id AS mailbox_id
  LOOP
    v_count := v_count + 1;
    v_event_id := v_rec.event_id;
    PERFORM app_notify('calendar:' || v_rec.mailbox_id,
      json_build_object('event', 'itip_cancel', 'event_id', v_rec.event_id)::text);
  END LOOP;

  IF v_count = 0 THEN
    RETURN jsonb_build_object('ignored', true, 'reason', 'stale_sequence');
  END IF;

  RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'cancelled', TRUE, 'count', v_count);
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.calendar_process_itip_cancel(text,bigint,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_process_itip_cancel(text,bigint,text,text,integer) TO setjoin_app, setjoin_worker;

-- jmap_calendar_event_send_update: re-issue an iTIP REQUEST for an existing meeting.
-- Bumps SEQUENCE (so attendees' clients treat it as an update, not a duplicate), bumps
-- the event jmap_state, and returns the calendar_send_invite payload for the Go gateway
-- to enqueue as an iMIP REQUEST. Ownership (R1/R3): the event must belong to
-- p_mailbox_id (= the calendar's mailbox_id), else BZ001. Non-meetings return notMeeting
-- without any mutation.
CREATE OR REPLACE FUNCTION jmap_calendar_event_send_update(
  p_mailbox_id BIGINT,
  p_event_id   BIGINT
) RETURNS JSONB AS $$
DECLARE
  v_calendar_id BIGINT;
  v_event       RECORD;
  v_payload     JSONB;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  -- notify_calendar_state writes the calendar, so acquire its write lock first.
  SELECT c.id INTO v_calendar_id
  FROM calendars c
  JOIN calendar_events ce ON ce.calendar_id = c.id
  WHERE ce.id = p_event_id AND c.mailbox_id = p_mailbox_id
  FOR NO KEY UPDATE OF c;

  IF FOUND THEN
    SELECT * INTO v_event FROM calendar_events
    WHERE id = p_event_id AND calendar_id = v_calendar_id
    FOR NO KEY UPDATE;
  END IF;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Event not found in this account'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","event_id":"' || p_event_id || '"}';
  END IF;

  IF NOT v_event.is_meeting THEN
    RETURN jsonb_build_object('type', 'notMeeting',
      'description', 'Event is not a meeting');
  END IF;

  UPDATE calendar_events SET
    sequence   = sequence + 1,
    jmap_state = jmap_state + 1,
    updated_at = now(),
    etag       = generate_etag()
  WHERE id = p_event_id AND calendar_id = v_event.calendar_id;

  -- The locked calendar belongs to p_mailbox_id.
  PERFORM notify_calendar_state(p_mailbox_id, p_event_id, v_calendar_id, 'event_updated');

  -- calendar_send_invite builds the iTIP REQUEST payload (with the now-bumped sequence,
  -- attendees, organizer). It returns notMeeting / noRecipients shapes too; pass through.
  v_payload := calendar_send_invite(p_event_id, v_event.organizer_email, p_mailbox_id);

  RETURN v_payload;
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_event_counter: an INVITEE proposes new times to the organizer (outbound
-- iTIP COUNTER — RFC 5546 §3.2.7). The reply-direction twin of calendar_send_invite: it
-- returns a payload the gateway serializes as a COUNTER iMIP (attendee→organizer), but is
-- NON-MUTATING — a counter is only a proposal, so the invitee's own copy (sequence /
-- jmap_state / etag / attendee status) is NOT touched. It changes only if the organizer
-- later accepts the counter (that inbound path is deferred — ProcessITIP default-warns on
-- COUNTER today).
--
-- Ownership (R1/R3): the event must be a copy on THIS mailbox's calendar (the invitee's own
-- copy), else BZ001 — same code + shape as jmap_calendar_event_send_update. Gate: only an
-- actual attendee of the event may counter (else BZ002 forbidden). start/end are the PROPOSED
-- times; they ride the payload untouched and become the wire DTSTART/DTEND. Attendee display
-- name comes from the STORED event_attendees row (not trusted from the client) unless the
-- gateway supplies one.
CREATE OR REPLACE FUNCTION jmap_calendar_event_counter(
  p_mailbox_id     BIGINT,
  p_event_id       BIGINT,
  p_start          TIMESTAMPTZ,
  p_end            TIMESTAMPTZ,
  p_attendee_email TEXT,
  p_attendee_name  TEXT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_event    RECORD;
  v_att_name TEXT;
BEGIN
  SELECT ce.*, c.mailbox_id AS cal_mailbox_id INTO v_event
  FROM calendar_events ce
  JOIN calendars c ON c.id = ce.calendar_id
  WHERE ce.id = p_event_id AND c.mailbox_id = p_mailbox_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Event not found in this account'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","event_id":"' || p_event_id || '"}';
  END IF;

  -- Gate: the caller must be an actual attendee of this event to counter-propose. Also
  -- pull the stored display name so the wire ATTENDEE line has a name without trusting a
  -- client field.
  SELECT ea.name INTO v_att_name
  FROM event_attendees ea
  WHERE ea.event_id = p_event_id AND ea.email = p_attendee_email;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Not an attendee of this event' USING ERRCODE = 'BZ002';
  END IF;

  -- NON-MUTATING: no sequence / jmap_state / etag bump. The proposal lives only in the
  -- outbound COUNTER; the invitee's stored copy stays as-is until the organizer accepts.
  RETURN jsonb_build_object(
    'uid',            v_event.uid,
    'title',          v_event.title,
    'description',    v_event.description,
    'location',       v_event.location,
    'allDay',         v_event.all_day,
    'timezone',       v_event.timezone,
    'sequence',       v_event.sequence,
    'organizerEmail', v_event.organizer_email,
    'organizerName',  v_event.organizer_name,
    'attendeeEmail',  p_attendee_email,
    'attendeeName',   COALESCE(NULLIF(p_attendee_name, ''), v_att_name, ''),
    'start',          p_start,
    'end',            p_end
  );
END;
$$ LANGUAGE plpgsql;

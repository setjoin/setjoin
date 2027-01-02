-- calendar_recurrence.sql — occurrence/following/series edit of a recurring event.

-- jmap_calendar_event_set_occurrence: edit OR delete one occurrence, this-and-following,
-- or the whole series of a recurring (master) event, using the existing exception model
-- (recurrence_override + exdate on the master). Atomic; bumps the calendar jmap_state
-- and pushes on calendar:{mailbox_id}.
--
--   p_scope = 'this'      → upsert (ON CONFLICT against the pre-existing
--                           calendar_events_calendar_id_uid_recurrence_key unique
--                           constraint) an override event for p_recurrence_id, append
--                           the occurrence to the master exdate. Master unchanged
--                           otherwise. p_patch = {"excluded":true} deletes the
--                           occurrence instead: exdate still gains the slot, but no
--                           override row is created/kept.
--   p_scope = 'following' → UNTIL-split the master at (p_recurrence_id - 1s) and create a
--                           new master carrying the patch and the original UNTIL
--                           or remaining COUNT, including the split occurrence.
--                           {"excluded":true} truncates the master's rrule the same way
--                           but creates no tail master, and drops any detached
--                           occurrences/exdates at or after the cut (they no longer
--                           belong to any recurrence).
--   p_scope = 'series'    → revise the master in place and return one REQUEST
--                           with its RRULE for invitees. {"excluded":true} destroys
--                           the whole series (master + all override siblings) and
--                           returns an organizer CANCEL without RECURRENCE-ID
--                           when there are attendees to notify.
--
-- Shared edits require a live explicit grant on this calendar and a verified
-- primary actor. Only inbound workers can supply organizer sequence numbers.
DROP FUNCTION IF EXISTS public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb);
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_occurrence(
  p_mailbox_id     BIGINT,
  p_master_id      BIGINT,
  p_recurrence_id  TIMESTAMPTZ,
  p_scope          TEXT,
  p_patch          JSONB DEFAULT '{}'::JSONB,
  p_actor_user_id  BIGINT DEFAULT NULL,
  p_explicit_sequence INT DEFAULT NULL,
  p_suppress_invite BOOLEAN DEFAULT FALSE
) RETURNS JSONB SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_master      public.calendar_events%ROWTYPE;
  v_override    public.calendar_events%ROWTYPE;
  v_before      public.calendar_events%ROWTYPE;
  v_next        public.calendar_events%ROWTYPE;
  v_owner_mbox  bigint;
  v_actor       bigint := nullif(current_setting('app.current_user_id', true), '')::bigint;
  v_sent_by     text;
  v_delegation  jsonb;
  v_organizer   text;
  v_created_at  timestamptz;
  v_meeting     boolean;
  v_actor_mbox  bigint;
  v_grants      uuid[];
  v_grant       uuid;
  v_next_seq    integer;
  v_cancelled   boolean;
  v_cancel_seq  integer;
  v_calendar_id BIGINT;
  v_new_id      BIGINT;
  v_new_rrule   TEXT;
  v_tail_rrule  TEXT;
  v_remaining   INTEGER;
  v_new_state   BIGINT;
  v_excluded    BOOLEAN;
  v_event_name  TEXT := 'event_updated';
  v_new_uid     TEXT;
  v_attendees   JSONB;
  v_invite_payload JSONB;
  v_rrule_err   TEXT;
BEGIN
  IF p_mailbox_id IS NULL OR p_scope IS NULL OR p_recurrence_id IS NULL OR p_scope NOT IN ('this', 'following', 'series') THEN
    RETURN jsonb_build_object('type', 'invalidArguments',
      'description', 'scope must be this, following, or series');
  END IF;

  IF NOT public.rls_caller_is_privileged() AND
     (public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE
      OR p_explicit_sequence IS NOT NULL OR p_suppress_invite IS DISTINCT FROM false
      OR (p_actor_user_id IS NOT NULL AND p_actor_user_id IS DISTINCT FROM v_actor)) THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  IF p_explicit_sequence IS NOT NULL AND
     (p_explicit_sequence NOT BETWEEN 0 AND 2147483646 OR p_suppress_invite IS NOT TRUE
      OR p_scope <> 'this') THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid occurrence sequence');
  END IF;
  v_actor := coalesce(p_actor_user_id, v_actor);
  SELECT c.id, c.mailbox_id, ce.organizer_email, ce.created_at, ce.is_meeting
    INTO v_calendar_id, v_owner_mbox, v_organizer, v_created_at, v_meeting
    FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id
   WHERE ce.id = p_master_id AND ce.recurrence_override IS NULL
     AND (c.mailbox_id = p_mailbox_id OR (p_scope = 'this' AND ce.classification = 'PUBLIC'
       AND EXISTS (SELECT 1 FROM public.calendar_acls a WHERE a.calendar_id = c.id
                    AND a.user_id = v_actor AND a.permission IN ('write','admin'))));

  -- A delegated series can live on the actor's calendar. Include its
  -- organizer in the mailbox and grant lock pass before touching the series.
  IF p_scope = 'series' AND v_actor IS NOT NULL AND NOT p_suppress_invite AND v_meeting
     AND v_organizer IS NOT NULL THEN
    SELECT g.actor_mailbox_id, g.grant_instances INTO STRICT v_actor_mbox, v_grants
      FROM public.calendar_lock_delegate_grants(p_mailbox_id, v_actor, ARRAY[v_organizer]) g;
  ELSE
    PERFORM 1 FROM public.mailboxes WHERE id IN (p_mailbox_id, v_owner_mbox) ORDER BY id FOR KEY SHARE;
  END IF;
  PERFORM 1 FROM public.calendars WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox
   ORDER BY id FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Recurring master event not found in this account'
      USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
  END IF;
  v_excluded := COALESCE((p_patch->>'excluded')::BOOLEAN, FALSE);
  IF v_owner_mbox <> p_mailbox_id THEN
    SELECT m.email INTO v_sent_by
      FROM public.mailboxes m JOIN public.calendar_acls a ON a.user_id = m.user_id
     WHERE m.id = p_mailbox_id AND m.is_primary AND m.enabled AND m.user_id = v_actor
       AND a.calendar_id = v_calendar_id AND a.permission IN ('write','admin')
     FOR SHARE OF a;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
  ELSIF v_grants IS NOT NULL AND NOT v_excluded
     AND NOT EXISTS (SELECT 1 FROM public.mailboxes m WHERE m.id = v_owner_mbox
                      AND m.user_id = v_actor AND lower(m.email) = lower(v_organizer)) THEN
    -- A delegated master and an attendee copy can both be on the actor's
    -- calendar. Only the creation record identifies the original grant.
    SELECT l.details INTO v_delegation FROM public.mailbox_audit_log l
     WHERE l.mailbox_id = v_owner_mbox AND l.actor_user_id = v_actor
       AND l.occurred_at >= v_created_at AND l.action = 'calendar_delegated_create'
       AND l.details @> jsonb_build_object('calendarId', v_calendar_id, 'eventId', p_master_id,
                                          'organizerEmail', v_organizer)
     ORDER BY l.occurred_at DESC, l.id DESC LIMIT 1;
    IF FOUND THEN
      SELECT d.sent_by, d.grant_instance INTO v_sent_by, v_grant
        FROM public.calendar_delegate_invitation(v_owner_mbox, v_calendar_id, v_actor,
          v_organizer, v_delegation->>'mode', v_actor_mbox, v_grants) d
       WHERE d.grant_instance::text = v_delegation->>'grantInstance';
    END IF;
  END IF;

  SELECT ce.* INTO v_master
  FROM public.calendar_events ce
  WHERE ce.id = p_master_id
    AND ce.calendar_id = v_calendar_id
    AND ce.recurrence_override IS NULL
    AND (p_scope <> 'series' OR (ce.created_at = v_created_at AND ce.is_meeting = v_meeting
         AND ce.organizer_email IS NOT DISTINCT FROM v_organizer))
    AND (v_owner_mbox = p_mailbox_id OR ce.classification = 'PUBLIC')
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Recurring master event not found in this account'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","master_id":"' || p_master_id || '"}';
  END IF;

  PERFORM 1 FROM public.calendar_events
  WHERE calendar_id = v_calendar_id
    AND uid = v_master.uid
    AND id <> p_master_id
  ORDER BY id FOR UPDATE;

  IF NOT public.calendar_valid_timezone(v_master.timezone)
     OR NOT public.calendar_valid_timezone(p_patch->>'timeZone') THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone');
  END IF;
  IF p_patch->>'timeZone' = '' THEN
    p_patch := p_patch || '{"timeZone":"UTC"}'::jsonb;
  END IF;

  -- BZ123: reject a recurrence id that is not a real occurrence of this series —
  -- a typo or a timezone-shifted instant from the client would otherwise silently
  -- create/exclude a phantom slot. Valid when it's an RDATE, an EXDATE already
  -- recorded, an existing detached override, or a real expand_recurrence slot.
  IF NOT (
    p_recurrence_id = ANY(coalesce(v_master.rdate, '{}'))
    OR p_recurrence_id = ANY(coalesce(v_master.exdate, '{}'))
    OR EXISTS (SELECT 1 FROM public.calendar_events WHERE calendar_id = v_calendar_id
               AND uid = v_master.uid AND recurrence_override = p_recurrence_id)
    OR (v_master.rrule IS NOT NULL AND EXISTS (
      SELECT 1 FROM public.expand_recurrence_tz(v_master.start_at, v_master.end_at, v_master.rrule,
        p_recurrence_id, p_recurrence_id + interval '1 second', v_master.timezone)
       WHERE occ_start = p_recurrence_id))
  ) THEN
    RAISE EXCEPTION 'recurrenceId % is not an occurrence of event %', p_recurrence_id, p_master_id
      USING ERRCODE = 'BZ123',
            HINT = '{"type":"invalidArguments"}';
  END IF;

  IF p_scope = 'this' THEN
    SELECT * INTO v_override FROM public.calendar_events
     WHERE calendar_id = v_calendar_id AND uid = v_master.uid AND recurrence_override = p_recurrence_id;
    IF v_sent_by IS NOT NULL AND v_override.classification <> 'PUBLIC' THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
    v_cancelled := v_override.id IS NULL AND p_recurrence_id = ANY(coalesce(v_master.exdate, '{}'));
    -- A cancellation belongs to this instant, never to the series. The
    -- master lock protects both the EXDATE and the matching audit entry.
    IF v_cancelled THEN
      SELECT max((a.details->>'sequence')::integer) INTO v_cancel_seq
        FROM public.mailbox_audit_log a
       WHERE a.mailbox_id = v_owner_mbox AND a.action = 'calendar_occurrence_cancelled'
         AND a.details @> jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id,
                                             'originalEpoch', extract(epoch FROM p_recurrence_id));
      -- Imported EXDATE or expired evidence cannot authorize resurrection.
      IF p_explicit_sequence IS NOT NULL AND v_cancel_seq IS NULL AND NOT v_excluded THEN
        RETURN jsonb_build_object('ignored', true, 'reason', 'cancelled_occurrence');
      END IF;
    END IF;
    v_next_seq := greatest(v_master.sequence, v_override.sequence, v_cancel_seq);
    IF p_explicit_sequence IS NOT NULL AND
       (p_explicit_sequence < v_next_seq OR (NOT v_excluded AND
        (p_explicit_sequence <= v_override.sequence OR p_explicit_sequence <= v_cancel_seq))) THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'stale_sequence');
    END IF;

    IF v_override.id IS NULL THEN
      v_before := v_master;
      v_before.start_at := p_recurrence_id;
      v_before.end_at := p_recurrence_id + (v_master.end_at - v_master.start_at);
    ELSE
      v_before := v_override;
    END IF;
    v_next := v_before;
    IF NOT v_excluded THEN
      v_next.title := coalesce(p_patch->>'title', v_before.title);
      v_next.description := coalesce(p_patch->>'description', v_before.description);
      v_next.location := coalesce(p_patch->>'location', v_before.location);
      v_next.start_at := coalesce((p_patch->>'start')::timestamptz, v_before.start_at);
      v_next.end_at := coalesce((p_patch->>'end')::timestamptz, v_before.end_at);
      v_next.all_day := coalesce((p_patch->>'isAllDay')::boolean, v_before.all_day);
      v_next.timezone := coalesce(p_patch->>'timeZone', v_before.timezone);
      v_next.status := coalesce(p_patch->>'status', v_before.status);
      -- A new move inherits the master. Later patches keep the stored
      -- value unless the client explicitly changes this occurrence.
      v_next.transp := CASE p_patch->>'freeBusyStatus'
        WHEN 'free' THEN 'TRANSPARENT'
        WHEN 'busy' THEN 'OPAQUE'
        ELSE v_before.transp
      END;
      v_next.color := coalesce(p_patch->>'color', v_before.color);
      IF p_patch ? 'privacy' THEN
        v_next.classification := CASE p_patch->>'privacy'
          WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END;
      END IF;
      IF p_patch ? 'valarm' THEN v_next.valarm := p_patch->'valarm'; END IF;
    END IF;
    IF v_sent_by IS NOT NULL AND (v_next.classification <> 'PUBLIC'
        OR upper(p_patch->>'classification') IN ('PRIVATE','CONFIDENTIAL')) THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
    IF v_next.timezone = '' THEN v_next.timezone := 'UTC'; END IF;
    IF NOT public.calendar_valid_timezone(v_next.timezone)
       OR (v_next.end_at > v_next.start_at) IS NOT TRUE THEN
      RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid occurrence timing');
    END IF;
    -- Compare the complete prospective row before changing any metadata.
    IF (v_excluded AND v_cancelled AND (p_explicit_sequence IS NULL OR p_explicit_sequence <= v_cancel_seq))
       OR (NOT v_excluded AND NOT v_cancelled AND p_explicit_sequence IS NULL
           AND v_before IS NOT DISTINCT FROM v_next) THEN
      RETURN jsonb_build_object('ok', true, 'scope', p_scope, 'eventId', v_before.id::text,
        'newState', (SELECT jmap_state::text FROM public.calendars
                      WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox), 'invitePayload', NULL);
    END IF;

    IF p_explicit_sequence IS NULL AND v_next_seq >= 2147483647 THEN
      RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Sequence exhausted');
    END IF;
    v_next_seq := coalesce(p_explicit_sequence, v_next_seq + 1);
    UPDATE public.calendar_events
    SET exdate = (
          SELECT array_agg(DISTINCT d)
          FROM unnest(COALESCE(exdate, ARRAY[]::TIMESTAMPTZ[]) || ARRAY[p_recurrence_id]) AS d
        ),
        updated_at = now(),
        etag = public.generate_etag()
    WHERE id = p_master_id AND calendar_id = v_calendar_id;

    IF v_excluded THEN
      -- Delete: remove the override row too if this occurrence was already
      -- detached by a prior edit (re-delete of a detached occurrence).
      DELETE FROM public.calendar_events
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override = p_recurrence_id;
      INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
      VALUES (v_owner_mbox, v_actor, 'calendar_occurrence_cancelled', jsonb_build_object(
        'calendarId', v_calendar_id, 'masterId', p_master_id,
        'originalEpoch', extract(epoch FROM p_recurrence_id), 'sequence', v_next_seq));
      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      -- Upsert the override event: a copy of the master at the occurrence instant,
      -- sharing the master uid, with recurrence_override set and the patch applied.
      -- ON CONFLICT targets the pre-existing
      -- calendar_events_calendar_id_uid_recurrence_key unique constraint — a repeat
      -- edit of the same occurrence updates the row instead of raising a
      -- unique_violation (the crash this used to be).
      INSERT INTO public.calendar_events AS target (
        calendar_id, uid, component_type, title, description, location, url,
        start_at, end_at, all_day, timezone, status, transp,
        is_meeting, meeting_url, organizer_email, organizer_name,
        color, classification, valarm,
        recurrence_override, parent_event_uid, etag, jmap_state, sequence
      ) VALUES (
        v_calendar_id, v_master.uid, v_master.component_type,
        v_next.title, v_next.description, v_next.location, v_master.url,
        v_next.start_at, v_next.end_at, v_next.all_day, v_next.timezone, v_next.status,
        v_next.transp, v_master.is_meeting, v_master.meeting_url,
        v_master.organizer_email, v_master.organizer_name,
        v_next.color, v_next.classification, v_next.valarm,
        p_recurrence_id, v_master.uid, public.generate_etag(), 1, v_next_seq
      )
      ON CONFLICT (calendar_id, uid, recurrence_override) DO UPDATE SET
        title          = EXCLUDED.title,
        description    = EXCLUDED.description,
        location       = EXCLUDED.location,
        start_at       = EXCLUDED.start_at,
        end_at         = EXCLUDED.end_at,
        all_day        = EXCLUDED.all_day,
        timezone       = EXCLUDED.timezone,
        status         = EXCLUDED.status,
        transp         = EXCLUDED.transp,
        color          = EXCLUDED.color,
        classification = EXCLUDED.classification,
        valarm         = EXCLUDED.valarm,
        updated_at     = now(),
        etag           = public.generate_etag(),
        sequence       = EXCLUDED.sequence,
        jmap_state     = target.jmap_state + 1
      RETURNING id INTO v_new_id;

      -- Copy attendees onto the override row (once — ON CONFLICT DO NOTHING
      -- against event_attendees_event_email_uniq means a second 'this' edit of
      -- the same occurrence does not clobber an attendee's RSVP already recorded
      -- against the override).
      INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
      SELECT v_new_id, ea.email, ea.name, ea.role, ea.status, ea.rsvp
      FROM public.event_attendees ea WHERE ea.event_id = p_master_id
      ON CONFLICT DO NOTHING;
    END IF;

  ELSIF p_scope = 'following' THEN
    -- Only the head gets a new UNTIL. Match whole parts in any order, as
    -- expand_recurrence_tz accepts mixed case and an optional RRULE: prefix.
    v_tail_rrule := v_master.rrule;
    SELECT string_agg(btrim(part), ';' ORDER BY ord)
             FILTER (WHERE btrim(part) <> '' AND btrim(part) !~* '^(UNTIL|COUNT)='),
           max(substring(upper(btrim(part)) FROM '^COUNT=(.+)$')::integer)
      INTO v_new_rrule, v_remaining
      FROM unnest(string_to_array(regexp_replace(btrim(v_master.rrule), '^RRULE:', '', 'i'), ';'))
           WITH ORDINALITY AS parts(part, ord);

    IF NOT v_excluded AND v_remaining IS NOT NULL THEN
      -- COUNT applies to generated slots before EXDATE and independently of
      -- RDATE. The exclusive range end leaves the split slot in the tail.
      SELECT v_remaining - count(*) INTO v_remaining
        FROM public.expand_recurrence_tz(v_master.start_at, v_master.end_at, v_master.rrule,
          v_master.start_at, p_recurrence_id, v_master.timezone);
      IF v_remaining <= 0 THEN
        RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'No remaining recurrence slots');
      END IF;
      v_tail_rrule := v_new_rrule || ';COUNT=' || v_remaining;
    END IF;
    v_new_rrule := v_new_rrule || ';UNTIL=' ||
      to_char((p_recurrence_id - INTERVAL '1 second') AT TIME ZONE 'UTC', 'YYYYMMDD"T"HH24MISS"Z"');

    UPDATE public.calendar_events
    SET rrule = v_new_rrule,
        updated_at = now(),
        etag = public.generate_etag()
    WHERE id = p_master_id AND calendar_id = v_calendar_id;

    IF v_excluded THEN
      -- Delete-following: truncate the rrule (above) and drop everything at/after
      -- the cut — a detached occurrence or exdate past the cut no longer belongs
      -- to any recurrence, so there is nothing to re-parent onto (contrast the
      -- non-excluded split, which creates a tail master to carry them).
      DELETE FROM public.calendar_events
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override >= p_recurrence_id;

      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(exdate) d WHERE d < p_recurrence_id)
      WHERE id = p_master_id AND calendar_id = v_calendar_id;

      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      v_new_uid := gen_random_uuid()::TEXT;

      INSERT INTO public.calendar_events (
        calendar_id, uid, component_type, title, description, location, url,
        start_at, end_at, all_day, timezone, status, transp,
        is_meeting, meeting_url, organizer_email, organizer_name,
        rrule, recurrence_override, etag, jmap_state
      ) VALUES (
        v_calendar_id,
        v_new_uid,
        v_master.component_type,
        COALESCE(p_patch->>'title', v_master.title),
        COALESCE(p_patch->>'description', v_master.description),
        COALESCE(p_patch->>'location', v_master.location),
        v_master.url,
        COALESCE((p_patch->>'start')::TIMESTAMPTZ, p_recurrence_id),
        COALESCE((p_patch->>'end')::TIMESTAMPTZ,
                 p_recurrence_id + (v_master.end_at - v_master.start_at)),
        COALESCE((p_patch->>'isAllDay')::BOOL, v_master.all_day),
        COALESCE(p_patch->>'timeZone', v_master.timezone),
        COALESCE(p_patch->>'status', v_master.status),
        v_master.transp,
        v_master.is_meeting,
        v_master.meeting_url,
        v_master.organizer_email,
        v_master.organizer_name,
        v_tail_rrule,
        NULL,
        public.generate_etag(),
        1
      ) RETURNING id INTO v_new_id;

      -- Re-parent tail overrides (>= cut) onto the new master's series — they no
      -- longer belong to the old (now UNTIL-truncated) master's recurrence.
      UPDATE public.calendar_events
      SET uid = v_new_uid, parent_event_uid = v_new_uid, updated_at = now(), etag = public.generate_etag()
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override >= p_recurrence_id;

      -- Move tail exdates: trim on the old master, install on the new.
      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(exdate) d WHERE d < p_recurrence_id)
      WHERE id = p_master_id AND calendar_id = v_calendar_id;

      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(COALESCE(v_master.exdate, ARRAY[]::TIMESTAMPTZ[])) d
                    WHERE d >= p_recurrence_id)
      WHERE id = v_new_id AND calendar_id = v_calendar_id;
    END IF;

  ELSE  -- 'series'
    IF v_excluded THEN
      -- Keep the locked series until we have read its roster and revisions.
      v_next := v_master;
      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      IF p_patch ? 'recurrenceRule' THEN
        v_rrule_err := public.validate_rrule(p_patch->>'recurrenceRule');
        IF v_rrule_err IS NOT NULL THEN
          RETURN jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err);
        END IF;
      END IF;

      -- Detached revisions are independent. A retry of the same patch must
      -- neither consume a master sequence nor send another invitation.
      v_next := v_master;
      v_next.title := COALESCE(p_patch->>'title', v_master.title);
      v_next.description := COALESCE(p_patch->>'description', v_master.description);
      v_next.location := COALESCE(p_patch->>'location', v_master.location);
      v_next.start_at := COALESCE((p_patch->>'start')::TIMESTAMPTZ, v_master.start_at);
      v_next.end_at := COALESCE((p_patch->>'end')::TIMESTAMPTZ, v_master.end_at);
      v_next.all_day := COALESCE((p_patch->>'isAllDay')::BOOL, v_master.all_day);
      v_next.timezone := COALESCE(p_patch->>'timeZone', v_master.timezone);
      v_next.status := COALESCE(p_patch->>'status', v_master.status);
      v_next.rrule := COALESCE(p_patch->>'recurrenceRule', v_master.rrule);
      IF v_next IS NOT DISTINCT FROM v_master THEN
        RETURN jsonb_build_object('ok', true, 'scope', p_scope, 'eventId', p_master_id::text,
          'newState', (SELECT jmap_state::text FROM public.calendars
                        WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox), 'invitePayload', NULL);
      END IF;
      IF (v_next.end_at > v_next.start_at) IS NOT TRUE OR v_master.sequence >= 2147483647 THEN
        RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid series timing or sequence');
      END IF;

      -- The master still matches the organizer used for the ordered lock pass.
      IF v_actor IS NOT NULL AND NOT p_suppress_invite AND v_master.is_meeting
         AND NOT EXISTS (SELECT 1 FROM public.mailboxes m WHERE m.id = v_owner_mbox
                          AND m.user_id = v_actor AND lower(m.email) = lower(v_master.organizer_email)) THEN
        IF v_delegation IS NOT NULL THEN
          IF v_grant IS NULL OR v_master.classification <> 'PUBLIC' THEN
            RAISE EXCEPTION 'Calendar delegation unavailable' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
          END IF;
        ELSIF NOT EXISTS (SELECT 1 FROM public.mailboxes m
                          WHERE m.id = v_owner_mbox AND m.user_id = v_actor) THEN
          RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
        END IF;
      END IF;

      UPDATE public.calendar_events ce SET
        title       = v_next.title,
        description = v_next.description,
        location    = v_next.location,
        start_at    = v_next.start_at,
        end_at      = v_next.end_at,
        all_day     = v_next.all_day,
        timezone    = v_next.timezone,
        status      = v_next.status,
        rrule       = v_next.rrule,
        sequence    = ce.sequence + 1,
        jmap_state  = ce.jmap_state + 1,
        updated_at  = now(),
        etag        = public.generate_etag()
      WHERE ce.id = p_master_id AND ce.calendar_id = v_calendar_id AND ce.recurrence_override IS NULL
      RETURNING ce.* INTO STRICT v_next;
      v_new_id := v_next.id;
      v_next_seq := v_next.sequence;
    END IF;
  END IF;

  -- Legacy JMAP meetings can have a roster but no stored organizer.
  IF NOT p_suppress_invite AND p_scope IN ('this','series') THEN
    IF v_master.organizer_email IS NULL THEN
      SELECT email, display_name INTO v_master.organizer_email, v_master.organizer_name
      FROM public.mailboxes WHERE id = v_owner_mbox;
    END IF;
    SELECT jsonb_agg(jsonb_build_object(
      'email', ea.email, 'name', ea.name, 'role', ea.role,
      'participationStatus', ea.status, 'expectReply', ea.rsvp
    ) ORDER BY ea.id) INTO v_attendees
    FROM public.event_attendees ea
    WHERE ea.event_id = v_master.id AND ea.role != 'resource'
      AND lower(ea.email) <> lower(v_master.organizer_email)
      -- Editing or removing an attendee's copy cannot revise the meeting.
      AND (p_scope = 'this' OR v_delegation IS NOT NULL OR EXISTS (
        SELECT 1 FROM public.resolve_identity(v_master.organizer_email) ri
         WHERE ri.primary_mailbox = v_owner_mbox));

    IF v_attendees IS NOT NULL AND jsonb_array_length(v_attendees) > 0 THEN
      IF p_scope = 'series' AND v_excluded THEN
        -- Cancelled instances can outlive their event rows in the audit log.
        SELECT greatest(max(ce.sequence), (
          SELECT max((a.details->>'sequence')::integer)
            FROM public.mailbox_audit_log a
           WHERE a.mailbox_id = v_owner_mbox AND a.action = 'calendar_occurrence_cancelled'
             AND a.details @> jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id)
        )) INTO v_next_seq
          FROM public.calendar_events ce
         WHERE ce.calendar_id = v_calendar_id AND ce.uid = v_master.uid;
        IF v_next_seq >= 2147483647 THEN
          RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Sequence exhausted');
        END IF;
        v_next_seq := v_next_seq + 1;
      END IF;

      v_invite_payload := jsonb_build_object(
        'eventId', v_new_id::TEXT,
        'calendarId', v_calendar_id::text,
        'sentBy', v_sent_by,
        'uid', v_master.uid,
        'organizerEmail', v_master.organizer_email,
        'organizerName', v_master.organizer_name,
        'title', v_next.title,
        'description', v_next.description,
        'location', v_next.location,
        'start', v_next.start_at,
        'end', v_next.end_at,
        'allDay', v_next.all_day,
        'timezone', v_next.timezone,
        'status', CASE WHEN v_excluded THEN 'cancelled' ELSE v_next.status END,
        'sequence', v_next_seq,
        'rrule', CASE WHEN p_scope = 'series' AND NOT v_excluded THEN v_next.rrule END,
        'attendees', v_attendees,
        'method', CASE WHEN v_excluded THEN 'CANCEL' ELSE 'REQUEST' END
      );
      IF p_scope = 'this' THEN
        v_invite_payload := v_invite_payload || jsonb_build_object(
          'recurrenceId', to_char(p_recurrence_id AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'));
      END IF;
    END IF;
  END IF;

  IF p_scope = 'series' AND v_excluded THEN
    -- Deleting the master cascades to its attendees. Remove all overrides too.
    DELETE FROM public.calendar_events WHERE calendar_id = v_calendar_id AND uid = v_master.uid;
  END IF;

  IF p_scope = 'this' AND v_sent_by IS NOT NULL AND NOT v_excluded THEN
    INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
    VALUES (v_owner_mbox, v_actor, 'calendar_shared_occurrence',
      jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id,
        'recurrenceId', p_recurrence_id, 'excluded', v_excluded, 'sequence', v_next_seq));
  END IF;
  v_new_state := public.notify_calendar_state(v_owner_mbox, v_new_id, v_calendar_id, v_event_name);

  RETURN jsonb_build_object(
    'ok', TRUE,
    'eventId', v_new_id::TEXT,
    'scope', p_scope,
    'newState', v_new_state::TEXT,
    'invitePayload', v_invite_payload
  );
END;
$$ LANGUAGE plpgsql;

SELECT public.apply_worker_ownership(
  'public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)'::regprocedure);

-- The JMAP seam requires the actor in positional slot two. CalDAV and the
-- worker retain their mailbox-first, master-second calling convention.
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_occurrence_as_actor(
  p_mailbox_id bigint, p_actor_user_id bigint, p_master_id bigint,
  p_recurrence_id timestamptz, p_scope text, p_patch jsonb
) RETURNS jsonb LANGUAGE sql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT public.jmap_calendar_event_set_occurrence(
    p_mailbox_id, p_master_id, p_recurrence_id, p_scope, p_patch,
    p_actor_user_id => p_actor_user_id);
$$;

REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_occurrence_as_actor(bigint,bigint,bigint,timestamptz,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_occurrence_as_actor(bigint,bigint,bigint,timestamptz,text,jsonb) TO setjoin_app, setjoin_worker;

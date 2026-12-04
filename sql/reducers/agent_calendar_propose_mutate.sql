-- Agent safe write_local calendar mutation (Issue #723, ARCH-039).
-- Creates or updates ONLY own non-attendee calendar events.
-- Rejects:
--   - any input containing non-organizer attendees
--   - any attempt to update/delete an existing event that already has non-organizer attendees
--   - any shared-calendar or delegated-mailbox mutation
--   - any delete action (requires calendar:act confirmation)

CREATE OR REPLACE FUNCTION agent_calendar_propose_mutate(
  p_mailbox_id    BIGINT,
  p_actor_user_id BIGINT,
  p_actor_email   TEXT,
  p_action        TEXT,
  p_event_id      BIGINT DEFAULT NULL,
  p_payload       JSONB DEFAULT '{}'::JSONB
) RETURNS JSONB AS $$
DECLARE
  v_agent_grant_id  TEXT := NULLIF(current_setting('app.current_agent_grant_id', TRUE), '');
  v_action          TEXT := lower(btrim(COALESCE(p_action, '')));
  v_actor_email     TEXT;
  v_cal_id          BIGINT;
  v_event_mbox      BIGINT;
  v_organizer_email TEXT;
  v_clean           JSONB;
  v_res             JSONB;
  v_created_id      TEXT;
  v_not_created     JSONB;
  v_not_updated     JSONB;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_actor_user_id IS NULL
       OR p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
       OR p_mailbox_id IS NULL
       OR NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  v_actor_email := COALESCE(
    NULLIF(btrim(COALESCE(p_actor_email, '')), ''),
    (SELECT u.email FROM public.users u WHERE u.id = p_actor_user_id),
    ''
  );

  -- Own-calendar-only gate under calendar:write_local.
  IF NOT EXISTS (
    SELECT 1 FROM public.mailboxes
     WHERE id = p_mailbox_id AND user_id = p_actor_user_id
  ) THEN
    RETURN jsonb_build_object('status', 'shared_calendar_forbidden');
  END IF;

  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'calendar payload must be a JSON object');
  END IF;

  IF NULLIF(btrim(COALESCE(p_payload->>'delegatedFrom', '')), '') IS NOT NULL THEN
    RETURN jsonb_build_object('status', 'shared_calendar_forbidden');
  END IF;

  IF p_payload ? 'attendees' THEN
    IF jsonb_typeof(p_payload->'attendees') <> 'array' THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'attendees must be an array');
    END IF;
    IF jsonb_array_length(p_payload->'attendees') > 0 THEN
      IF EXISTS (
        SELECT 1
          FROM jsonb_array_elements(p_payload->'attendees') AS a
         WHERE lower(btrim(COALESCE(a->>'email', ''))) = ''
            OR lower(btrim(COALESCE(a->>'email', ''))) <> lower(btrim(v_actor_email))
      ) THEN
        RETURN jsonb_build_object('status', 'attendees_forbidden');
      END IF;
    END IF;
  END IF;

  IF v_action NOT IN ('create', 'update', 'delete') THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'action must be create, update, or delete');
  END IF;

  IF v_action = 'create' THEN
    IF NULLIF(btrim(COALESCE(p_payload->>'calendarId', '')), '') IS NOT NULL THEN
      IF (p_payload->>'calendarId') !~ '^[1-9][0-9]{0,18}$' THEN
        RETURN jsonb_build_object('status', 'invalid', 'detail', 'calendarId must be a positive integer');
      END IF;
      v_cal_id := (p_payload->>'calendarId')::BIGINT;
      IF NOT EXISTS (
        SELECT 1 FROM public.calendars WHERE id = v_cal_id AND mailbox_id = p_mailbox_id
      ) THEN
        RETURN jsonb_build_object('status', 'shared_calendar_forbidden');
      END IF;
    ELSE
      SELECT id INTO v_cal_id
        FROM public.calendars
       WHERE mailbox_id = p_mailbox_id AND is_default = TRUE
       LIMIT 1;
      IF v_cal_id IS NULL THEN
        RETURN jsonb_build_object('status', 'not_found', 'detail', 'no default calendar');
      END IF;
    END IF;

    v_clean := (p_payload - 'attendees' - 'delegatedFrom' - 'isMeeting' - 'meetingUrl' - 'organizer')
               || jsonb_build_object('calendarId', v_cal_id::text);

    v_res := public.jmap_calendar_event_set_create(
      p_mailbox_id,
      p_actor_user_id,
      v_actor_email,
      jsonb_build_object('ev', v_clean)
    );
    v_created_id := v_res->'created'->>'ev';
    IF v_created_id IS NULL THEN
      v_not_created := COALESCE(v_res->'notCreated'->'ev', '{}'::jsonb);
      RETURN jsonb_build_object('status', 'rejected', 'error', v_not_created);
    END IF;

    INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
    VALUES (
      p_mailbox_id,
      p_actor_user_id,
      'calendar_event_write_local',
      NULL,
      jsonb_strip_nulls(jsonb_build_object(
        'operation', 'agent_calendar_create',
        'event_id', v_created_id,
        'calendar_id', v_cal_id::TEXT,
        'agent_grant_id', v_agent_grant_id
      ))
    );

    RETURN jsonb_build_object(
      'status', 'ok',
      'action', 'create',
      'eventId', v_created_id,
      'calendarId', v_cal_id::text,
      'state', COALESCE(v_res->>'newState', '')
    );
  END IF;

  -- update or delete requires an existing owned event without non-organizer attendees.
  IF p_event_id IS NULL OR p_event_id <= 0 THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'eventId is required');
  END IF;

  SELECT ce.calendar_id, c.mailbox_id, ce.organizer_email
    INTO v_cal_id, v_event_mbox, v_organizer_email
    FROM public.calendar_events ce
    JOIN public.calendars c ON c.id = ce.calendar_id
   WHERE ce.id = p_event_id
   FOR UPDATE OF ce;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF v_event_mbox <> p_mailbox_id THEN
    RETURN jsonb_build_object('status', 'shared_calendar_forbidden');
  END IF;

  IF EXISTS (
    SELECT 1
      FROM public.event_attendees ea
     WHERE ea.event_id = p_event_id
       AND lower(btrim(ea.email)) <> lower(btrim(COALESCE(NULLIF(v_organizer_email, ''), v_actor_email)))
  ) THEN
    RETURN jsonb_build_object('status', 'attendees_forbidden');
  END IF;

  IF v_action = 'delete' THEN
    RETURN jsonb_build_object('status', 'delete_requires_act');
  END IF;

  v_clean := p_payload - 'attendees' - 'delegatedFrom' - 'isMeeting' - 'meetingUrl' - 'organizer' - 'calendarId';
  v_res := public.jmap_calendar_event_set_update(
    p_mailbox_id,
    jsonb_build_object(p_event_id::text, v_clean)
  );
  v_not_updated := v_res->'notUpdated'->(p_event_id::text);
  IF v_not_updated IS NOT NULL THEN
    RETURN jsonb_build_object('status', 'rejected', 'error', v_not_updated);
  END IF;

  INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
  VALUES (
    p_mailbox_id,
    p_actor_user_id,
    'calendar_event_write_local',
    NULL,
    jsonb_strip_nulls(jsonb_build_object(
      'operation', 'agent_calendar_update',
      'event_id', p_event_id::TEXT,
      'calendar_id', v_cal_id::TEXT,
      'agent_grant_id', v_agent_grant_id
    ))
  );

  RETURN jsonb_build_object(
    'status', 'ok',
    'action', 'update',
    'eventId', p_event_id::text,
    'calendarId', v_cal_id::text,
    'state', COALESCE(v_res->>'newState', '')
  );
END;
$$ LANGUAGE plpgsql;

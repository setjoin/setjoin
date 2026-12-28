-- JMAP Calendar/* reducers (JMAP Calendars draft)

-- jmap_calendar_get: return Calendar objects.
CREATE OR REPLACE FUNCTION jmap_calendar_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[] DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_result    JSONB := '[]'::JSONB;
  v_row       RECORD;
  v_state     BIGINT;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  v_state := entity_state(p_mailbox_id, 'Calendar');

  FOR v_row IN
    SELECT c.*, (SELECT COUNT(*) FROM calendar_events WHERE calendar_id = c.id) AS event_count
    FROM calendars c
    WHERE c.mailbox_id = p_mailbox_id
      AND (p_ids IS NULL OR c.id = ANY(p_ids))
    ORDER BY c.name
  LOOP
    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'name', v_row.name,
      'description', v_row.description,
      'color', v_row.color,
      'timeZone', v_row.timezone,
      'isDefault', v_row.is_default,
      'isShared', v_row.is_shared,
      'myRights', jsonb_build_object(
        'mayReadItems', true,
        'mayAddItems', true,
        'mayRemoveItems', true,
        'mayUpdatePrivate', true,
        'mayRSVP', true,
        'mayDelete', NOT v_row.is_default
      )
    );
    v_found := v_found || v_row.id::TEXT;
  END LOOP;

  RETURN build_jmap_get_response(
    p_mailbox_id, v_state, v_result, v_found,
    CASE WHEN p_ids IS NOT NULL
      THEN ARRAY(SELECT x::TEXT FROM unnest(p_ids) AS x) END
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_event_set_create_with_replace: shared invoker core for event
-- creation with an optional server-generated replacement plan (no defaults).
-- When p_replace_map is NULL or '{}', ordinary create and worker callers retain
-- their existing behavior. When populated, actor/mailbox GUCs, personal mailbox
-- ownership, map structure, and target calendar ownership are validated before
-- entering the per-item subtransaction loop, and each matched UID group is
-- deleted inside the same item savepoint as its replacement INSERT.
CREATE OR REPLACE FUNCTION jmap_calendar_event_set_create_with_replace(
  p_mailbox_id  BIGINT,
  p_actor_id    BIGINT,
  p_actor_email TEXT,
  p_creates     JSONB,
  p_replace_map JSONB
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
  v_key             TEXT;
  v_obj             JSONB;
  v_calendar_id     BIGINT;
  v_event_id        BIGINT;
  v_uid             TEXT;
  v_created         JSONB := '{}'::JSONB;
  v_notCreated      JSONB := '{}'::JSONB;
  v_old_state       BIGINT;
  v_new_state       BIGINT;
  v_attendee        JSONB;
  v_delegated_from  TEXT;
  v_delegator_mbox  BIGINT;
  v_delegator_user  BIGINT;
  v_delegator_name  TEXT;
  v_rrule_err       TEXT;
  v_has_replace_map BOOLEAN := FALSE;
  v_replace_cal_id  BIGINT;
  v_replace_by_uid  JSONB := '{}'::JSONB;
  v_consumed_uids   JSONB := '{}'::JSONB;
  v_guc_actor_txt   TEXT;
  v_guc_mailbox_txt TEXT;
  v_map_uid         TEXT;
  v_map_ids         JSONB;
  v_orig_ids        BIGINT[];
  v_in_delete_phase BOOLEAN;
  v_did_replace     BOOLEAN;
BEGIN
  IF p_replace_map IS NOT NULL AND p_replace_map <> '{}'::JSONB THEN
    IF jsonb_typeof(p_replace_map) <> 'object' THEN
      RAISE EXCEPTION 'Invalid replacement plan'
        USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
    END IF;

    v_guc_actor_txt := NULLIF(current_setting('app.current_user_id', TRUE), '');
    v_guc_mailbox_txt := NULLIF(current_setting('app.current_mailbox_id', TRUE), '');
    IF v_guc_actor_txt IS NULL
       OR v_guc_mailbox_txt IS NULL
       OR v_guc_actor_txt !~ '^[0-9]{1,18}$'
       OR v_guc_mailbox_txt !~ '^[0-9]{1,18}$'
       OR p_actor_id IS DISTINCT FROM v_guc_actor_txt::BIGINT
       OR p_mailbox_id IS DISTINCT FROM v_guc_mailbox_txt::BIGINT THEN
      RAISE EXCEPTION 'Replacement requires matching authenticated actor and mailbox scope'
        USING ERRCODE = 'BZ113', HINT = '{"type":"forbidden"}';
    END IF;

    PERFORM 1 FROM mailboxes
    WHERE id = p_mailbox_id
      AND user_id = p_actor_id
      AND type = 'personal';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Replacement requires verified personal mailbox ownership'
        USING ERRCODE = 'BZ113', HINT = '{"type":"forbidden"}';
    END IF;

    IF (SELECT count(*) FROM jsonb_object_keys(p_replace_map)) <> 2
       OR NOT (p_replace_map ? 'calendarId')
       OR NOT (p_replace_map ? 'byUid')
       OR jsonb_typeof(p_replace_map->'calendarId') NOT IN ('number', 'string')
       OR (p_replace_map->>'calendarId') !~ '^[0-9]{1,18}$'
       OR (p_replace_map->>'calendarId')::BIGINT <= 0
       OR jsonb_typeof(p_replace_map->'byUid') <> 'object' THEN
      RAISE EXCEPTION 'Invalid replacement plan structure'
        USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
    END IF;

    v_replace_cal_id := (p_replace_map->>'calendarId')::BIGINT;
    v_replace_by_uid := p_replace_map->'byUid';

    PERFORM 1 FROM calendars
    WHERE id = v_replace_cal_id
      AND mailbox_id = p_mailbox_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar not found or not owned'
        USING ERRCODE = 'BZ113',
              HINT = jsonb_build_object('type', 'notFound', 'calendar_id', v_replace_cal_id)::TEXT;
    END IF;

    FOR v_map_uid, v_map_ids IN SELECT * FROM jsonb_each(v_replace_by_uid)
    LOOP
      IF v_map_uid = ''
         OR jsonb_typeof(v_map_ids) <> 'array'
         OR jsonb_array_length(v_map_ids) = 0
         OR EXISTS (
           SELECT 1 FROM jsonb_array_elements(v_map_ids) AS e(val)
           WHERE jsonb_typeof(e.val) NOT IN ('number', 'string')
              OR (e.val #>> '{}') !~ '^[0-9]{1,18}$'
              OR (e.val #>> '{}')::BIGINT <= 0
         ) THEN
        RAISE EXCEPTION 'Invalid replacement ID group'
          USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
      END IF;
    END LOOP;

    v_has_replace_map := TRUE;
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  PERFORM 1 FROM calendars
  WHERE mailbox_id = p_mailbox_id
    AND (
      (v_has_replace_map AND id = v_replace_cal_id)
      OR id IN (
        SELECT CASE WHEN (e.obj->>'calendarId') ~ '^[0-9]{1,18}$'
          THEN (e.obj->>'calendarId')::BIGINT END
        FROM jsonb_each(COALESCE(p_creates, '{}'::JSONB)) e(k, obj)
      )
      OR (
        is_default = TRUE
        AND EXISTS (
          SELECT 1 FROM jsonb_each(COALESCE(p_creates, '{}'::JSONB)) e(k, obj)
          WHERE NULLIF(e.obj->>'calendarId', '') IS NULL
        )
      )
    )
  ORDER BY id FOR NO KEY UPDATE;
  v_old_state := entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    v_in_delete_phase := FALSE;
    v_did_replace := FALSE;
    BEGIN
      v_calendar_id := COALESCE((v_obj->>'calendarId')::BIGINT,
        (SELECT id FROM calendars WHERE mailbox_id = p_mailbox_id AND is_default = TRUE LIMIT 1));

      IF v_calendar_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'No default calendar'));
        CONTINUE;
      END IF;

      -- Verify calendar belongs to this account and lock before inserting event
      PERFORM 1 FROM calendars WHERE id = v_calendar_id AND mailbox_id = p_mailbox_id FOR NO KEY UPDATE;
      IF NOT FOUND THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Calendar not found'));
        CONTINUE;
      END IF;

      -- Check calendar delegation when delegatedFrom is set
      v_delegated_from := v_obj->>'delegatedFrom';
      IF v_delegated_from IS NOT NULL AND v_delegated_from != '' THEN
        -- Resolve the delegator by ANY of their addresses (primary ∪ alias ∪ UPN)
        -- through the one address-aware seam (ADR-004) — a delegator addressed by
        -- an alias or UPN previously failed as "Delegator not found". The resolved
        -- person also supplies organizer_name below (no second email-only lookup).
        SELECT ri.primary_mailbox, ri.user_id INTO v_delegator_mbox, v_delegator_user
        FROM resolve_identity(v_delegated_from) ri;

        IF v_delegator_mbox IS NULL THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'invalidArguments', 'description', 'Delegator not found'));
          CONTINUE;
        END IF;

        SELECT display_name INTO v_delegator_name FROM users WHERE id = v_delegator_user;

        -- Acting as the organizer requires an explicit Send As grant.
        IF NOT EXISTS (
          SELECT 1 FROM mailbox_delegates
          WHERE mailbox_id = v_delegator_mbox
            AND user_id = p_actor_id
            AND permission = 'send_as'
        ) THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'forbidden', 'description', 'Not authorized to send on behalf of ' || v_delegated_from));
          CONTINUE;
        END IF;
      END IF;

      -- Reject unsupported RRULE frequencies / sub-day / Easter parts at create time.
      v_rrule_err := validate_rrule(v_obj->>'recurrenceRule');
      IF v_rrule_err IS NOT NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err));
        CONTINUE;
      END IF;

      IF NOT public.calendar_valid_timezone(v_obj->>'timeZone') THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone'));
        CONTINUE;
      END IF;

      v_uid := COALESCE(v_obj->>'uid', gen_random_uuid()::TEXT);

      IF v_has_replace_map
         AND v_calendar_id = v_replace_cal_id
         AND (v_replace_by_uid ? v_uid)
         AND NOT (v_consumed_uids ? v_uid) THEN
        v_orig_ids := ARRAY(
          SELECT (e.val #>> '{}')::BIGINT
          FROM jsonb_array_elements(v_replace_by_uid->v_uid) AS e(val)
        );
        v_in_delete_phase := TRUE;
        DELETE FROM calendar_events ce
        USING calendars c
        WHERE ce.calendar_id = c.id
          AND c.id = v_replace_cal_id
          AND c.mailbox_id = p_mailbox_id
          AND ce.uid = v_uid
          AND ce.id = ANY(v_orig_ids);
        v_in_delete_phase := FALSE;
        v_did_replace := TRUE;
      END IF;

      INSERT INTO calendar_events (
        calendar_id, uid, title, description, location, color,
        start_at, end_at, all_day, timezone, status, transp, classification,
        valarm, rrule, organizer_email, organizer_name, sequence, etag, jmap_state
      ) VALUES (
        v_calendar_id,
        v_uid,
        COALESCE(v_obj->>'title', 'Untitled'),
        v_obj->>'description',
        v_obj->>'location',
        v_obj->>'color',
        COALESCE((v_obj->>'start')::TIMESTAMPTZ, now()),
        COALESCE((v_obj->>'end')::TIMESTAMPTZ, now() + interval '1 hour'),
        COALESCE((v_obj->>'isAllDay')::BOOL, FALSE),
        COALESCE(NULLIF(v_obj->>'timeZone', ''), 'UTC'),
        COALESCE(v_obj->>'status', 'confirmed'),
        -- freeBusyStatus: 'free' → TRANSPARENT; anything else (incl. absent) → OPAQUE/busy.
        CASE WHEN v_obj->>'freeBusyStatus' = 'free' THEN 'TRANSPARENT' ELSE 'OPAQUE' END,
        -- privacy (RFC 8984) → iCal CLASS: private→PRIVATE, secret→CONFIDENTIAL, else PUBLIC.
        CASE v_obj->>'privacy' WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END,
        -- valarm (RFC 8984 alerts): the client sends an array of {trigger:<ISO>, action}
        -- with ABSOLUTE trigger instants; scan_due_reminders() enqueues each element whose
        -- trigger has passed. Stored verbatim as jsonb (NULL when absent).
        v_obj->'valarm',
        v_obj->>'recurrenceRule',
        CASE WHEN v_delegated_from IS NOT NULL AND v_delegated_from != '' THEN v_delegated_from
             ELSE NULLIF(v_obj->'organizer'->>'email', '') END,
        -- organizer_name from the address-aware-resolved delegator (set above),
        -- not a second users.email-only lookup that would miss an alias/UPN.
        CASE WHEN v_delegated_from IS NOT NULL AND v_delegated_from != '' THEN v_delegator_name
             ELSE NULLIF(v_obj->'organizer'->>'name', '') END,
        COALESCE((v_obj->>'sequence')::INT, 0),
        generate_etag(),
        -- Per-row jmap_state must be monotonic within the mailbox: a literal 1 does
        -- not advance MAX(calendar_events.jmap_state) once the mailbox holds events
        -- past state 1 (event_query/itip read that MAX), so a state-polling reader
        -- would miss the create. Stamp MAX+1 (mirrors the jmap_task create fix).
        (SELECT COALESCE(MAX(ce2.jmap_state), 0) + 1
           FROM calendar_events ce2
           JOIN calendars c2 ON c2.id = ce2.calendar_id
          WHERE c2.mailbox_id = p_mailbox_id)
      )
      RETURNING id INTO v_event_id;

      -- Insert attendees if provided
      IF jsonb_typeof(v_obj->'attendees') = 'array' THEN
        FOR v_attendee IN SELECT * FROM jsonb_array_elements(v_obj->'attendees')
        LOOP
          INSERT INTO event_attendees (event_id, email, name, role, status, rsvp)
          VALUES (
            v_event_id,
            v_attendee->>'email',
            v_attendee->>'name',
            COALESCE(v_attendee->>'role', 'required'),
            COALESCE(v_attendee->>'participationStatus', 'needs-action'),
            COALESCE((v_attendee->>'expectReply')::BOOL, TRUE)
          );
        END LOOP;
      END IF;

      -- Bump calendars.jmap_state + push on 'calendar:{mailbox_id}' through the
      -- calendar seam (the JMAP path owns the calendar, so p_mailbox_id is the
      -- owner mailbox here).
      PERFORM notify_calendar_state(p_mailbox_id, v_event_id, v_calendar_id, 'event_created');

      IF v_did_replace THEN
        v_consumed_uids := v_consumed_uids || jsonb_build_object(v_uid, TRUE);
      END IF;

      v_created := v_created || jsonb_build_object(v_key, v_event_id::TEXT);
    EXCEPTION
      WHEN deadlock_detected OR query_canceled OR transaction_rollback THEN
        RAISE;
      WHEN OTHERS THEN
        IF v_in_delete_phase THEN
          RAISE;
        END IF;
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'creation failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$;

REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_create_with_replace(bigint, bigint, text, jsonb, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_create_with_replace(bigint, bigint, text, jsonb, jsonb) TO setjoin_app, setjoin_worker;

-- jmap_calendar_event_set_create: insert new events (thin wrapper with no replacement plan).
CREATE OR REPLACE FUNCTION jmap_calendar_event_set_create(
  p_mailbox_id  BIGINT,
  p_actor_id    BIGINT,
  p_actor_email TEXT,
  p_creates     JSONB
) RETURNS JSONB
LANGUAGE sql
SECURITY INVOKER
AS $$
  SELECT jmap_calendar_event_set_create_with_replace(
    p_mailbox_id, p_actor_id, p_actor_email, p_creates, '{}'::JSONB
  );
$$;


-- jmap_calendar_event_set_destroy: delete events.
CREATE OR REPLACE FUNCTION jmap_calendar_event_set_destroy(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_destroyed    JSONB := '[]'::JSONB;
  v_notDestroyed JSONB := '{}'::JSONB;
  v_old_state    BIGINT;
  v_new_state    BIGINT;
  v_cal_id       BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  PERFORM 1 FROM calendars
  WHERE mailbox_id = p_mailbox_id
    AND id IN (
      SELECT DISTINCT ce.calendar_id
      FROM calendar_events ce
      WHERE ce.id = ANY(COALESCE(p_ids, ARRAY[]::BIGINT[]))
    )
  ORDER BY id FOR NO KEY UPDATE;
  v_old_state := entity_state(p_mailbox_id, 'CalendarEvent');

  FOREACH v_id IN ARRAY p_ids
  LOOP
    BEGIN
      SELECT ce.calendar_id INTO v_cal_id
      FROM calendar_events ce
      JOIN calendars c ON c.id = ce.calendar_id
      WHERE ce.id = v_id AND c.mailbox_id = p_mailbox_id;

      IF v_cal_id IS NULL THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      PERFORM 1 FROM calendars WHERE id = v_cal_id AND mailbox_id = p_mailbox_id FOR NO KEY UPDATE;
      IF NOT FOUND THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      PERFORM 1 FROM calendar_events
      WHERE calendar_id = v_cal_id
        AND (id = v_id OR uid = (SELECT uid FROM calendar_events WHERE id = v_id AND calendar_id = v_cal_id))
      ORDER BY id FOR UPDATE;

      IF NOT EXISTS (SELECT 1 FROM calendar_events WHERE id = v_id AND calendar_id = v_cal_id) THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      -- Ownership was already enforced when v_cal_id was resolved above
      -- (c.mailbox_id = p_mailbox_id); scope the delete to that validated calendar.
      -- The previous `mailboxes.user_id = p_mailbox_id` subquery was a type-confusion
      -- bug: p_mailbox_id is a mailbox id, so it matched zero rows and the row persisted
      -- while the client was told it was destroyed.
      --
      -- A recurring master owns its detached occurrences (override rows sharing its
      -- uid); destroying the master without them left orphans that could never be
      -- reached again (no master to enumerate them from). Delete siblings first,
      -- scoped to v_cal_id (already ownership-proven) — only when v_id IS a master
      -- (rrule set, recurrence_override NULL); an override row or non-recurring
      -- event has no siblings to clean up.
      DELETE FROM calendar_events ce
      USING calendar_events master
      WHERE master.id = v_id AND master.calendar_id = v_cal_id
        AND master.rrule IS NOT NULL AND master.recurrence_override IS NULL
        AND ce.calendar_id = v_cal_id AND ce.uid = master.uid
        AND ce.recurrence_override IS NOT NULL;

      DELETE FROM calendar_events WHERE id = v_id AND calendar_id = v_cal_id;

      -- Bump calendars.jmap_state + push on 'calendar:{mailbox_id}' through the
      -- calendar seam (p_mailbox_id owns v_cal_id — verified above).
      PERFORM notify_calendar_state(p_mailbox_id, v_id, v_cal_id, 'event_destroyed');

      v_destroyed := v_destroyed || to_jsonb(v_id);
    EXCEPTION WHEN OTHERS THEN
      v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'destroy failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'destroyed', v_destroyed,
    'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_changes: real Calendar/changes deltas (A4). trg_journal_calendar
-- (V097) records created/updated/destroyed into jmap_changes_journal at each bump
-- of the 'Calendar' entity_state counter; this delegates to the shared reader.
CREATE OR REPLACE FUNCTION jmap_calendar_changes(
  p_mailbox_id   BIGINT,
  p_since_state  TEXT
) RETURNS JSONB AS $$
  SELECT jmap_entity_changes(p_mailbox_id, 'Calendar', p_since_state, NULL);
$$ LANGUAGE sql;

-- caldav_create_calendar: create a calendar owned by p_mailbox_id atomically
-- with state bump + push (MKCALENDAR, #302).
CREATE OR REPLACE FUNCTION caldav_create_calendar(
  p_mailbox_id  BIGINT,
  p_name        TEXT,
  p_color       TEXT DEFAULT '#3b82f6',
  p_description TEXT DEFAULT NULL,
  p_timezone    TEXT DEFAULT 'UTC'
) RETURNS BIGINT AS $$
DECLARE
  v_id BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox % not found', p_mailbox_id
      USING ERRCODE = 'BZ001';
  END IF;

  INSERT INTO calendars (mailbox_id, name, color, description, timezone)
  VALUES (
    p_mailbox_id,
    COALESCE(NULLIF(TRIM(p_name), ''), 'New Calendar'),
    COALESCE(NULLIF(TRIM(p_color), ''), '#3b82f6'),
    NULLIF(p_description, ''),
    COALESCE(NULLIF(TRIM(p_timezone), ''), 'UTC')
  )
  RETURNING id INTO v_id;

  PERFORM notify_calendar_state(p_mailbox_id, NULL, v_id, 'calendar_created');

  RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_set_update: update calendar properties.
CREATE OR REPLACE FUNCTION jmap_calendar_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_new_state   BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      UPDATE calendars SET
        name = COALESCE(v_patch->>'name', name),
        description = COALESCE(v_patch->>'description', description),
        color = COALESCE(v_patch->>'color', color),
        timezone = COALESCE(v_patch->>'timeZone', timezone),
        updated_at = now()
      WHERE id = v_id AND mailbox_id = p_mailbox_id;

      IF FOUND THEN
        -- Route the calendar-object bump+push through the calendar seam (no event):
        -- bumps calendars.jmap_state for v_id (scoped to the owner mailbox) and
        -- pushes {event:'calendar_updated', calendar_id} on calendar:{mailbox_id}.
        PERFORM notify_calendar_state(p_mailbox_id, NULL, v_id, 'calendar_updated');
      END IF;

      v_updated := v_updated || to_jsonb(v_id);
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'Calendar');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_event_get: return CalendarEvent objects.
CREATE OR REPLACE FUNCTION jmap_calendar_event_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_result    JSONB := '[]'::JSONB;
  v_row       RECORD;
  v_attendees JSONB;
  v_state     BIGINT;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  v_state := entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_row IN
    SELECT ce.*, c.mailbox_id
    FROM calendar_events ce
    JOIN calendars c ON c.id = ce.calendar_id
    WHERE c.mailbox_id = p_mailbox_id
      AND ce.id = ANY(p_ids)
    ORDER BY ce.start_at
  LOOP
    SELECT jsonb_agg(jsonb_build_object(
      'name', ea.name,
      'email', ea.email,
      'role', ea.role,
      'participationStatus', ea.status,
      'expectReply', ea.rsvp
    )) INTO v_attendees
    FROM event_attendees ea
    WHERE ea.event_id = v_row.id;

    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'calendarId', v_row.calendar_id::TEXT,
      'uid', v_row.uid,
      'title', v_row.title,
      'description', v_row.description,
      'location', v_row.location,
      'color', v_row.color,
      'start', v_row.start_at,
      'end', v_row.end_at,
      'isAllDay', v_row.all_day,
      'timeZone', v_row.timezone,
      'status', v_row.status,
      -- freeBusyStatus (RFC 8984): free ↔ TRANSPARENT, busy ↔ OPAQUE. A
      -- tentative-status event reports 'tentative' regardless of transp
      -- (mirrors calendar_freebusy's status→tentative mapping).
      'freeBusyStatus', CASE
        WHEN v_row.status = 'tentative' THEN 'tentative'
        WHEN v_row.transp = 'TRANSPARENT' THEN 'free'
        ELSE 'busy'
      END,
      -- privacy (RFC 8984 JSCalendar) ← iCal CLASS: PRIVATE→private, CONFIDENTIAL→secret, else public.
      'privacy', CASE v_row.classification
        WHEN 'PRIVATE' THEN 'private' WHEN 'CONFIDENTIAL' THEN 'secret' ELSE 'public' END,
      'recurrenceRule', v_row.rrule,
      -- valarm (alerts): the stored absolute-trigger reminder array; the client reads it
      -- back to prefill the "Remind me" control when editing.
      'valarm', v_row.valarm,
      -- recurrenceId (RFC 8984): this row IS a detached occurrence of another series —
      -- carried on the OVERRIDE row, not the master.
      'recurrenceId', CASE WHEN v_row.recurrence_override IS NOT NULL
        THEN to_char(v_row.recurrence_override AT TIME ZONE COALESCE(v_row.timezone, 'UTC'),
                     'YYYY-MM-DD"T"HH24:MI:SS') END,
      -- recurrenceOverrides (RFC 8984): carried on the MASTER only — one entry per
      -- detached occurrence (the override row's patch vs. the master, keyed by the
      -- occurrence's LocalDateTime) plus one {"excluded":true} entry per pure EXDATE
      -- that has no backing override row (deleted, not edited).
      'recurrenceOverrides', CASE
        WHEN v_row.rrule IS NOT NULL AND v_row.recurrence_override IS NULL THEN
          COALESCE((
            SELECT jsonb_object_agg(
              to_char(o.recurrence_override AT TIME ZONE COALESCE(v_row.timezone, 'UTC'),
                      'YYYY-MM-DD"T"HH24:MI:SS'),
              jsonb_strip_nulls(jsonb_build_object(
                'title',       NULLIF(o.title, v_row.title),
                'start',       o.start_at,
                'end',         o.end_at,
                'location',    NULLIF(o.location, v_row.location),
                'description', NULLIF(o.description, v_row.description),
                'status',      NULLIF(o.status, v_row.status))))
            FROM calendar_events o
            WHERE o.calendar_id = v_row.calendar_id AND o.uid = v_row.uid   -- R1: same owner-scoped calendar
              AND o.recurrence_override IS NOT NULL
          ), '{}'::jsonb)
          ||
          COALESCE((
            SELECT jsonb_object_agg(
              to_char(x AT TIME ZONE COALESCE(v_row.timezone, 'UTC'), 'YYYY-MM-DD"T"HH24:MI:SS'),
              '{"excluded": true}'::jsonb)
            FROM unnest(v_row.exdate) x
            WHERE NOT EXISTS (SELECT 1 FROM calendar_events o2
              WHERE o2.calendar_id = v_row.calendar_id AND o2.uid = v_row.uid
                AND o2.recurrence_override = x)   -- exdate backing an override != excluded
          ), '{}'::jsonb)
        END,
      'attendees', COALESCE(v_attendees, '[]'::JSONB),
      'organizer', CASE WHEN v_row.organizer_email IS NOT NULL
        THEN jsonb_build_object('name', v_row.organizer_name, 'email', v_row.organizer_email) END,
      -- Meet B1 Task 16 calendar hook (spec §3.2): meeting_create.sql
      -- stamps both columns on the event's row when a setjoin Meet is
      -- attached; jmap_calendar_event_set_update's isMeeting:false patch
      -- (below) is the only client-reachable way to clear them (no delete
      -- route on the meeting itself — the meeting row survives).
      'isMeeting', v_row.is_meeting,
      'meetingUrl', v_row.meeting_url
    );
    v_found := v_found || v_row.id::TEXT;
  END LOOP;

  RETURN build_jmap_get_response(
    p_mailbox_id, v_state, v_result, v_found,
    CASE WHEN p_ids IS NOT NULL
      THEN ARRAY(SELECT x::TEXT FROM unnest(p_ids) AS x) END
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_event_query: search events by time range and calendar.
CREATE OR REPLACE FUNCTION jmap_calendar_event_query(
  p_mailbox_id  BIGINT,
  p_filter      JSONB DEFAULT NULL,
  p_sort        JSONB DEFAULT NULL,
  p_position    INT   DEFAULT 0,
  p_limit       INT   DEFAULT 50
) RETURNS JSONB AS $$
DECLARE
  v_state       BIGINT;
  v_ids         TEXT[];  -- JMAP Id[] is strings; numeric ids 400 in CalendarEvent/get ([]string)
  v_total       INT;
  v_where       TEXT := 'c.mailbox_id = $1';
  v_order       TEXT := 'ce.start_at DESC';
BEGIN
  v_state := entity_state(p_mailbox_id, 'CalendarEvent');

  -- Parse sort (simplified: only property + isAscending)
  IF p_sort IS NOT NULL AND jsonb_array_length(p_sort) > 0 THEN
    v_order := CASE p_sort->0->>'property'
      WHEN 'startAt'  THEN 'ce.start_at ' || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      WHEN 'endAt'    THEN 'ce.end_at '   || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      WHEN 'title'    THEN 'ce.title '    || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      WHEN 'created'  THEN 'ce.created_at ' || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      ELSE 'ce.start_at DESC'
    END;
  END IF;

  IF p_filter IS NOT NULL THEN
    IF p_filter ? 'inCalendar' THEN
      v_where := v_where || format(' AND ce.calendar_id = %s', (p_filter->>'inCalendar')::BIGINT);
    END IF;
    IF p_filter ? 'before' THEN
      v_where := v_where || format(' AND ce.start_at < %L', p_filter->>'before');
    END IF;
    IF p_filter ? 'after' THEN
      v_where := v_where || format(' AND ce.end_at > %L', p_filter->>'after');
    END IF;
    IF p_filter ? 'text' THEN
      v_where := v_where || format(' AND (ce.title ILIKE %L OR ce.description ILIKE %L)',
        '%' || p_filter->>'text' || '%', '%' || p_filter->>'text' || '%');
    END IF;
  END IF;

  EXECUTE format('SELECT COUNT(*) FROM calendar_events ce JOIN calendars c ON c.id = ce.calendar_id WHERE %s', v_where)
    INTO v_total USING p_mailbox_id;

  EXECUTE format(
    'SELECT array_agg(id::TEXT) FROM (
      SELECT ce.id FROM calendar_events ce JOIN calendars c ON c.id = ce.calendar_id WHERE %s ORDER BY %s LIMIT %s OFFSET %s
    ) sub',
    v_where, v_order, p_limit, p_position
  ) INTO v_ids USING p_mailbox_id;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', v_state::TEXT,
    'canCalculateChanges', false,
    'position', p_position,
    'total', v_total,
    'ids', COALESCE(to_jsonb(v_ids), '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql;

-- jmap_calendar_event_changes: real CalendarEvent/changes deltas (A4).
-- trg_journal_calendar_event (V097) records created/updated/destroyed at each bump
-- of the 'CalendarEvent' entity_state counter (incl. RSVP/iTIP-cancel UPDATEs and
-- resource bookings, attributed to the event's OWNER mailbox); this delegates to
-- the shared reader. Coarse bulk paths (ICS import, subscription refresh, calendar
-- delete) emit a resync sentinel → BZ011 for a client spanning them.
CREATE OR REPLACE FUNCTION jmap_calendar_event_changes(
  p_mailbox_id   BIGINT,
  p_since_state  TEXT
) RETURNS JSONB AS $$
  SELECT jmap_entity_changes(p_mailbox_id, 'CalendarEvent', p_since_state, NULL);
$$ LANGUAGE sql;

-- jmap_calendar_event_set_update: update events.
CREATE OR REPLACE FUNCTION jmap_calendar_event_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_old_state   BIGINT;
  v_new_state   BIGINT;
  v_event_cal_id BIGINT;
  v_recurrence_override TIMESTAMPTZ;
  v_rrule       TEXT;
  v_rrule_err   TEXT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  PERFORM 1 FROM calendars
  WHERE mailbox_id = p_mailbox_id
    AND id IN (
      SELECT DISTINCT ce.calendar_id
      FROM calendar_events ce
      WHERE ce.id IN (
        SELECT CASE WHEN k ~ '^[0-9]{1,18}$' THEN k::BIGINT END
        FROM jsonb_object_keys(COALESCE(p_updates, '{}'::JSONB)) AS k
      )
    )
  ORDER BY id FOR NO KEY UPDATE;
  v_old_state := entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      v_rrule := NULLIF(btrim(v_patch->>'recurrenceRule', E' \t\r\n'), '');
      IF v_patch ? 'recurrenceRule' THEN
        v_rrule_err := validate_rrule(v_rrule);
        IF v_rrule_err IS NOT NULL THEN
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err));
          CONTINUE;
        END IF;
      END IF;

      IF v_patch ? 'timeZone' AND NOT public.calendar_valid_timezone(v_patch->>'timeZone') THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone'));
        CONTINUE;
      END IF;

      SELECT ce.calendar_id INTO v_event_cal_id
      FROM calendar_events ce
      JOIN calendars c ON c.id = ce.calendar_id
      WHERE ce.id = v_id AND c.mailbox_id = p_mailbox_id;

      IF v_event_cal_id IS NOT NULL THEN
        PERFORM 1 FROM calendars WHERE id = v_event_cal_id AND mailbox_id = p_mailbox_id FOR NO KEY UPDATE;
        IF FOUND THEN
          SELECT ce.recurrence_override INTO v_recurrence_override
          FROM calendar_events ce
          WHERE ce.id = v_id AND ce.calendar_id = v_event_cal_id
          FOR NO KEY UPDATE;

          IF NOT FOUND THEN
            v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
              jsonb_build_object('type', 'notFound'));
            CONTINUE;
          END IF;

          IF v_recurrence_override IS NOT NULL AND v_rrule IS NOT NULL THEN
            v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
              jsonb_build_object('type', 'invalidArguments', 'description', 'Detached occurrences cannot have a recurrence rule'));
            CONTINUE;
          END IF;

          UPDATE calendar_events ce SET
            title = COALESCE(v_patch->>'title', ce.title),
            description = COALESCE(v_patch->>'description', ce.description),
            location = COALESCE(v_patch->>'location', ce.location),
            color = COALESCE(v_patch->>'color', ce.color),
            start_at = COALESCE((v_patch->>'start')::TIMESTAMPTZ, ce.start_at),
            end_at = COALESCE((v_patch->>'end')::TIMESTAMPTZ, ce.end_at),
            all_day = COALESCE((v_patch->>'isAllDay')::BOOL, ce.all_day),
            timezone = CASE WHEN v_patch->>'timeZone' = '' THEN 'UTC'
                            ELSE COALESCE(v_patch->>'timeZone', ce.timezone) END,
            status = COALESCE(v_patch->>'status', ce.status),
            -- Omission keeps the rule. Null and blank strings clear it.
            rrule = CASE WHEN v_patch ? 'recurrenceRule' THEN v_rrule ELSE ce.rrule END,
            -- freeBusyStatus patch-present guard: only touch transp when the key is
            -- present (an unrelated update keeps the existing value). 'tentative' is
            -- driven by status, not transp, so it maps to OPAQUE here.
            transp = CASE WHEN v_patch ? 'freeBusyStatus'
              THEN (CASE WHEN v_patch->>'freeBusyStatus' = 'free' THEN 'TRANSPARENT' ELSE 'OPAQUE' END)
              ELSE ce.transp END,
            -- privacy patch-present guard: only touch classification when the key is present.
            classification = CASE WHEN v_patch ? 'privacy'
              THEN (CASE v_patch->>'privacy' WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END)
              ELSE ce.classification END,
            -- valarm patch-present guard: the client recomputes the absolute trigger on every
            -- edit (a start-time change must move the reminder), so an event edit always resends
            -- valarm; an unrelated patch (no 'valarm' key) keeps the existing reminder.
            valarm = CASE WHEN v_patch ? 'valarm' THEN v_patch->'valarm' ELSE ce.valarm END,
            -- Meet B1 Task 16 calendar hook: the ONLY client-reachable write to
            -- is_meeting/meeting_url is a {"isMeeting":false} patch, clearing
            -- both — design #15's "unchecking the toggle clears the event's
            -- is_meeting/meeting_url only; the meeting row survives (no delete
            -- route exists)". The client never sends isMeeting:true — that flag
            -- is set exclusively by meeting_create.sql's own stamp, never by
            -- this generic patch route, so a client can't spoof is_meeting=true
            -- for an event with no backing meeting.
            is_meeting = CASE WHEN v_patch ? 'isMeeting' AND NOT (v_patch->>'isMeeting')::bool
              THEN false ELSE ce.is_meeting END,
            meeting_url = CASE WHEN v_patch ? 'isMeeting' AND NOT (v_patch->>'isMeeting')::bool
              THEN NULL ELSE ce.meeting_url END,
            organizer_email = CASE WHEN v_patch ? 'organizer'
              THEN NULLIF(v_patch->'organizer'->>'email', '') ELSE ce.organizer_email END,
            organizer_name = CASE WHEN v_patch ? 'organizer'
              THEN NULLIF(v_patch->'organizer'->>'name', '') ELSE ce.organizer_name END,
            sequence = COALESCE((v_patch->>'sequence')::INT, ce.sequence),
            updated_at = now(),
            jmap_state = ce.jmap_state + 1,
            etag = generate_etag()
          FROM calendars c
          WHERE ce.id = v_id AND ce.calendar_id = v_event_cal_id
            AND c.id = ce.calendar_id AND c.mailbox_id = p_mailbox_id;

          IF FOUND THEN
            PERFORM notify_calendar_state(p_mailbox_id, v_id, v_event_cal_id, 'event_updated');
          END IF;
        END IF;
      END IF;

      v_updated := v_updated || to_jsonb(v_id);
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_update(bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_update(bigint,jsonb) TO setjoin_app, setjoin_worker;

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

-- The app can read its grants, but cannot row-lock another owner's grants
-- under RLS. Resolve the whole batch first, including aliases of one owner.
-- Only identities with a sending grant can add a foreign mailbox to the set.
CREATE OR REPLACE FUNCTION public.calendar_lock_delegate_grants(
  p_mailbox_id bigint, p_actor_user_id bigint, p_organizers text[]
) RETURNS TABLE (actor_mailbox_id bigint, grant_instances uuid[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_owners bigint[];
  v_locked bigint[];
BEGIN
  IF p_actor_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
     p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint) THEN
    RAISE EXCEPTION 'Invalid calendar actor' USING ERRCODE = '42501';
  END IF;
  SELECT m.id INTO actor_mailbox_id FROM public.mailboxes m
   WHERE m.user_id = p_actor_user_id AND m.is_primary AND m.enabled;
  IF NOT public.rls_caller_is_privileged() AND p_mailbox_id IS DISTINCT FROM actor_mailbox_id
     AND public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'Invalid calendar mailbox' USING ERRCODE = '42501';
  END IF;

  v_owners := ARRAY(
    SELECT DISTINCT ri.primary_mailbox
      FROM unnest(p_organizers) AS o(email)
      CROSS JOIN LATERAL public.resolve_identity(o.email) ri
     WHERE ri.user_id <> p_actor_user_id
       AND p_mailbox_id IN (actor_mailbox_id, ri.primary_mailbox)
       AND EXISTS (SELECT 1 FROM public.mailbox_delegates d
                    WHERE d.mailbox_id = ri.primary_mailbox AND d.user_id = p_actor_user_id
                      AND d.permission IN ('send_as','send_on_behalf'))
  );

  v_locked := ARRAY(
    SELECT m.id FROM public.mailboxes m
     WHERE m.id IN (p_mailbox_id, actor_mailbox_id) OR m.id = ANY(v_owners)
     ORDER BY m.id FOR SHARE
  );
  IF (p_mailbox_id = ANY(v_locked)) IS NOT TRUE THEN
    RAISE EXCEPTION 'Calendar mailbox unavailable' USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;
  IF (actor_mailbox_id = ANY(v_locked)) IS NOT TRUE THEN
    actor_mailbox_id := NULL;
  END IF;
  grant_instances := ARRAY(
    SELECT d.grant_instance FROM public.mailbox_delegates d
     WHERE d.mailbox_id = ANY(v_owners) AND d.mailbox_id = ANY(v_locked)
       AND d.user_id = p_actor_user_id
       AND d.permission IN ('manage_calendar','full_access','send_as','send_on_behalf')
     ORDER BY d.mailbox_id, d.permission FOR SHARE
  );
  RETURN NEXT;
END;
$$;

ALTER FUNCTION public.calendar_lock_delegate_grants(bigint,bigint,text[]) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_lock_delegate_grants(bigint,bigint,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_lock_delegate_grants(bigint,bigint,text[]) TO setjoin_app, setjoin_worker;

-- Called after locking the calendars but before locking any events. Only
-- grant instances from the earlier lock pass may authorize this invitation.
CREATE OR REPLACE FUNCTION public.calendar_delegate_invitation(
  p_mailbox_id bigint, p_calendar_id bigint, p_actor_user_id bigint,
  p_organizer text, p_mode text, p_actor_mailbox_id bigint, p_grants uuid[]
) RETURNS TABLE (organizer_name text, sent_by text, permission text, grant_instance uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor public.mailboxes%ROWTYPE;
  v_owner bigint;
  v_name text;
BEGIN
  IF p_actor_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
     p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint) THEN
    RETURN;
  END IF;
  SELECT m.* INTO v_actor FROM public.mailboxes m
   WHERE m.id = p_actor_mailbox_id AND m.user_id = p_actor_user_id AND m.is_primary AND m.enabled
     AND public.mailbox_lifecycle_access_allowed(m.id)
     AND EXISTS (SELECT 1 FROM public.resolve_identity(m.email) ri
                  WHERE ri.user_id = p_actor_user_id AND ri.primary_mailbox = m.id);
  IF NOT FOUND THEN RETURN; END IF;

  SELECT m.id, COALESCE(u.display_name, m.display_name) INTO v_owner, v_name
    FROM public.resolve_identity(p_organizer) ri
    JOIN public.mailboxes m ON m.id = ri.primary_mailbox AND m.user_id = ri.user_id
    JOIN public.users u ON u.id = ri.user_id AND u.enabled
   WHERE ri.user_id <> p_actor_user_id AND m.enabled AND m.is_primary
     AND public.mailbox_lifecycle_access_allowed(m.id)
     AND p_mailbox_id IN (m.id, v_actor.id)
     AND EXISTS (SELECT 1 FROM public.calendars c
                  WHERE c.id = p_calendar_id AND c.mailbox_id = p_mailbox_id);
  IF NOT FOUND THEN RETURN; END IF;

  -- A calendar-specific grant applies only to that organizer's calendar.
  -- A delegate keeping the event on their own calendar needs mailbox-wide
  -- calendar authority on the organizer as well as a sending grant.
  PERFORM 1 FROM public.calendar_acls a
   WHERE p_mailbox_id = v_owner AND a.calendar_id = p_calendar_id
     AND a.user_id = p_actor_user_id AND a.permission IN ('write','admin')
   FOR SHARE;
  IF NOT FOUND AND NOT EXISTS (
    SELECT 1 FROM public.mailbox_delegates d
     WHERE d.mailbox_id = v_owner AND d.user_id = p_actor_user_id
       AND d.permission IN ('manage_calendar','full_access')
       AND d.grant_instance = ANY(p_grants)
  ) THEN
    RETURN;
  END IF;

  RETURN QUERY
    SELECT v_name, CASE WHEN d.permission = 'send_on_behalf' THEN v_actor.email END,
           d.permission, d.grant_instance
      FROM public.mailbox_delegates d
     WHERE d.mailbox_id = v_owner AND d.user_id = p_actor_user_id
       AND d.permission IN ('send_as','send_on_behalf')
       AND (p_mode IS NULL OR d.permission = p_mode)
       AND d.grant_instance = ANY(p_grants)
     ORDER BY CASE d.permission WHEN 'send_as' THEN 0 ELSE 1 END
     LIMIT 1;
END;
$$;

ALTER FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text,bigint,uuid[]) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text,bigint,uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text,bigint,uuid[]) TO setjoin_app, setjoin_worker;

-- Preserve the standalone five-argument entry point on reducer reload.
-- Batch callers already own the locks and use the overload above.
CREATE OR REPLACE FUNCTION public.calendar_delegate_invitation(
  p_mailbox_id bigint, p_calendar_id bigint, p_actor_user_id bigint,
  p_organizer text, p_mode text
) RETURNS TABLE (organizer_name text, sent_by text, permission text, grant_instance uuid)
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor_mbox bigint;
  v_grants uuid[];
BEGIN
  SELECT g.actor_mailbox_id, g.grant_instances INTO STRICT v_actor_mbox, v_grants
    FROM public.calendar_lock_delegate_grants(p_mailbox_id, p_actor_user_id, ARRAY[p_organizer]) g;
  PERFORM 1 FROM public.calendars c
   WHERE c.id = p_calendar_id AND c.mailbox_id = p_mailbox_id ORDER BY c.id FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  RETURN QUERY SELECT d.* FROM public.calendar_delegate_invitation(
    p_mailbox_id, p_calendar_id, p_actor_user_id, p_organizer, p_mode, v_actor_mbox, v_grants) d;
END;
$$;

ALTER FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_delegate_invitation(bigint,bigint,bigint,text,text) TO setjoin_app, setjoin_worker;

-- jmap_calendar_event_set_create_with_replace: shared invoker core for event
-- creation with an optional server-generated replacement plan (no defaults).
-- When p_replace_map is NULL or '{}', ordinary create and worker callers retain
-- their existing behavior. When populated, actor/mailbox GUCs, personal mailbox
-- ownership, map structure, and target calendar ownership are validated before
-- entering the per-item subtransaction loop, and each matched UID group is
-- deleted inside the same item savepoint as its replacement INSERT.
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_create_with_replace(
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
  v_target          public.mailboxes%ROWTYPE;
  v_invited         BOOLEAN;
  v_organizer       TEXT;
  v_organizer_name  TEXT;
  v_organizers      TEXT[];
  v_actor_mbox      BIGINT;
  v_grants          UUID[];
  v_calendar_ids    BIGINT[];
  v_default_id      BIGINT;
  v_delegates       JSONB;
  v_delegate        JSONB;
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

    PERFORM 1 FROM public.mailboxes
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

    PERFORM 1 FROM public.calendars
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

  IF NOT public.rls_caller_is_privileged() AND
     (p_actor_id IS NULL OR p_actor_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint
      OR public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE) THEN
    RAISE EXCEPTION 'Invalid calendar actor' USING ERRCODE = '42501';
  END IF;
  SELECT array_agg(DISTINCT e.obj->>'delegatedFrom') INTO v_organizers
    FROM jsonb_each(p_creates) e(k, obj)
   WHERE NULLIF(e.obj->>'delegatedFrom', '') IS NOT NULL;
  IF v_organizers IS NOT NULL AND p_actor_id IS NOT NULL THEN
    SELECT g.actor_mailbox_id, g.grant_instances INTO STRICT v_actor_mbox, v_grants
      FROM public.calendar_lock_delegate_grants(p_mailbox_id, p_actor_id, v_organizers) g;
    SELECT m.* INTO v_target FROM public.mailboxes m
     WHERE m.id = p_mailbox_id AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id);
  ELSE
    SELECT m.* INTO v_target FROM public.mailboxes m
     WHERE m.id = p_mailbox_id AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
     FOR KEY SHARE;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar mailbox unavailable' USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;
  -- Freeze the default and the complete set of owned calendars. A newly
  -- visible calendar must not introduce another lock inside the item loop.
  SELECT array_agg(id), min(id) FILTER (WHERE is_default)
    INTO v_calendar_ids, v_default_id
    FROM (
      SELECT c.id, c.is_default FROM public.calendars c
       WHERE c.mailbox_id = p_mailbox_id AND (
         c.id = v_replace_cal_id OR c.id IN (
           SELECT CASE WHEN (e.obj->>'calendarId') ~ '^[0-9]{1,18}$'
             THEN (e.obj->>'calendarId')::BIGINT END
           FROM jsonb_each(p_creates) e(k, obj)
         ) OR (c.is_default AND EXISTS (
           SELECT 1 FROM jsonb_each(p_creates) e(k, obj)
           WHERE NULLIF(e.obj->>'calendarId', '') IS NULL
         )))
       ORDER BY c.id FOR NO KEY UPDATE
    ) locked;

  -- Finish all ACL locks before the first replacement DELETE or event INSERT.
  IF cardinality(v_grants) > 0 THEN
    SELECT jsonb_object_agg(e.k, to_jsonb(d)) INTO v_delegates
      FROM (
        SELECT k, obj, CASE WHEN obj->>'calendarId' IS NULL THEN v_default_id
                            WHEN obj->>'calendarId' ~ '^[0-9]{1,18}$' THEN (obj->>'calendarId')::bigint
                       END AS calendar_id
          FROM jsonb_each(p_creates) items(k, obj)
         WHERE NULLIF(obj->>'delegatedFrom', '') IS NOT NULL
         ORDER BY calendar_id
      ) e
      CROSS JOIN LATERAL public.calendar_delegate_invitation(
        p_mailbox_id, e.calendar_id, p_actor_id, e.obj->>'delegatedFrom',
        e.obj->>'delegateMode', v_actor_mbox, v_grants) d
     WHERE e.calendar_id = ANY(v_calendar_ids);
  END IF;
  v_old_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    v_in_delete_phase := FALSE;
    v_did_replace := FALSE;
    BEGIN
      v_calendar_id := COALESCE((v_obj->>'calendarId')::BIGINT, v_default_id);

      IF v_calendar_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'No default calendar'));
        CONTINUE;
      END IF;

      IF (v_calendar_id = ANY(v_calendar_ids)) IS NOT TRUE THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Calendar not found'));
        CONTINUE;
      END IF;

      -- Resolve the organizer independently for each invitation in a batch.
      v_invited := CASE WHEN jsonb_typeof(v_obj->'attendees') = 'array'
        THEN jsonb_array_length(v_obj->'attendees') > 0 ELSE false END;
      v_delegated_from := NULLIF(v_obj->>'delegatedFrom', '');
      v_organizer := NULLIF(v_obj#>>'{organizer,email}', '');
      v_organizer_name := NULLIF(v_obj#>>'{organizer,name}', '');
      IF v_delegated_from IS NOT NULL THEN
        v_delegate := v_delegates->v_key;
        IF v_delegate IS NULL OR v_obj->>'privacy' IN ('private','secret') THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'forbidden', 'description', 'Calendar delegation unavailable'));
          CONTINUE;
        END IF;
        v_organizer := v_delegated_from;
        v_organizer_name := v_delegate->>'organizer_name';
      ELSIF v_target.user_id IS DISTINCT FROM p_actor_id OR v_obj->>'delegateMode' IS NOT NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key, jsonb_build_object('type','forbidden'));
        CONTINUE;
      ELSIF v_invited THEN
        SELECT m.email, COALESCE(u.display_name,m.display_name) INTO v_organizer, v_organizer_name
          FROM public.mailboxes m JOIN public.users u ON u.id = m.user_id AND u.enabled
         WHERE m.id = p_mailbox_id AND m.user_id = p_actor_id AND m.enabled
           AND EXISTS (SELECT 1 FROM public.resolve_identity(m.email) ri
                        WHERE ri.user_id = p_actor_id AND ri.primary_mailbox = m.id);
        IF NOT FOUND THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key, jsonb_build_object('type','forbidden'));
          CONTINUE;
        END IF;
      END IF;

      -- Reject unsupported RRULE frequencies / sub-day / Easter parts at create time.
      v_rrule_err := public.validate_rrule(v_obj->>'recurrenceRule');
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
        DELETE FROM public.calendar_events ce
        USING public.calendars c
        WHERE ce.calendar_id = c.id
          AND c.id = v_replace_cal_id
          AND c.mailbox_id = p_mailbox_id
          AND ce.uid = v_uid
          AND ce.id = ANY(v_orig_ids);
        v_in_delete_phase := FALSE;
        v_did_replace := TRUE;
      END IF;

      INSERT INTO public.calendar_events (
        calendar_id, uid, title, description, location, color,
        start_at, end_at, all_day, timezone, status, transp, classification,
        valarm, rrule, is_meeting, organizer_email, organizer_name, sequence, etag, jmap_state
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
        v_invited, v_organizer, v_organizer_name,
        COALESCE((v_obj->>'sequence')::INT, 0),
        public.generate_etag(),
        -- Per-row jmap_state must be monotonic within the mailbox: a literal 1 does
        -- not advance MAX(calendar_events.jmap_state) once the mailbox holds events
        -- past state 1 (event_query/itip read that MAX), so a state-polling reader
        -- would miss the create. Stamp MAX+1 (mirrors the jmap_task create fix).
        (SELECT COALESCE(MAX(ce2.jmap_state), 0) + 1
           FROM public.calendar_events ce2
           JOIN public.calendars c2 ON c2.id = ce2.calendar_id
          WHERE c2.mailbox_id = p_mailbox_id)
      )
      RETURNING id INTO v_event_id;

      IF v_delegated_from IS NOT NULL THEN
        INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
        VALUES (p_mailbox_id, p_actor_id, 'calendar_delegated_create', jsonb_build_object(
          'calendarId', v_calendar_id, 'eventId', v_event_id, 'organizerEmail', v_organizer,
          'mode', v_delegate->>'permission', 'grantInstance', v_delegate->>'grant_instance',
          'sentBy', v_delegate->>'sent_by'));
      END IF;

      -- Insert attendees if provided
      IF jsonb_typeof(v_obj->'attendees') = 'array' THEN
        FOR v_attendee IN SELECT * FROM jsonb_array_elements(v_obj->'attendees')
        LOOP
          INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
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
      PERFORM public.notify_calendar_state(p_mailbox_id, v_event_id, v_calendar_id, 'event_created');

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

  v_new_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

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

-- V035 replacements for the JMAP invitation path. Install these together
-- with the create reducer so the queue sees the same delegation evidence.
-- Finalize each creation from its own stored organizer and delegate evidence.
-- The two organizer parameters remain for callers using the original signature.
CREATE OR REPLACE FUNCTION public.calendar_finalize_create_invites(
  p_mailbox_id bigint, p_created_event_ids bigint[],
  p_organizer_email text, p_organizer_name text DEFAULT ''
) RETURNS SETOF jsonb LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT jsonb_build_object(
    'eventId', e.id::text, 'calendarId', c.id::text, 'uid', e.uid,
    'title', e.title, 'description', e.description, 'location', e.location,
    'start', to_char(e.start_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'end', to_char(e.end_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'allDay', e.all_day, 'timezone', e.timezone, 'status', e.status,
    'sequence', e.sequence, 'rrule', e.rrule, 'method', 'REQUEST',
    'organizerEmail', e.organizer_email, 'organizerName', COALESCE(e.organizer_name,''),
    'sentBy', delegation.details->>'sentBy', 'attendees', roster.attendees)
  FROM unnest(p_created_event_ids) WITH ORDINALITY AS created(id, ord)
  JOIN public.calendar_events e ON e.id = created.id
  JOIN public.calendars c ON c.id = e.calendar_id AND c.mailbox_id = p_mailbox_id
  JOIN public.mailboxes m ON m.id = c.mailbox_id AND m.enabled
  LEFT JOIN LATERAL (
    SELECT l.details FROM public.mailbox_audit_log l
     WHERE l.mailbox_id = p_mailbox_id AND l.occurred_at >= e.created_at
       AND l.action = 'calendar_delegated_create'
       AND (l.actor_user_id = NULLIF(current_setting('app.current_user_id',true),'')::bigint
            OR (public.rls_caller_is_privileged() AND NULLIF(current_setting('app.current_user_id',true),'') IS NULL))
       AND l.details @> jsonb_build_object('calendarId', c.id, 'eventId', e.id,
                                         'organizerEmail', e.organizer_email)
     ORDER BY l.occurred_at DESC, l.id DESC LIMIT 1
  ) delegation ON true
  CROSS JOIN LATERAL (
    SELECT jsonb_agg(jsonb_build_object(
      'email', a.email, 'name', a.name, 'role', a.role,
      'participationStatus', a.status, 'expectReply', a.rsvp
    ) ORDER BY a.id) AS attendees
    FROM public.event_attendees a WHERE a.event_id = e.id
    HAVING bool_or(lower(a.email) <> lower(e.organizer_email))
  ) roster
  WHERE e.is_meeting AND e.recurrence_override IS NULL
    AND (delegation.details IS NOT NULL OR (
      lower(e.organizer_email) = lower(m.email)
      AND (m.user_id = NULLIF(current_setting('app.current_user_id',true),'')::bigint
           OR public.rls_caller_is_privileged())))
  ORDER BY created.ord;
$$;

REVOKE ALL ON FUNCTION public.calendar_finalize_create_invites(bigint,bigint[],text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_finalize_create_invites(bigint,bigint[],text,text) TO setjoin_app, setjoin_worker;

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

-- jmap_calendar_event_set_create: insert new events (thin wrapper with no replacement plan).
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_create(
  p_mailbox_id  BIGINT,
  p_actor_id    BIGINT,
  p_actor_email TEXT,
  p_creates     JSONB
) RETURNS JSONB
LANGUAGE sql
SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT public.jmap_calendar_event_set_create_with_replace(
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
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_query(
  p_mailbox_id  BIGINT,
  p_filter      JSONB DEFAULT NULL,
  p_sort        JSONB DEFAULT NULL,
  p_position    INT   DEFAULT 0,
  p_limit       INT   DEFAULT 50
) RETURNS JSONB SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_state       BIGINT;
  v_ids         TEXT[];  -- JMAP Id[] is strings; numeric ids 400 in CalendarEvent/get ([]string)
  v_total       INT;
  v_where       TEXT := 'c.mailbox_id = $1';
  v_order       TEXT := 'ce.start_at DESC';
BEGIN
  v_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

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

  EXECUTE format('SELECT COUNT(*) FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id WHERE %s', v_where)
    INTO v_total USING p_mailbox_id;

  EXECUTE format(
    'SELECT array_agg(id::TEXT) FROM (
      SELECT ce.id FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id WHERE %s ORDER BY %s LIMIT %s OFFSET %s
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
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_old_state   BIGINT;
  v_new_state   BIGINT;
  v_event_cal_id BIGINT;
  v_calendar_ids BIGINT[];
  v_recurrence_override TIMESTAMPTZ;
  v_rrule       TEXT;
  v_rrule_err   TEXT;
BEGIN
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  v_calendar_ids := ARRAY(
    SELECT c.id FROM public.calendars c
     WHERE c.mailbox_id = p_mailbox_id AND EXISTS (
       SELECT 1 FROM public.calendar_events ce
        WHERE ce.calendar_id = c.id AND ce.id IN (
          SELECT k::BIGINT FROM jsonb_object_keys(p_updates) AS k
        )
     )
     ORDER BY c.id FOR NO KEY UPDATE
  );
  v_old_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      v_rrule := NULLIF(btrim(v_patch->>'recurrenceRule', E' \t\r\n'), '');
      IF v_patch ? 'recurrenceRule' THEN
        v_rrule_err := public.validate_rrule(v_rrule);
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

      SELECT ce.calendar_id, ce.recurrence_override INTO v_event_cal_id, v_recurrence_override
      FROM public.calendar_events ce
      JOIN public.calendars c ON c.id = ce.calendar_id
      WHERE ce.id = v_id AND c.mailbox_id = p_mailbox_id AND c.id = ANY(v_calendar_ids)
      FOR NO KEY UPDATE OF ce;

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

      UPDATE public.calendar_events ce SET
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
        -- Invitations and meeting_create can set the meeting flag.
        -- A generic patch can only clear it and the associated URL.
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
        etag = public.generate_etag()
      FROM public.calendars c
      WHERE ce.id = v_id AND ce.calendar_id = v_event_cal_id
        AND c.id = ce.calendar_id AND c.mailbox_id = p_mailbox_id;

      IF FOUND THEN
        PERFORM public.notify_calendar_state(p_mailbox_id, v_id, v_event_cal_id, 'event_updated');
      END IF;

      v_updated := v_updated || to_jsonb(v_id);
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  v_new_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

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

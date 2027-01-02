-- Apply one complete Webcal snapshot. The worker commits its conditional
-- HTTP validators in this same transaction, only for the original claim.
-- Count changed resources (UIDs), not the number of detached rows touched.
CREATE OR REPLACE FUNCTION public.calendar_subscription_refresh(
  p_subscription_id BIGINT,
  p_calendar_id     BIGINT,
  p_events          JSONB
) RETURNS JSONB LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
  v_mailbox_id BIGINT;
  v_user_id BIGINT;
  v_master JSONB;
  v_item JSONB;
  v_uid TEXT;
  v_rule TEXT;
  v_detached JSONB;
  v_exdates TIMESTAMPTZ[];
  v_slots TIMESTAMPTZ[];
  v_moves TIMESTAMPTZ[];
  v_slot TIMESTAMPTZ;
  v_old public.calendar_events%ROWTYPE;
  v_next public.calendar_events%ROWTYPE;
  v_changed BOOLEAN;
  v_added INT := 0;
  v_updated INT := 0;
  v_deleted INT := 0;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'Subscription refresh requires a worker' USING ERRCODE = '42501';
  END IF;
  IF jsonb_typeof(p_events) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'Expected a complete subscription snapshot'
      USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
  END IF;

  -- Lock in the same order as unsubscribe and DAV. A delete that wins
  -- while we wait must defeat refresh before even the first event write.
  SELECT m.id, m.user_id INTO v_mailbox_id, v_user_id
    FROM public.calendar_subscriptions s
    JOIN public.calendars c ON c.id = s.calendar_id
    JOIN public.mailboxes m ON m.id = c.mailbox_id AND m.user_id = s.user_id
   WHERE s.id = p_subscription_id AND s.calendar_id = p_calendar_id
     FOR KEY SHARE OF m;
  IF FOUND THEN
    PERFORM 1 FROM public.calendars
     WHERE id = p_calendar_id AND mailbox_id = v_mailbox_id FOR NO KEY UPDATE;
  END IF;
  IF FOUND THEN
    PERFORM 1 FROM public.calendar_subscriptions s
      JOIN public.calendars c ON c.id = s.calendar_id AND c.mailbox_id = v_mailbox_id
      JOIN public.mailboxes m ON m.id = c.mailbox_id AND m.user_id = s.user_id
     WHERE s.id = p_subscription_id AND s.calendar_id = p_calendar_id
       AND s.user_id = v_user_id FOR UPDATE OF s;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Subscription not found or calendar does not belong to it'
      USING ERRCODE = 'BZ118',
            HINT = jsonb_build_object('type', 'notFound', 'subscription_id', p_subscription_id,
                                      'calendar_id', p_calendar_id)::text;
  END IF;

  -- Retain the last plain component for duplicate non-recurring UIDs.
  -- A series must have exactly one unambiguous master.
  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_events) AS e(item)
     WHERE jsonb_typeof(item->'uid') IS DISTINCT FROM 'string'
        OR btrim(item->>'uid') = '' OR item ? 'recurrenceId'
        OR (item ? 'detached' AND jsonb_typeof(item->'detached') <> 'array')
        OR (item ? 'exdates' AND jsonb_typeof(item->'exdates') <> 'array')
     ) OR EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_events) AS e(item)
     GROUP BY item->>'uid' HAVING count(*) > 1 AND
       bool_or(nullif(item->>'recurrenceRule', '') IS NOT NULL OR item ?| ARRAY['detached','exdates'])
  ) THEN
    RAISE EXCEPTION 'Invalid subscription master'
      USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
  END IF;

  FOR v_master IN
    SELECT DISTINCT ON (item->>'uid') item
      FROM jsonb_array_elements(p_events) WITH ORDINALITY AS e(item, pos)
     ORDER BY item->>'uid', pos DESC
  LOOP
    v_uid := v_master->>'uid';
    v_rule := v_master->>'recurrenceRule';
    v_detached := coalesce(v_master->'detached', '[]'::jsonb);
    IF length(v_rule) > 4096 OR public.validate_rrule(v_rule) IS NOT NULL
       OR jsonb_array_length(v_detached) > 4096
       OR jsonb_array_length(v_master->'exdates') > 4096
       OR (coalesce(v_rule, '') = '' AND
           (v_detached <> '[]'::jsonb OR jsonb_array_length(v_master->'exdates') > 0))
       OR EXISTS (
         SELECT 1 FROM jsonb_array_elements(v_detached) AS d(item)
          WHERE item->>'uid' IS DISTINCT FROM v_uid
             OR item ?| ARRAY['detached','exdates']
             OR nullif(item->>'recurrenceRule', '') IS NOT NULL
             OR item->>'recurrenceId' IS NULL
       ) THEN
      RAISE EXCEPTION 'Invalid subscription series'
        USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
    END IF;

    -- As in calendar_recurrence.sql, every original slot is an EXDATE.
    -- Only live exceptions have an override. A cancelled move removes it.
    SELECT array_agg(DISTINCT slot),
           array_agg(slot) FILTER (WHERE status IS DISTINCT FROM 'cancelled')
      INTO v_slots, v_moves
      FROM (SELECT (item->>'recurrenceId')::timestamptz AS slot, lower(item->>'status') AS status
              FROM jsonb_array_elements(v_detached) AS d(item)) AS instances;
    SELECT array_agg(DISTINCT slot ORDER BY slot) INTO v_exdates
      FROM (
        SELECT value::timestamptz AS slot FROM jsonb_array_elements_text(v_master->'exdates')
        UNION ALL SELECT unnest(v_slots)
      ) AS exclusions;
    IF cardinality(v_slots) <> jsonb_array_length(v_detached)
       OR cardinality(v_exdates) > 4096
       OR EXISTS (SELECT 1 FROM unnest(v_exdates) AS d(slot)
                   WHERE slot IS NULL OR NOT isfinite(slot) OR slot = '0001-01-01 00:00Z')
       OR (nullif(v_rule, '') IS NOT NULL AND v_master->>'start' IS NULL) THEN
      RAISE EXCEPTION 'Invalid subscription recurrence dates'
        USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
    END IF;

    DELETE FROM public.calendar_events
     WHERE calendar_id = p_calendar_id AND uid = v_uid
       AND recurrence_override IS NOT NULL
       AND NOT (recurrence_override = ANY(coalesce(v_moves, '{}'::timestamptz[])));
    v_changed := FOUND;

    -- Process the master last so an override-only edit rotates its ETag
    -- exactly once. No-op rows keep their IDs, timestamps and journal state.
    FOR v_item, v_slot IN
      SELECT item, (item->>'recurrenceId')::timestamptz AS slot
        FROM jsonb_array_elements(v_detached) AS d(item)
       WHERE lower(item->>'status') IS DISTINCT FROM 'cancelled'
      UNION ALL SELECT v_master, NULL::timestamptz
      ORDER BY slot NULLS LAST
    LOOP
      SELECT * INTO v_old FROM public.calendar_events
       WHERE calendar_id = p_calendar_id AND uid = v_uid
         AND recurrence_override IS NOT DISTINCT FROM v_slot FOR UPDATE;
      v_next := v_old;
      v_next.title := coalesce(nullif(v_item->>'title', ''), '(untitled)');
      v_next.description := v_item->>'description';
      v_next.location := v_item->>'location';
      v_next.all_day := coalesce((v_item->>'isAllDay')::boolean, false);
      v_next.timezone := v_item->>'timeZone';
      v_next.status := coalesce(nullif(lower(v_item->>'status'), ''), 'confirmed');
      v_next.start_at := (v_item->>'start')::timestamptz;
      v_next.end_at := (v_item->>'end')::timestamptz;
      IF v_slot IS NULL THEN
        v_next.rrule := v_rule;
        v_next.exdate := v_exdates;
        -- Preserve the existing feed contract for omitted plain-event dates.
        IF nullif(v_rule, '') IS NULL THEN
          v_next.start_at := coalesce(v_next.start_at, v_old.start_at);
          v_next.end_at := coalesce(v_next.end_at, v_old.end_at);
        END IF;
      ELSE
        v_next.parent_event_uid := v_uid;
        v_next.rrule := NULL;
        v_next.exdate := NULL;
        v_next.end_at := coalesce(v_next.end_at, v_next.start_at +
          ((v_master->>'end')::timestamptz - (v_master->>'start')::timestamptz));
      END IF;
      IF NOT isfinite(v_next.start_at) OR NOT isfinite(v_next.end_at)
         OR (nullif(v_rule, '') IS NOT NULL AND v_next.end_at < v_next.start_at)
         OR (v_slot IS NOT NULL AND (v_next.end_at > v_next.start_at) IS NOT TRUE) THEN
        RAISE EXCEPTION 'Invalid subscription occurrence timing'
          USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
      END IF;

      IF v_old.id IS NULL THEN
        INSERT INTO public.calendar_events (
          calendar_id, uid, title, description, location, all_day, timezone,
          rrule, exdate, start_at, end_at, status, parent_event_uid, recurrence_override, etag
        ) VALUES (
          p_calendar_id, v_uid, v_next.title, v_next.description, v_next.location,
          v_next.all_day, v_next.timezone, v_next.rrule, v_next.exdate, v_next.start_at,
          v_next.end_at, v_next.status, v_next.parent_event_uid, v_slot, public.generate_etag()
        );
        v_changed := true;
        IF v_slot IS NULL THEN v_added := v_added + 1; END IF;
      ELSIF v_next IS DISTINCT FROM v_old OR nullif(btrim(v_old.etag), '') IS NULL
            OR (v_slot IS NULL AND v_changed) THEN
        UPDATE public.calendar_events
           SET title = v_next.title, description = v_next.description, location = v_next.location,
               all_day = v_next.all_day, timezone = v_next.timezone, rrule = v_next.rrule,
               exdate = v_next.exdate, start_at = v_next.start_at, end_at = v_next.end_at,
               status = v_next.status, parent_event_uid = v_next.parent_event_uid,
               etag = public.generate_etag(), updated_at = now(), jmap_state = jmap_state + 1
         WHERE id = v_old.id AND calendar_id = p_calendar_id AND uid = v_uid
           AND recurrence_override IS NOT DISTINCT FROM v_slot;
        v_changed := true;
        IF v_slot IS NULL THEN v_updated := v_updated + 1; END IF;
      END IF;
    END LOOP;
  END LOOP;

  WITH gone AS (
    DELETE FROM public.calendar_events ce
     WHERE ce.calendar_id = p_calendar_id
       AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(p_events) AS e(item)
                        WHERE item->>'uid' = ce.uid)
     RETURNING uid
  )
  SELECT count(DISTINCT uid) INTO v_deleted FROM gone;

  IF v_added > 0 OR v_updated > 0 OR v_deleted > 0 THEN
    PERFORM public.notify_calendar_state(v_mailbox_id, NULL, p_calendar_id, 'events_synced');
    PERFORM public.journal_resync(v_mailbox_id, 'CalendarEvent');
  END IF;
  RETURN jsonb_build_object('calendarId', p_calendar_id::text, 'added', v_added,
                            'updated', v_updated, 'deleted', v_deleted);
EXCEPTION WHEN data_exception THEN
  RAISE EXCEPTION 'Invalid subscription event data'
    USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
END;
$$;

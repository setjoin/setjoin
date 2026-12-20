-- calendar_import_ics.sql: import a batch of already-parsed iCal events (the Go
-- gateway parses the uploaded .ics bytes with the caldav parser and hands the
-- events in as a JSON array) into ONE calendar the caller owns.
--
-- OWNERSHIP (the whole point of this reducer): the target calendar is verified to
-- belong to the caller BEFORE any insert, and EACH event is routed through the
-- existing jmap_calendar_event_set_create path — so RLS scope, the
-- jmap_calendar_state bump, and notify_calendar_state all come for free. This is
-- deliberately NOT a raw INSERT (the migration.insertCalendarEvent path bypasses
-- all three and takes a calendarId with no ownership check — an import endpoint
-- must never expose that).
--
-- Conflict strategy (per UID, within the target calendar):
--   * skip      — a UID that already exists is left untouched (counted skipped).
--   * overwrite — atomically replace the existing UID group (master + overrides)
--                 inside the same per-item savepoint as its replacement insert.
--   * rename    — suffix the incoming UID until unique (keeps both copies).
--
-- Errors: BZ113 = the target calendar is missing / not owned, or the request is
-- malformed (bad strategy / p_events not an array). Never a raw ownership bypass.
CREATE OR REPLACE FUNCTION calendar_import_ics(
  p_mailbox_id  BIGINT,
  p_actor_id    BIGINT,
  p_actor_email TEXT,
  p_calendar_id BIGINT,
  p_events      JSONB,
  p_strategy    TEXT DEFAULT 'skip'
) RETURNS JSONB AS $$
DECLARE
  v_strategy       TEXT  := lower(COALESCE(p_strategy, 'skip'));
  v_elem           JSONB;
  v_uid            TEXT;
  v_creates        JSONB := '{}'::JSONB;
  v_replace_by_uid JSONB := '{}'::JSONB;
  v_replace_map    JSONB := '{}'::JSONB;
  v_orig_ids       JSONB;
  v_idx            INT   := 0;
  v_skipped        INT   := 0;
  v_imported       INT   := 0;
  v_res            JSONB;
  v_errors         JSONB := '{}'::JSONB;
BEGIN
  IF v_strategy NOT IN ('skip', 'overwrite', 'rename') THEN
    RAISE EXCEPTION 'Invalid conflict strategy: %', p_strategy
      USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  -- R3 ownership: the target calendar MUST belong to the caller. Checked up front,
  -- before any row is written — a foreign calendar id is rejected, never inserted.
  PERFORM 1 FROM calendars WHERE id = p_calendar_id AND mailbox_id = p_mailbox_id FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found or not owned'
      USING ERRCODE = 'BZ113',
            HINT = jsonb_build_object('type','notFound','calendar_id',p_calendar_id)::TEXT;
  END IF;

  IF jsonb_typeof(p_events) <> 'array' THEN
    RAISE EXCEPTION 'events must be a JSON array'
      USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
  END IF;

  FOR v_elem IN SELECT * FROM jsonb_array_elements(p_events)
  LOOP
    v_uid := COALESCE(NULLIF(v_elem->>'uid', ''), gen_random_uuid()::TEXT);

    IF EXISTS (SELECT 1 FROM calendar_events WHERE calendar_id = p_calendar_id AND uid = v_uid) THEN
      IF v_strategy = 'skip' THEN
        v_skipped := v_skipped + 1;
        CONTINUE;
      ELSIF v_strategy = 'overwrite' THEN
        -- Snapshot the complete original UID row-ID group (master + overrides)
        -- once per UID so replacement executes inside the per-item savepoint.
        IF NOT (v_replace_by_uid ? v_uid) THEN
          SELECT jsonb_agg(ce.id ORDER BY ce.id) INTO v_orig_ids
          FROM calendar_events ce
          JOIN calendars c ON c.id = ce.calendar_id
          WHERE ce.calendar_id = p_calendar_id
            AND c.mailbox_id = p_mailbox_id
            AND ce.uid = v_uid;
          IF v_orig_ids IS NOT NULL THEN
            v_replace_by_uid := v_replace_by_uid || jsonb_build_object(v_uid, v_orig_ids);
          END IF;
        END IF;
      ELSE  -- rename: keep both — suffix until unique
        WHILE EXISTS (SELECT 1 FROM calendar_events WHERE calendar_id = p_calendar_id AND uid = v_uid) LOOP
          v_uid := v_uid || '-imported';
        END LOOP;
      END IF;
    END IF;

    -- Force the target calendar id + resolved uid onto the event object (never trust a
    -- client-supplied calendarId), then stage it for the set_create loop.
    v_creates := v_creates || jsonb_build_object(
      v_idx::TEXT,
      v_elem || jsonb_build_object('calendarId', p_calendar_id, 'uid', v_uid));
    v_idx := v_idx + 1;
  END LOOP;

  IF v_creates <> '{}'::JSONB THEN
    IF v_replace_by_uid <> '{}'::JSONB THEN
      v_replace_map := jsonb_build_object('calendarId', p_calendar_id, 'byUid', v_replace_by_uid);
    END IF;

    -- Route every staged event through the ownership+state+notify create path,
    -- passing any server-captured overwrite replacement plan separately.
    v_res := jmap_calendar_event_set_create_with_replace(
      p_mailbox_id, p_actor_id, p_actor_email, v_creates, v_replace_map
    );
    v_imported := (SELECT count(*)::INT FROM jsonb_object_keys(COALESCE(v_res->'created', '{}'::JSONB)));
    v_errors   := COALESCE(v_res->'notCreated', '{}'::JSONB);

    -- A4/F4 coarse-path sentinel: emit for non-overwrite imports as before, and
    -- for overwrite only when at least one replacement/create actually committed
    -- (all-failed overwrites must leave state, journal, and notifications untouched).
    IF v_strategy <> 'overwrite' OR v_imported > 0 THEN
      PERFORM journal_resync(p_mailbox_id, 'CalendarEvent');
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'imported',  v_imported,
    'skipped',   v_skipped,
    'errors',    v_errors
  );
END;
$$ LANGUAGE plpgsql;

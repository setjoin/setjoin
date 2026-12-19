-- V002__atomic_overwrite_import.sql — Issue #864
-- Deliver atomic overwrite import for Calendar ICS (per-item savepoint) and
-- Contacts vCard (single owner-scoped reducer transaction), preserving the
-- existing 4-arg jmap_calendar_event_set_create, 17-arg
-- rust_contacts_import_write, and 3-arg rust_contacts_import_remove signatures.
-- Every definition below matches its canonical file under sql/reducers/ byte-for-byte.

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

        -- Verify actor has send_as or full_access delegation on delegator's mailbox
        IF NOT EXISTS (
          SELECT 1 FROM mailbox_delegates
          WHERE mailbox_id = v_delegator_mbox
            AND user_id = p_actor_id
            AND permission IN ('send_as', 'full_access')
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
        COALESCE(v_obj->>'timeZone', 'UTC'),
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

-- 18-arg atomic import mode overload (no defaults). Preserves the 17-arg body
-- above for the previous runtime during additive activation. Rejects NULL mode
-- flags or both true (BZ040). In replace mode, executes the existing
-- owner/book/UID remove and 17-arg insert in one statement/transaction, raising
-- BZ010 to roll back the delete if a removed row was not replaced by exactly
-- one inserted row.
CREATE OR REPLACE FUNCTION rust_contacts_import_write(
 p_owner bigint, p_book bigint, p_uid text, p_display text, p_first text, p_last text,
 p_company text, p_title text, p_emails text, p_phones text, p_urls text, p_impps text,
 p_addresses text, p_notes text, p_birthday text, p_anniversary text,
 p_upsert boolean, p_replace boolean
) RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
 v_removed bigint;
 v_written bigint;
BEGIN
 IF p_upsert IS NULL OR p_replace IS NULL OR (p_upsert AND p_replace) THEN
  RAISE EXCEPTION 'Invalid contact import write mode'
   USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
 END IF;
 IF NOT p_replace THEN
  RETURN rust_contacts_import_write(
   p_owner, p_book, p_uid, p_display, p_first, p_last,
   p_company, p_title, p_emails, p_phones, p_urls, p_impps,
   p_addresses, p_notes, p_birthday, p_anniversary, p_upsert
  );
 END IF;
 v_removed := rust_contacts_import_remove(p_owner, p_book, p_uid);
 v_written := rust_contacts_import_write(
  p_owner, p_book, p_uid, p_display, p_first, p_last,
  p_company, p_title, p_emails, p_phones, p_urls, p_impps,
  p_addresses, p_notes, p_birthday, p_anniversary, false
 );
 IF v_removed > 0 AND v_written <> 1 THEN
  RAISE EXCEPTION 'Atomic contact replacement deleted % row(s) but wrote % row(s)',
   v_removed, v_written USING ERRCODE = 'BZ010';
 END IF;
 RETURN v_written;
END;
$$;

REVOKE ALL ON FUNCTION public.rust_contacts_import_write(
 bigint, bigint, text, text, text, text, text, text, text, text, text, text,
 text, text, text, text, boolean, boolean
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rust_contacts_import_write(
 bigint, bigint, text, text, text, text, text, text, text, text, text, text,
 text, text, text, text, boolean, boolean
) TO setjoin_app, setjoin_worker;

INSERT INTO public.schema_migrations (version) VALUES (2);

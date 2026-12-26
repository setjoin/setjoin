-- A08 (#979). Mail task references and reminder delivery. Runner owns the transaction.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V020 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
       OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21845) THEN
        RAISE EXCEPTION 'V020 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V020 requires the owned standard V019 prefix';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                   AND NOT (rolsuper OR rolbypassrls OR rolcreaterole))
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                      AND rolbypassrls AND NOT rolsuper)
       OR NOT pg_catalog.pg_has_role(current_user, 'setjoin_worker', 'USAGE')
       OR pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V020 isolated runtime roles required';
    END IF;
    IF current_user <> 'setjoin_owner' THEN
        IF (SELECT count(*) FROM pg_catalog.pg_class
            WHERE oid IN ('public.users'::regclass, 'public.mailboxes'::regclass)
              AND relkind IN ('r', 'p') AND relowner = v_owner) <> 2 THEN
            RAISE EXCEPTION 'V020 fresh owned catalog required';
        END IF;
        IF pg_catalog.row_security_active('public.users'::regclass)
           OR pg_catalog.row_security_active('public.mailboxes'::regclass) THEN
            RAISE EXCEPTION 'V020 unrestricted bootstrap visibility required';
        END IF;
        IF EXISTS (SELECT 1 FROM public.users) OR EXISTS (SELECT 1 FROM public.mailboxes) THEN
            RAISE EXCEPTION 'V020 empty bootstrap required';
        END IF;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                        WHERE oid = v_owner AND rolcanlogin
                          AND NOT (rolsuper OR rolbypassrls OR rolcreatedb)) THEN
            RAISE EXCEPTION 'V020 isolated migration owner required';
        END IF;
    END IF;
END;
$preflight$;

ALTER TABLE public.tasks ADD COLUMN IF NOT EXISTS source_dedup_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS tasks_mailbox_source_dedup_uidx
    ON public.tasks (mailbox_id, source_dedup_key) WHERE source_dedup_key IS NOT NULL;

-- Preflight rules out a pre-existing grant. Revoke before checking the final ACLs.
GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- The DDL owner is subject to FORCE RLS. This transaction-private worker
-- function scrubs historical flag projections in bounded batches.
CREATE OR REPLACE FUNCTION public.a08_scrub_flag_titles()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF current_user <> 'setjoin_worker'
       OR pg_catalog.row_security_active('public.reminders'::regclass)
       OR pg_catalog.row_security_active('public.scheduled_actions'::regclass) THEN
        RAISE EXCEPTION 'V020 requires cross-mailbox scrub authority';
    END IF;
    LOOP
        WITH batch AS (
            SELECT id, mailbox_id FROM public.reminders
            WHERE source_type = 'flag' AND (title <> 'Follow up' OR body IS NOT NULL)
            ORDER BY id LIMIT 1000 FOR UPDATE
        )
        UPDATE public.reminders r SET title = 'Follow up', body = NULL
        FROM batch b WHERE r.id = b.id AND r.mailbox_id = b.mailbox_id;
        EXIT WHEN NOT FOUND;
    END LOOP;
    LOOP
        WITH batch AS (
            SELECT id, mailbox_id FROM public.scheduled_actions
            WHERE action_kind = 'remind' AND payload->>'source_type' = 'flag'
              AND payload ?| ARRAY['title','body']
            ORDER BY id LIMIT 1000 FOR UPDATE
        )
        UPDATE public.scheduled_actions a SET payload = a.payload - 'title' - 'body'
        FROM batch b WHERE a.id = b.id AND a.mailbox_id IS NOT DISTINCT FROM b.mailbox_id;
        EXIT WHEN NOT FOUND;
    END LOOP;
END;
$$;
SELECT public.apply_worker_ownership('public.a08_scrub_flag_titles()'::regprocedure);
REVOKE ALL ON FUNCTION public.a08_scrub_flag_titles() FROM PUBLIC, setjoin_app;
SELECT public.a08_scrub_flag_titles();
DROP FUNCTION public.a08_scrub_flag_titles();

-- Retire the unfiltered signatures. The replacement defaults retain old call
-- arities while intersecting them with current source grants.
DROP FUNCTION IF EXISTS public.reminders_get(bigint,integer);
DROP FUNCTION IF EXISTS public.reminder_dismiss(bigint,bigint);
DROP FUNCTION IF EXISTS public.reminder_dismiss_all(bigint);
DROP FUNCTION IF EXISTS public.reminder_snooze(bigint,bigint,timestamptz);

-- sql/reducers/scheduled_action_enqueue.sql
-- scheduled_action_enqueue.sql: the single writer callers use to schedule or
-- cancel a deferred action. Mailbox scope and native RLS protect app writes.
--
-- Allocate the UUID before INSERT so send and chat_send can default their
-- deduplication key to the action id without a follow-up write. The owner
-- scheduling entry point is permitted to insert a send action only.
-- A duplicate key returns NULL so reminder retries never publish an unused UUID.
CREATE OR REPLACE FUNCTION enqueue_scheduled_action(
    p_kind       TEXT,
    p_fire_at    TIMESTAMPTZ,
    p_payload    JSONB,
    p_mailbox_id BIGINT,
    p_dedup_key  TEXT DEFAULT NULL
) RETURNS UUID AS $$
DECLARE
    v_id UUID := gen_random_uuid();
BEGIN
    IF p_kind IS NULL OR p_kind NOT IN ('send','snooze','remind','dsn','chat_send') THEN
        RAISE EXCEPTION 'Unknown action_kind %', p_kind
            USING ERRCODE = 'BZ036',
                  HINT = jsonb_build_object('type','bad_action_kind','kind',p_kind)::TEXT;
    END IF;

    IF p_fire_at IS NULL THEN
        RAISE EXCEPTION 'fire_at is required'
            USING ERRCODE = 'BZ037',
                  HINT = jsonb_build_object('type','fire_at_required')::TEXT;
    END IF;

    -- Also sanitize callers still sending the pre-V020 flag payload.
    IF p_kind = 'remind' AND p_payload->>'source_type' = 'flag' THEN
        p_payload := p_payload - 'title' - 'body';
    END IF;

    INSERT INTO public.scheduled_actions (id, action_kind, fire_at, payload, mailbox_id, dedup_key)
    VALUES (v_id, p_kind, p_fire_at, COALESCE(p_payload, '{}'::JSONB), p_mailbox_id,
            COALESCE(p_dedup_key, CASE WHEN p_kind IN ('send', 'chat_send') THEN v_id::TEXT END))
    ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;

    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- cancel_scheduled_action: delete the matching pending/enqueued action for this owner.
-- Matches on action_kind + a payload subset (e.g. {message_id}); ownership via
-- p_mailbox_id in the same DELETE (R3). Pending and promoted-but-unstarted
-- ('enqueued') rows are cancellable (if a work_items row was already enqueued,
-- execute_scheduled_action_work observes the missing scheduled_action and
-- completes harmlessly); processing/done/failed actions have already fired or
-- are mid-flight. Returns the number of cancelled rows.
CREATE OR REPLACE FUNCTION cancel_scheduled_action(
    p_mailbox_id    BIGINT,
    p_kind          TEXT,
    p_payload_match JSONB DEFAULT '{}'::JSONB
) RETURNS INT AS $$
DECLARE
    v_count INT;
BEGIN
    -- The dispatcher can hold an action lock while waiting on our source
    -- lock. Let its live-source check retire claimed reminders instead.
    IF p_kind = 'remind' THEN
        WITH candidates AS (
            SELECT id FROM public.scheduled_actions
            WHERE mailbox_id = p_mailbox_id AND action_kind = 'remind'
              AND status IN ('pending', 'enqueued')
              AND payload @> COALESCE(p_payload_match, '{}'::JSONB)
            FOR UPDATE SKIP LOCKED
        )
        DELETE FROM public.scheduled_actions a USING candidates c
        WHERE a.id = c.id AND a.mailbox_id = p_mailbox_id;
        GET DIAGNOSTICS v_count = ROW_COUNT;
        RETURN v_count;
    END IF;

    WITH del AS (
        DELETE FROM public.scheduled_actions
        WHERE mailbox_id = p_mailbox_id
          AND action_kind = p_kind
          AND status IN ('pending', 'enqueued')
          AND payload @> COALESCE(p_payload_match, '{}'::JSONB)
        RETURNING 1
    )
    SELECT count(*) INTO v_count FROM del;
    RETURN v_count;
END;
$$ LANGUAGE plpgsql;

-- sql/reducers/reminders_actions.sql
CREATE OR REPLACE FUNCTION bump_reminder_state(
    p_mailbox_id BIGINT,
    p_event      TEXT  DEFAULT 'reminder_changed',
    p_detail     JSONB DEFAULT '{}'::JSONB
) RETURNS BIGINT AS $$
DECLARE
    v_state BIGINT;
BEGIN
    UPDATE public.mailboxes SET jmap_reminder_state = jmap_reminder_state + 1
    WHERE id = p_mailbox_id
    RETURNING jmap_reminder_state INTO v_state;

    PERFORM app_notify(
        'tag:' || p_mailbox_id,
        (COALESCE(p_detail, '{}'::JSONB)
           || jsonb_build_object('event', COALESCE(p_event, 'reminder_changed'),
                                 'state', v_state))::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Reminder');
    RETURN v_state;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION reminder_sources(p_mailbox_id BIGINT, p_requested TEXT[])
RETURNS TEXT[] LANGUAGE plpgsql STABLE AS $$
BEGIN
    RETURN ARRAY(
        SELECT s.kind FROM public.mailboxes mb
        CROSS JOIN (VALUES ('flag','mail'), ('event','calendar'), ('task','tasks')) s(kind, app)
        WHERE mb.id = p_mailbox_id AND s.kind = ANY(p_requested)
          AND public.check_user_app_entitlement(mb.user_id, s.app)
    );
END;
$$;

CREATE OR REPLACE FUNCTION cancel_source_reminders(
    p_mailbox_id BIGINT, p_source_type TEXT, p_source_id BIGINT
) RETURNS VOID AS $$
BEGIN
    PERFORM cancel_scheduled_action(p_mailbox_id, 'remind',
        jsonb_build_object('source_type', p_source_type, 'source_id', p_source_id));
    UPDATE public.reminders SET dismissed_at = now()
    WHERE mailbox_id = p_mailbox_id AND source_type = p_source_type
      AND source_id = p_source_id AND dismissed_at IS NULL;
    IF FOUND THEN PERFORM bump_reminder_state(p_mailbox_id); END IF;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE FUNCTION reminder_dismiss(
    p_mailbox_id  BIGINT,
    p_reminder_id BIGINT,
    p_allowed_source_types TEXT[] DEFAULT '{event,task,flag}'::TEXT[]
) RETURNS JSONB AS $$
DECLARE
    v_found INT;
BEGIN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;
    p_allowed_source_types := reminder_sources(p_mailbox_id, p_allowed_source_types);
    WITH upd AS (
        UPDATE reminders
        SET dismissed_at = now()
        WHERE id = p_reminder_id AND mailbox_id = p_mailbox_id
          AND source_type = ANY(p_allowed_source_types)
        RETURNING 1
    )
    SELECT count(*) INTO v_found FROM upd;

    IF v_found = 0 THEN
        RAISE EXCEPTION 'Reminder not found'
            USING ERRCODE = 'BZ038',
                  HINT = jsonb_build_object('type','reminder_not_found','reminder_id',p_reminder_id)::TEXT;
    END IF;

    PERFORM bump_reminder_state(p_mailbox_id);
    RETURN jsonb_build_object('dismissed', TRUE, 'reminderId', p_reminder_id::TEXT);
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION reminder_dismiss_all(
    p_mailbox_id BIGINT,
    p_allowed_source_types TEXT[] DEFAULT '{event,task,flag}'::TEXT[]
) RETURNS JSONB AS $$
DECLARE
    v_count INT;
BEGIN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;
    p_allowed_source_types := reminder_sources(p_mailbox_id, p_allowed_source_types);
    WITH upd AS (
        UPDATE reminders
        SET dismissed_at = now()
        WHERE mailbox_id = p_mailbox_id AND dismissed_at IS NULL
          AND source_type = ANY(p_allowed_source_types)
        RETURNING 1
    )
    SELECT count(*) INTO v_count FROM upd;

    IF v_count > 0 THEN
        PERFORM bump_reminder_state(p_mailbox_id);
    END IF;
    RETURN jsonb_build_object('dismissed', v_count);
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION reminder_snooze(
    p_mailbox_id  BIGINT,
    p_reminder_id BIGINT,
    p_until       TIMESTAMPTZ,
    p_allowed_source_types TEXT[] DEFAULT '{event,task,flag}'::TEXT[]
) RETURNS JSONB AS $$
DECLARE
    v_row public.reminders%ROWTYPE;
    v_id UUID;
BEGIN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;
    p_allowed_source_types := reminder_sources(p_mailbox_id, p_allowed_source_types);
    SELECT * INTO v_row FROM public.reminders
    WHERE id = p_reminder_id AND mailbox_id = p_mailbox_id
      AND source_type = ANY(p_allowed_source_types) FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Reminder not found'
            USING ERRCODE = 'BZ038', HINT = '{"type":"reminder_not_found"}';
    END IF;
    IF p_until IS NULL OR NOT isfinite(p_until) OR p_until <= now() THEN
        RAISE EXCEPTION 'Snooze time must be in the future'
            USING ERRCODE = 'BZ039', HINT = '{"type":"reminder_snooze_past"}';
    END IF;

    v_id := enqueue_scheduled_action('remind', p_until,
        jsonb_build_object('kind','snooze_wakeup','reminder_id',p_reminder_id,
                           'source_type',v_row.source_type,'source_id',v_row.source_id,
                           'mailbox_id',p_mailbox_id,'fire_at',p_until),
        p_mailbox_id, concat_ws(':','wake',p_mailbox_id,p_reminder_id,extract(epoch FROM p_until)));
    IF v_id IS NOT NULL THEN
        UPDATE public.reminders SET snoozed_until = p_until, dismissed_at = NULL
        WHERE id = p_reminder_id AND mailbox_id = p_mailbox_id
          AND source_type = ANY(p_allowed_source_types);
        PERFORM bump_reminder_state(p_mailbox_id);
    END IF;
    RETURN jsonb_build_object('snoozed', TRUE, 'reminderId', p_reminder_id::TEXT, 'until', p_until);
END;
$$ LANGUAGE plpgsql;

-- sql/reducers/reminders_get.sql
CREATE OR REPLACE FUNCTION reminders_get(
    p_mailbox_id BIGINT,
    p_limit      INT DEFAULT 100,
    p_allowed_source_types TEXT[] DEFAULT '{event,task,flag}'::TEXT[]
) RETURNS JSONB AS $$
DECLARE
    v_list  JSONB;
    v_state BIGINT;
BEGIN
    p_allowed_source_types := reminder_sources(p_mailbox_id, p_allowed_source_types);
    SELECT jmap_reminder_state INTO v_state FROM mailboxes WHERE id = p_mailbox_id;

    WITH active AS (
        SELECT r.* FROM public.reminders r
        WHERE r.mailbox_id = p_mailbox_id AND r.source_type = ANY(p_allowed_source_types)
          AND r.fired_at IS NOT NULL AND r.dismissed_at IS NULL
          AND (r.snoozed_until IS NULL OR r.snoozed_until <= now())
    ), visible AS (
        SELECT r.id, r.source_type, r.source_id, r.fire_at, r.fired_at,
               r.snoozed_until, r.title, r.body
        FROM active r WHERE r.source_type <> 'flag'
        UNION ALL
        SELECT r.id, r.source_type, r.source_id, r.fire_at, r.fired_at,
               r.snoozed_until, COALESCE(m.subject, 'Follow up'), NULL::TEXT
        FROM active r INNER JOIN public.messages m ON m.id = r.source_id
          AND m.mailbox_id = p_mailbox_id AND m.is_flagged AND NOT m.is_deleted
        WHERE r.source_type = 'flag'
    )
    SELECT COALESCE(jsonb_agg(jsonb_build_object(
        'id', r.id::TEXT, 'sourceType', r.source_type, 'sourceId', r.source_id::TEXT,
        'fireAt', r.fire_at, 'firedAt', r.fired_at, 'snoozedUntil', r.snoozed_until,
        'title', r.title, 'body', r.body
    ) ORDER BY r.fire_at DESC, r.id DESC), '[]'::JSONB) INTO v_list
    FROM (
        SELECT * FROM visible ORDER BY fire_at DESC, id DESC
        LIMIT LEAST(GREATEST(p_limit, 1), 500)
    ) r;

    RETURN jsonb_build_object(
        'accountId', p_mailbox_id::TEXT,
        'state', COALESCE(v_state, 0)::TEXT,
        'list', v_list
    );
END;
$$ LANGUAGE plpgsql;

-- sql/reducers/reminders_scan.sql
CREATE OR REPLACE FUNCTION scan_due_reminders()
RETURNS SETOF UUID AS $$
DECLARE
    v_rec RECORD;
    v_fire TIMESTAMPTZ;
    v_id UUID;
BEGIN
    FOR v_rec IN
        SELECT 'event' AS source_type, e.id AS source_id, c.mailbox_id,
               alarm->>'trigger' AS trigger_at, NULL::TIMESTAMPTZ AS fire_at
        FROM public.calendar_events e JOIN public.calendars c ON c.id = e.calendar_id
        CROSS JOIN LATERAL jsonb_array_elements(e.valarm) alarm
        WHERE e.status <> 'cancelled' AND e.valarm IS NOT NULL
        UNION ALL
        SELECT 'task', t.id, t.mailbox_id, NULL, t.reminder_at
        FROM public.tasks t
        WHERE t.reminder_at <= now() AND t.status NOT IN ('completed','cancelled')
        UNION ALL
        SELECT 'flag', m.id, m.mailbox_id, NULL, m.flag_reminder_at
        FROM public.messages m
        WHERE m.is_flagged AND NOT m.is_deleted AND m.flag_reminder_at <= now()
    LOOP
        BEGIN
            v_fire := COALESCE(v_rec.fire_at, v_rec.trigger_at::TIMESTAMPTZ);
        EXCEPTION WHEN data_exception THEN
            CONTINUE; -- Relative VALARMs are outside this scan.
        END;
        IF v_fire IS NULL OR NOT isfinite(v_fire) OR v_fire > now() THEN CONTINUE; END IF;
        IF EXISTS (
            SELECT 1 FROM public.reminders r
            WHERE r.mailbox_id = v_rec.mailbox_id AND r.source_type = v_rec.source_type
              AND r.source_id = v_rec.source_id AND r.fire_at = v_fire
        ) THEN CONTINUE; END IF;

        -- A pre-upgrade queue entry can still be awaiting dispatch without a key.
        IF EXISTS (
            SELECT 1 FROM public.scheduled_actions a
            WHERE a.mailbox_id = v_rec.mailbox_id AND a.action_kind = 'remind'
              AND a.dedup_key IS NULL AND a.status IN ('pending','enqueued','processing')
              AND a.fire_at = v_fire AND a.payload @> jsonb_build_object(
                  'source_type', v_rec.source_type, 'source_id', v_rec.source_id)
        ) THEN CONTINUE; END IF;
        v_id := enqueue_scheduled_action('remind', v_fire,
            jsonb_build_object('source_type', v_rec.source_type, 'source_id', v_rec.source_id,
                               'mailbox_id', v_rec.mailbox_id, 'fire_at', v_fire),
            v_rec.mailbox_id, concat_ws(':', 'remind', v_rec.mailbox_id,
                v_rec.source_type, v_rec.source_id, extract(epoch FROM v_fire)));
        IF v_id IS NOT NULL THEN RETURN NEXT v_id; END IF;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

-- sql/reducers/scheduled_action_remind.sql
CREATE OR REPLACE FUNCTION scheduled_action_remind(p_action public.scheduled_actions)
RETURNS JSONB AS $$
DECLARE
    v_mailbox_id BIGINT := p_action.mailbox_id;
    v_source_type TEXT := p_action.payload->>'source_type';
    v_source_id BIGINT := (p_action.payload->>'source_id')::BIGINT;
    v_fire_at TIMESTAMPTZ := COALESCE((p_action.payload->>'fire_at')::TIMESTAMPTZ, p_action.fire_at);
    v_kind TEXT := COALESCE(p_action.payload->>'kind', 'initial');
    v_title TEXT;
    v_updated_id BIGINT;
BEGIN
    IF v_mailbox_id IS NULL OR v_source_type IS NULL OR v_source_id IS NULL THEN
        RETURN jsonb_build_object('status', 'permanent_fail', 'note', 'remind action missing source reference');
    END IF;

    PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR NO KEY UPDATE;
    CASE v_source_type
    WHEN 'task' THEN
        SELECT t.title INTO v_title FROM public.tasks t
        WHERE t.mailbox_id = v_mailbox_id AND t.id = v_source_id
          AND t.status NOT IN ('completed','cancelled')
          AND (v_kind = 'snooze_wakeup' OR t.reminder_at = v_fire_at) FOR SHARE;
    WHEN 'flag' THEN
        SELECT 'Follow up' INTO v_title FROM public.messages m
        WHERE m.mailbox_id = v_mailbox_id AND m.id = v_source_id
          AND m.is_flagged AND NOT m.is_deleted
          AND (v_kind = 'snooze_wakeup' OR m.flag_reminder_at = v_fire_at)
          AND public.check_user_app_entitlement(
              (SELECT user_id FROM public.mailboxes WHERE id = v_mailbox_id), 'mail')
        FOR SHARE;
    WHEN 'event' THEN
        SELECT COALESCE(e.title, 'Reminder') INTO v_title
        FROM public.calendar_events e JOIN public.calendars c ON e.calendar_id = c.id
        WHERE c.mailbox_id = v_mailbox_id AND e.id = v_source_id
          AND e.status <> 'cancelled' FOR SHARE OF e, c;
    ELSE
        RETURN jsonb_build_object('status', 'permanent_fail', 'note', 'unknown reminder source');
    END CASE;
    IF v_title IS NULL THEN
        RETURN jsonb_build_object('status', 'ok', 'note', 'inactive source');
    END IF;

    IF v_kind = 'snooze_wakeup' THEN
        UPDATE public.reminders SET fired_at = v_fire_at
        WHERE id = (p_action.payload->>'reminder_id')::BIGINT AND mailbox_id = v_mailbox_id
          AND source_type = v_source_type AND source_id = v_source_id
          AND dismissed_at IS NULL AND snoozed_until = v_fire_at
          AND (fired_at IS NULL OR fired_at < v_fire_at)
        RETURNING id INTO v_updated_id;
    ELSE
        INSERT INTO public.reminders (mailbox_id, source_type, source_id, fire_at, fired_at, title, body)
        VALUES (v_mailbox_id, v_source_type, v_source_id, v_fire_at, now(), v_title,
                CASE WHEN v_source_type <> 'flag' THEN p_action.payload->>'body' END)
        ON CONFLICT (mailbox_id, source_type, source_id, fire_at) DO NOTHING
        RETURNING id INTO v_updated_id;
    END IF;
    IF v_updated_id IS NULL THEN
        RETURN jsonb_build_object('status', 'ok', 'note', 'already fired');
    END IF;
    PERFORM bump_reminder_state(v_mailbox_id, 'reminder_fired',
                                jsonb_build_object('reminderId', v_updated_id));
    RETURN jsonb_build_object('status', 'ok', 'note', 'fired');
END;
$$ LANGUAGE plpgsql;

-- sql/reducers/jmap_task.sql
CREATE OR REPLACE FUNCTION jmap_task_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[] DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_result    JSONB := '[]'::JSONB;
  v_row       RECORD;
  v_state     BIGINT;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  v_state := entity_state(p_mailbox_id, 'Task');

  FOR v_row IN
    WITH requested AS (
      SELECT t.*
      FROM tasks t
      WHERE t.mailbox_id = p_mailbox_id
        AND (p_ids IS NULL OR t.id = ANY(p_ids))
        -- Personal/shared split (shared task lists Phase 1): the unfiltered
        -- personal view excludes tasks that live in a shared list (they surface
        -- via TaskList/tasks + the assigned-to-me view instead) — a task moved
        -- into a list must leave the owner's personal Task list, not appear
        -- twice. An EXPLICIT id lookup (p_ids given — deep links) still resolves
        -- a list task as long as it's on the caller's own mailbox (ownership
        -- unchanged; list tasks keep mailbox_id = the creating member).
        AND (p_ids IS NOT NULL OR t.list_id IS NULL)
    )
    SELECT t.*, m.id AS live_message_id, m.received_at AS live_received_at, u.email AS assignee_email, u.display_name AS assignee_name
    FROM requested t
    LEFT JOIN messages m ON m.mailbox_id = p_mailbox_id AND m.id = t.linked_message_id
      AND m.received_at = t.linked_message_received_at AND NOT m.is_deleted
      AND check_user_app_entitlement((SELECT user_id FROM mailboxes WHERE id = p_mailbox_id), 'mail')
    -- A direct users join under application RLS only labels the caller.
    -- Resolve visible people once, and skip the directory on unassigned lists.
    LEFT JOIN (
      SELECT v.id, v.email, v.display_name
      FROM directory_visible_users(p_mailbox_id) v
      WHERE EXISTS (SELECT 1 FROM requested WHERE assignee_user_id IS NOT NULL)
    ) u ON u.id = t.assignee_user_id
    -- Manual sort_order (QoL #20) leads: the client renders tasks in the order
    -- Task/get returns them (it re-sorts, ignoring the Task/query id order), so
    -- the persisted drag order MUST win here too — the old derived keys only
    -- break ties.
    ORDER BY t.sort_order ASC, t.priority DESC, t.due_at NULLS LAST, t.created_at DESC
  LOOP
    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'title', v_row.title,
      'description', v_row.description,
      'status', v_row.status,
      'priority', v_row.priority,
      'startAt', v_row.start_at,
      'dueAt', v_row.due_at,
      'reminderAt', v_row.reminder_at,
      'completedAt', v_row.completed_at,
      'assigneeUserId', v_row.assignee_user_id::TEXT,
      'assigneeEmail', v_row.assignee_email,
      'assigneeName', v_row.assignee_name,
      'parentId', v_row.parent_id::TEXT,
      'linkedMessageId', v_row.live_message_id::TEXT,
      'linkedMessageReceivedAt', v_row.live_received_at,
      'linkedEventId', v_row.linked_event_id::TEXT,
      'categories', v_row.categories,
      'recurrenceRule', v_row.rrule,
      'sortOrder', v_row.sort_order,
      'checklist', COALESCE(v_row.checklist, '[]'::JSONB),
      'createdAt', v_row.created_at,
      'updatedAt', v_row.updated_at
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

CREATE OR REPLACE FUNCTION jmap_task_query(
  p_mailbox_id  BIGINT,
  p_filter      JSONB DEFAULT NULL,
  p_sort        JSONB DEFAULT NULL,
  p_position    INT   DEFAULT 0,
  p_limit       INT   DEFAULT 50
) RETURNS JSONB AS $$
DECLARE
  v_state       BIGINT;
  v_ids         TEXT[];  -- JMAP Id[] is strings; BIGINT[] here fed numeric ids to Task/get ([]string) and 400'd every load
  v_total       INT;
BEGIN
  v_state := entity_state(p_mailbox_id, 'Task');

  p_filter := COALESCE(NULLIF(p_filter, 'null'::JSONB), '{}'::JSONB);
  WITH matching AS (
    SELECT id, sort_order, priority, due_at, created_at FROM tasks
    WHERE mailbox_id = p_mailbox_id AND list_id IS NULL
      AND (NOT (p_filter ? 'status') OR status = p_filter->>'status')
      AND (NOT (p_filter ? 'assignee') OR assignee_user_id = (p_filter->>'assignee')::BIGINT)
      AND (NOT (p_filter ? 'beforeDue') OR due_at < (p_filter->>'beforeDue')::TIMESTAMPTZ)
      AND (NOT (p_filter ? 'afterDue') OR due_at > (p_filter->>'afterDue')::TIMESTAMPTZ)
      AND (NOT (p_filter ? 'text') OR title ILIKE '%' || (p_filter->>'text') || '%'
           OR description ILIKE '%' || (p_filter->>'text') || '%')
      AND (NOT (p_filter ? 'hasParent') OR (parent_id IS NOT NULL) = (p_filter->>'hasParent')::BOOL)
  )
  SELECT count(*), ARRAY(SELECT id::TEXT FROM matching
      ORDER BY sort_order, priority DESC, due_at NULLS LAST, created_at DESC, id
      LIMIT p_limit OFFSET p_position)
  INTO v_total, v_ids FROM matching;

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

CREATE OR REPLACE FUNCTION task_message_key(
  p_mailbox_id BIGINT, p_message_id BIGINT, p_received_at TIMESTAMPTZ
) RETURNS TEXT AS $$
BEGIN
  PERFORM 1 FROM public.messages m JOIN public.mailboxes mb ON mb.id = m.mailbox_id
  WHERE m.mailbox_id = p_mailbox_id AND m.id = p_message_id
    AND m.received_at = p_received_at AND NOT m.is_deleted
    AND check_user_app_entitlement(mb.user_id, 'mail') FOR SHARE OF m;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN encode(sha256(convert_to(concat_ws(':', p_mailbox_id, p_message_id,
    to_char(p_received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')), 'UTF8')), 'hex');
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION finish_task_followup(
  p_mailbox_id BIGINT, p_task_id BIGINT, p_actor_id BIGINT
) RETURNS VOID AS $$
DECLARE
  v_message_id BIGINT;
  v_received_at TIMESTAMPTZ;
BEGIN
  SELECT t.linked_message_id, t.linked_message_received_at INTO v_message_id, v_received_at
  FROM public.tasks t JOIN public.mailboxes mb ON mb.id = t.mailbox_id AND mb.user_id = p_actor_id
  WHERE t.id = p_task_id AND t.mailbox_id = p_mailbox_id
    AND t.status IN ('completed','cancelled');
  IF v_message_id IS NULL OR NOT check_user_app_entitlement(p_actor_id, 'mail') THEN RETURN; END IF;

  PERFORM 1 FROM public.messages WHERE id = v_message_id AND received_at = v_received_at
    AND mailbox_id = p_mailbox_id AND NOT is_deleted FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  UPDATE public.messages SET is_flagged = FALSE, flag_due_at = NULL, flag_reminder_at = NULL
  WHERE id = v_message_id AND received_at = v_received_at AND mailbox_id = p_mailbox_id
    AND NOT is_deleted AND (is_flagged OR flag_due_at IS NOT NULL OR flag_reminder_at IS NOT NULL)
    AND NOT EXISTS (
      SELECT 1 FROM public.tasks WHERE mailbox_id = p_mailbox_id AND linked_message_id = v_message_id
        AND linked_message_received_at = v_received_at AND status NOT IN ('completed','cancelled')
    );
  IF FOUND THEN
    PERFORM cancel_source_reminders(p_mailbox_id, 'flag', v_message_id);
    PERFORM notify_state_change(p_mailbox_id, NULL, v_message_id, 'updated');
  END IF;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE FUNCTION jmap_task_set_create(
  p_mailbox_id BIGINT,
  p_creates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_key           TEXT;
  v_constraint    TEXT;
  v_client_key    TEXT;
  v_obj           JSONB;
  v_id            BIGINT;
  v_created       JSONB := '{}'::JSONB;
  v_notCreated    JSONB := '{}'::JSONB;
  v_old_state     BIGINT;
  v_new_state     BIGINT;
  v_email         TEXT;
  v_assignee_id   BIGINT;
  v_owner_user_id BIGINT;
  v_user_ids      BIGINT[];
  v_mailbox_ids   BIGINT[];
BEGIN
  v_old_state := entity_state(p_mailbox_id, 'Task');

  SELECT user_id INTO v_owner_user_id FROM public.mailboxes WHERE id = p_mailbox_id;

  -- Canonical lock order: users (sorted) -> mailboxes (sorted, incl. assignees' primary mailboxes) -> tasks.
  SELECT array_agg(DISTINCT u_id ORDER BY u_id) INTO v_user_ids
  FROM (
    SELECT v_owner_user_id AS u_id WHERE v_owner_user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(p_creates) e(k, obj)
      CROSS JOIN LATERAL resolve_identity(NULLIF(btrim(e.obj->>'assigneeEmail'), '')) ri
     WHERE NULLIF(btrim(e.obj->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
  ) u;

  IF v_user_ids IS NOT NULL THEN
    PERFORM 1 FROM public.users WHERE id = ANY(v_user_ids) ORDER BY id FOR KEY SHARE;
  END IF;

  SELECT array_agg(DISTINCT mb_id ORDER BY mb_id) INTO v_mailbox_ids
  FROM (
    SELECT p_mailbox_id AS mb_id
    UNION
    SELECT mb.id AS mb_id
      FROM public.mailboxes mb
     WHERE v_user_ids IS NOT NULL
       AND mb.user_id = ANY(v_user_ids)
       AND mb.is_primary
  ) m;

  PERFORM 1 FROM public.mailboxes WHERE id = ANY(v_mailbox_ids) ORDER BY id FOR NO KEY UPDATE;

  FOR v_client_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    BEGIN
      -- Assignment authz: resolve the client-supplied assigneeEmail to an INTERNAL
      -- users.id IN THE REDUCER (address-aware, enabled users only) via the shared
      -- resolve_identity seam. The raw client 'assigneeUserId' is NO LONGER honored
      -- — trusting it let a crafted id read back a foreign user's email/name through
      -- jmap_task_get (a cross-tenant PII enumeration oracle). An explicitly-provided
      -- but unresolvable email fails LOUD (BZ040 → this create lands in notCreated);
      -- an absent/blank email = unassigned (NULL), no error.
      v_email := NULLIF(btrim(v_obj->>'assigneeEmail'), '');
      v_assignee_id := NULL;
      IF v_email IS NOT NULL THEN
        SELECT user_id INTO v_assignee_id FROM resolve_identity(v_email);
        IF v_assignee_id IS NULL THEN
          RAISE EXCEPTION 'assigneeEmail % does not resolve to an internal user', v_email
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"invalidArguments","detail":"assigneeEmail is not an internal user"}';
        END IF;
      END IF;

      v_key := NULL;
      IF v_obj->>'linkedMessageId' IS NOT NULL OR v_obj->>'linkedMessageReceivedAt' IS NOT NULL THEN
        v_key := task_message_key(p_mailbox_id, (v_obj->>'linkedMessageId')::BIGINT,
                                  (v_obj->>'linkedMessageReceivedAt')::TIMESTAMPTZ);
        IF v_key IS NULL THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_client_key, jsonb_build_object('type','notFound'));
          CONTINUE;
        END IF;
      END IF;
      INSERT INTO public.tasks (
        mailbox_id, parent_id, title, description, status, priority,
        start_at, due_at, reminder_at, assignee_user_id,
        source_dedup_key, linked_message_id, linked_message_received_at, linked_event_id,
        categories, rrule, sort_order, checklist, jmap_state
      ) VALUES (
        p_mailbox_id,
        -- Reference ids come from client JSON; null any that don't belong to this
        -- mailbox so a task can't carry a dangling cross-tenant parent/link.
        (SELECT id FROM public.tasks WHERE id = (v_obj->>'parentId')::BIGINT AND mailbox_id = p_mailbox_id),
        COALESCE(v_obj->>'title', 'Untitled Task'),
        v_obj->>'description',
        COALESCE(v_obj->>'status', 'needs-action'),
        COALESCE((v_obj->>'priority')::INT, 0),
        (v_obj->>'startAt')::TIMESTAMPTZ,
        (v_obj->>'dueAt')::TIMESTAMPTZ,
        (v_obj->>'reminderAt')::TIMESTAMPTZ,
        v_assignee_id,
        v_key, (v_obj->>'linkedMessageId')::BIGINT,
        (v_obj->>'linkedMessageReceivedAt')::TIMESTAMPTZ,
        (SELECT ce.id FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id
          WHERE ce.id = (v_obj->>'linkedEventId')::BIGINT AND c.mailbox_id = p_mailbox_id),
        COALESCE(array(SELECT jsonb_array_elements_text(v_obj->'categories')), '{}'),
        v_obj->>'recurrenceRule',
        -- QoL #20: a brand-new task lands at the END of the manual order. A client
        -- sortOrder is honoured if sent, else MAX+1 for this mailbox.
        COALESCE((v_obj->>'sortOrder')::DOUBLE PRECISION,
                 (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM public.tasks WHERE mailbox_id = p_mailbox_id)),
        -- QoL #21: validate + assign item ids (defaults to '[]' when absent).
        task_checklist_normalize(v_obj->'checklist'),
        -- The Task/changes token is MAX(tasks.jmap_state). A literal 1 would not
        -- advance the cursor when the mailbox already has tasks past state 1, so a
        -- state-polling client would miss the create. Stamp MAX+1 (monotonic).
        (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM public.tasks WHERE mailbox_id = p_mailbox_id)
      )
      RETURNING id INTO v_id;

      -- Push on 'task:{mailbox_id}' through the task seam (the per-row jmap_state
      -- bump above already advanced the Task/changes token; the seam is push-only).
      PERFORM notify_task_state(p_mailbox_id, 'task_created', v_id);

      -- Assigned to someone other than the owner → notify them (closes the silent
      -- no-op). Nested BEGIN/EXCEPTION: a notify failure must not undo the create.
      IF v_assignee_id IS NOT NULL AND v_assignee_id IS DISTINCT FROM v_owner_user_id THEN
        BEGIN
          PERFORM notify_task_assignee(p_mailbox_id, v_id, v_assignee_id, v_obj->>'title');
        EXCEPTION WHEN OTHERS THEN
          NULL; -- ponytail: best-effort notification, not load-bearing for the create
        END;
      END IF;

      v_created := v_created || jsonb_build_object(
        v_client_key, jsonb_build_object('id', v_id::TEXT)
      );
    EXCEPTION WHEN unique_violation THEN
      GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
      IF v_constraint <> 'tasks_mailbox_source_dedup_uidx' THEN RAISE; END IF;
      v_notCreated := v_notCreated || jsonb_build_object(v_client_key, jsonb_build_object('type','alreadyExists'));
    WHEN OTHERS THEN
      v_notCreated := v_notCreated || jsonb_build_object(
        v_client_key, jsonb_build_object('type', 'invalidArguments', 'description', 'creation failed')
      );
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'Task');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE FUNCTION jmap_task_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_id           BIGINT;
  v_patch        JSONB;
  v_updated      JSONB := '[]'::JSONB;
  v_notUpdated   JSONB := '{}'::JSONB;
  v_new_state    BIGINT;
  v_email        TEXT;
  v_assignee_id  BIGINT;
  v_assignee_set BOOLEAN;
  v_prev_status  TEXT;
  v_prev_assignee BIGINT;
  v_prev_due     TIMESTAMPTZ;
  v_prev_reminder TIMESTAMPTZ;
  v_row          tasks%ROWTYPE;
  v_anchor       TIMESTAMPTZ;
  v_next         TIMESTAMPTZ;
  v_delta        INTERVAL;
  v_rr_count     INT;
  v_new_rrule    TEXT;
  v_new_id        BIGINT;
  v_owner_user_id BIGINT;
  v_update_ids    BIGINT[];
  v_user_ids      BIGINT[];
  v_mailbox_ids   BIGINT[];
  v_list_ids      BIGINT[];
BEGIN
  SELECT user_id INTO v_owner_user_id FROM mailboxes WHERE id = p_mailbox_id;

  SELECT array_agg(DISTINCT k::BIGINT ORDER BY k::BIGINT) INTO v_update_ids
  FROM jsonb_object_keys(COALESCE(p_updates, '{}'::JSONB)) AS k
  WHERE k ~ '^[0-9]+$';

  -- Canonical lock order: users (sorted) -> mailboxes (sorted) -> task_lists (sorted, 0-row tolerant under FORCE RLS) -> tasks.
  SELECT array_agg(DISTINCT u_id ORDER BY u_id) INTO v_user_ids
  FROM (
    SELECT v_owner_user_id AS u_id WHERE v_owner_user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(COALESCE(p_updates, '{}'::JSONB)) e(k, patch)
      CROSS JOIN LATERAL resolve_identity(NULLIF(btrim(e.patch->>'assigneeEmail'), '')) ri
     WHERE (e.patch ? 'assigneeEmail')
       AND NULLIF(btrim(e.patch->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
    UNION
    SELECT t.assignee_user_id AS u_id
      FROM tasks t
     WHERE v_update_ids IS NOT NULL
       AND t.id = ANY(v_update_ids)
       AND t.mailbox_id = p_mailbox_id
       AND t.assignee_user_id IS NOT NULL
  ) u;

  IF v_user_ids IS NOT NULL THEN
    PERFORM 1 FROM users WHERE id = ANY(v_user_ids) ORDER BY id FOR KEY SHARE;
  END IF;

  SELECT array_agg(DISTINCT mb_id ORDER BY mb_id) INTO v_mailbox_ids
  FROM (
    SELECT p_mailbox_id AS mb_id
    UNION
    SELECT mb.id AS mb_id
      FROM mailboxes mb
     WHERE v_user_ids IS NOT NULL
       AND mb.user_id = ANY(v_user_ids)
       AND mb.is_primary
  ) m;

  PERFORM 1 FROM mailboxes WHERE id = ANY(v_mailbox_ids) ORDER BY id FOR NO KEY UPDATE;

  IF v_update_ids IS NOT NULL THEN
    SELECT array_agg(DISTINCT list_id ORDER BY list_id) INTO v_list_ids
      FROM tasks
     WHERE id = ANY(v_update_ids)
       AND mailbox_id = p_mailbox_id
       AND list_id IS NOT NULL;
    IF v_list_ids IS NOT NULL THEN
      -- Tolerate 0 rows under FORCE RLS (non-owner member editing a shared-list task via personal surface).
      PERFORM 1 FROM task_lists WHERE id = ANY(v_list_ids) ORDER BY id FOR NO KEY UPDATE;
    END IF;
  END IF;

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      -- Assignment authz (mirrors set_create): a PRESENT 'assigneeEmail' is resolved
      -- to an INTERNAL users.id in-reducer; empty/absent value = explicit unassign
      -- (NULL). The raw client 'assigneeUserId' is IGNORED — closing the enumeration
      -- oracle. An unresolvable-but-present email fails LOUD (BZ040 → notUpdated).
      v_assignee_set := v_patch ? 'assigneeEmail';
      v_assignee_id  := NULL;
      IF v_assignee_set THEN
        v_email := NULLIF(btrim(v_patch->>'assigneeEmail'), '');
        IF v_email IS NOT NULL THEN
          SELECT user_id INTO v_assignee_id FROM resolve_identity(v_email);
          IF v_assignee_id IS NULL THEN
            RAISE EXCEPTION 'assigneeEmail % does not resolve to an internal user', v_email
              USING ERRCODE = 'BZ040',
                    HINT = '{"type":"invalidArguments","detail":"assigneeEmail is not an internal user"}';
          END IF;
        END IF;
      END IF;

      -- Prior status (recurring-completion transition) + prior assignee (so we can
      -- tell an ACTUAL reassignment from a re-save of the same assignee) — SET refs
      -- see OLD values but the decisions below run after the UPDATE, so capture here.
      SELECT status, assignee_user_id, due_at, reminder_at
      INTO v_prev_status, v_prev_assignee, v_prev_due, v_prev_reminder
      FROM tasks WHERE id = v_id AND mailbox_id = p_mailbox_id FOR UPDATE;

      IF (v_patch->>'linkedMessageId' IS NOT NULL OR
          (NOT v_patch ? 'linkedMessageId' AND v_patch->>'linkedMessageReceivedAt' IS NOT NULL))
         AND task_message_key(p_mailbox_id, (v_patch->>'linkedMessageId')::BIGINT,
                              (v_patch->>'linkedMessageReceivedAt')::TIMESTAMPTZ) IS NULL THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT, jsonb_build_object('type','notFound'));
        CONTINUE;
      END IF;
      UPDATE tasks SET
        title = COALESCE(v_patch->>'title', title),
        description = COALESCE(v_patch->>'description', description),
        status = COALESCE(v_patch->>'status', status),
        priority = COALESCE((v_patch->>'priority')::INT, priority),
        start_at = CASE WHEN v_patch ? 'startAt' THEN (v_patch->>'startAt')::TIMESTAMPTZ ELSE start_at END,
        due_at = CASE WHEN v_patch ? 'dueAt' THEN (v_patch->>'dueAt')::TIMESTAMPTZ ELSE due_at END,
        reminder_at = CASE WHEN v_patch ? 'reminderAt' THEN (v_patch->>'reminderAt')::TIMESTAMPTZ ELSE reminder_at END,
        completed_at = CASE
          WHEN v_patch->>'status' = 'completed' AND status != 'completed' AND NOT v_patch ? 'completedAt' THEN now()
          WHEN v_patch ? 'completedAt' THEN (v_patch->>'completedAt')::TIMESTAMPTZ
          -- Un-complete: the patch explicitly moves status off 'completed' → clear the
          -- stale stamp (guard on `? 'status'` so a plain edit to a completed task keeps it).
          WHEN v_patch ? 'status' AND v_patch->>'status' != 'completed' AND status = 'completed' THEN NULL
          ELSE completed_at
        END,
        assignee_user_id = CASE WHEN v_assignee_set THEN v_assignee_id ELSE assignee_user_id END,
        linked_message_id = CASE WHEN v_patch ? 'linkedMessageId'
          THEN (v_patch->>'linkedMessageId')::BIGINT ELSE linked_message_id END,
        linked_message_received_at = CASE WHEN v_patch ? 'linkedMessageId'
          THEN CASE WHEN v_patch->>'linkedMessageId' IS NOT NULL
                    THEN (v_patch->>'linkedMessageReceivedAt')::TIMESTAMPTZ END
          ELSE linked_message_received_at END,
        linked_event_id = COALESCE(
          (SELECT ce.id FROM calendar_events ce JOIN calendars c ON c.id = ce.calendar_id
            WHERE ce.id = (v_patch->>'linkedEventId')::BIGINT AND c.mailbox_id = p_mailbox_id),
          linked_event_id),
        -- Subtask parent (guard on `? 'parentId'` so a plain edit leaves it alone):
        -- accept only a parent task IN THIS mailbox and never self (a foreign/dangling/
        -- self id resolves to NULL → the task becomes top-level rather than carrying a
        -- cross-tenant or self-cyclic parent). An explicit null/'' clears the parent.
        parent_id = CASE
          WHEN v_patch ? 'parentId' THEN
            (SELECT id FROM tasks WHERE id = NULLIF(v_patch->>'parentId', '')::BIGINT
               AND mailbox_id = p_mailbox_id AND id <> v_id)
          ELSE parent_id
        END,
        categories = COALESCE(array(SELECT jsonb_array_elements_text(v_patch->'categories')), categories),
        rrule = COALESCE(v_patch->>'recurrenceRule', rrule),
        -- QoL #20: drag/reorder rides the same Task/set path as every other field.
        sort_order = COALESCE((v_patch->>'sortOrder')::DOUBLE PRECISION, sort_order),
        -- QoL #21: whole-array replace ONLY when the key is present (an absent key
        -- on an unrelated edit must not wipe the checklist — task_checklist_normalize
        -- returns '[]' for a NULL input, so a plain COALESCE would clobber it).
        checklist = CASE WHEN v_patch ? 'checklist'
          THEN task_checklist_normalize(v_patch->'checklist') ELSE checklist END,
        updated_at = now(),
        jmap_state = jmap_state + 1
      WHERE id = v_id AND mailbox_id = p_mailbox_id
      RETURNING * INTO v_row;

      IF FOUND THEN
        PERFORM notify_task_state(p_mailbox_id, 'task_updated', v_id);

        -- C1 fix: a shared-list task (v_row.list_id NOT NULL) still carries the
        -- CREATOR's mailbox_id, so it is reachable through this personal Task/set
        -- surface too (not just task_list_task_set). Without this, editing/
        -- destroying it here silently skipped task_lists.state_seq — other
        -- members' task_list_tasks poll never saw the change (state token frozen).
        IF v_row.list_id IS NOT NULL THEN
          PERFORM notify_task_list_state(v_row.list_id, 'task_updated', v_id);
        END IF;

        -- Change history (QoL #17): record a task_activity row whenever status,
        -- assignee, or due_at ACTUALLY changed — the system-entry half of the
        -- unified feed, written alongside the notify_task_assignee call below (not
        -- a new mechanism). author = the mailbox owner; meta carries old→new.
        IF v_row.status IS DISTINCT FROM v_prev_status THEN
          INSERT INTO task_activity (task_id, mailbox_id, author_user_id, kind, meta)
          VALUES (v_id, p_mailbox_id, v_owner_user_id, 'status_change',
                  jsonb_build_object('old', v_prev_status, 'new', v_row.status));
        END IF;
        IF v_row.assignee_user_id IS DISTINCT FROM v_prev_assignee THEN
          INSERT INTO task_activity (task_id, mailbox_id, author_user_id, kind, meta)
          VALUES (v_id, p_mailbox_id, v_owner_user_id, 'assignee_change',
                  jsonb_build_object('old', v_prev_assignee, 'new', v_row.assignee_user_id));
        END IF;
        IF v_row.due_at IS DISTINCT FROM v_prev_due THEN
          INSERT INTO task_activity (task_id, mailbox_id, author_user_id, kind, meta)
          VALUES (v_id, p_mailbox_id, v_owner_user_id, 'due_change',
                  jsonb_build_object('old', v_prev_due, 'new', v_row.due_at));
        END IF;

        -- Reassigned to someone other than the owner → notify them, but only on an
        -- ACTUAL change of assignee (one-time notification, not a repeat on every
        -- unrelated edit that happens to re-send the same assigneeEmail).
        IF v_assignee_set AND v_assignee_id IS NOT NULL
           AND v_assignee_id IS DISTINCT FROM v_owner_user_id
           AND v_assignee_id IS DISTINCT FROM v_prev_assignee THEN
          BEGIN
            PERFORM notify_task_assignee(p_mailbox_id, v_id, v_assignee_id, v_row.title);
          EXCEPTION WHEN OTHERS THEN
            NULL; -- ponytail: best-effort notification, not load-bearing for the update
          END;
        END IF;

        -- Recurring regeneration: on the fresh transition into 'completed' of a task
        -- that carries an rrule, spawn the NEXT occurrence as a new needs-action task
        -- scoped to this mailbox. Bounds (data-bloat / infinite-chain guard): COUNT is
        -- decremented per spawn so a COUNT-bounded series stops at its last occurrence,
        -- and UNTIL is honoured by expand_recurrence (no occurrence strictly after the
        -- anchor ⇒ no spawn). The anchor is strictly-after the current due_at (or
        -- start_at) so the same date is never re-spawned.
        IF v_patch->>'status' = 'completed'
           AND COALESCE(v_prev_status, '') <> 'completed'
           AND v_row.rrule IS NOT NULL AND v_row.rrule <> '' THEN

          v_rr_count := substring(v_row.rrule FROM 'COUNT=(\d+)')::INT;
          v_anchor   := COALESCE(v_row.due_at, v_row.start_at);

          -- COUNT<=1 ⇒ this WAS the final occurrence; a NULL anchor ⇒ no date to shift.
          IF v_anchor IS NOT NULL AND (v_rr_count IS NULL OR v_rr_count > 1) THEN
            -- Re-anchor the expansion at the current occurrence (itself a valid series
            -- point, so the forward sequence/phase is preserved) and take the first
            -- occurrence strictly after it. UNTIL (absolute) still bounds the walk.
            SELECT MIN(occ_start) INTO v_next
            FROM expand_recurrence(v_anchor, v_anchor, v_row.rrule,
                                   v_anchor + INTERVAL '1 microsecond',
                                   'infinity'::TIMESTAMPTZ)
            WHERE occ_start > v_anchor;

            IF v_next IS NOT NULL THEN
              v_delta := v_next - v_anchor;
              -- Decrement COUNT on the copy so the regeneration chain stays bounded.
              v_new_rrule := CASE WHEN v_rr_count IS NOT NULL
                THEN regexp_replace(v_row.rrule, 'COUNT=\d+', 'COUNT=' || (v_rr_count - 1))
                ELSE v_row.rrule END;

              INSERT INTO tasks (
                mailbox_id, parent_id, title, description, status, priority,
                start_at, due_at, reminder_at, assignee_user_id,
                linked_message_id, linked_message_received_at, linked_event_id,
                categories, rrule, sort_order, jmap_state
              ) VALUES (
                p_mailbox_id, v_row.parent_id, v_row.title, v_row.description,
                'needs-action', v_row.priority,
                CASE WHEN v_row.start_at    IS NOT NULL THEN v_row.start_at    + v_delta END,
                CASE WHEN v_row.due_at      IS NOT NULL THEN v_row.due_at      + v_delta END,
                CASE WHEN v_row.reminder_at IS NOT NULL THEN v_row.reminder_at + v_delta END,
                v_row.assignee_user_id,
                v_row.linked_message_id, v_row.linked_message_received_at, v_row.linked_event_id,
                v_row.categories, v_new_rrule,
                -- QoL #20: the spawned successor appends at the end of the manual order.
                (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM tasks WHERE mailbox_id = p_mailbox_id),
                (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM tasks WHERE mailbox_id = p_mailbox_id)
              )
              RETURNING id INTO v_new_id;

              PERFORM notify_task_state(p_mailbox_id, 'task_created', v_new_id);
            END IF;
          END IF;
        END IF;
        IF v_row.reminder_at IS DISTINCT FROM v_prev_reminder
           OR v_row.status IN ('completed','cancelled') THEN
          PERFORM cancel_source_reminders(v_row.mailbox_id, 'task', v_id);
        END IF;
        IF v_prev_status NOT IN ('completed','cancelled') AND v_row.status IN ('completed','cancelled') THEN
          PERFORM finish_task_followup(v_row.mailbox_id, v_id, v_owner_user_id);
        END IF;
        v_updated := v_updated || to_jsonb(v_id);
      ELSE
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'task not found'));
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'Task');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_task_set_destroy(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_id           BIGINT;
  v_list_id      BIGINT;
  v_list_ids     BIGINT[];
  v_destroyed    JSONB := '[]'::JSONB;
  v_notDestroyed JSONB := '{}'::JSONB;
  v_new_state    BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;

  SELECT array_agg(DISTINCT list_id ORDER BY list_id) INTO v_list_ids
    FROM tasks
   WHERE id = ANY(COALESCE(p_ids, ARRAY[]::BIGINT[]))
     AND mailbox_id = p_mailbox_id
     AND list_id IS NOT NULL;
  IF v_list_ids IS NOT NULL THEN
    -- Tolerate 0 rows under FORCE RLS (non-owner member destroying a shared-list task via personal surface).
    PERFORM 1 FROM task_lists WHERE id = ANY(v_list_ids) ORDER BY id FOR NO KEY UPDATE;
  END IF;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      DELETE FROM tasks
      WHERE id = v_id AND mailbox_id = p_mailbox_id
      RETURNING list_id INTO v_list_id;

      IF FOUND THEN
        PERFORM cancel_source_reminders(p_mailbox_id, 'task', v_id);
        v_destroyed := v_destroyed || to_jsonb(v_id);
        PERFORM notify_task_state(p_mailbox_id, 'task_destroyed', v_id);
        -- C1 fix: same shared-list reachability gap as jmap_task_set_update.
        IF v_list_id IS NOT NULL THEN
          PERFORM notify_task_list_state(v_list_id, 'task_destroyed', v_id);
        END IF;
      ELSE
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'task not found'));
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'serverFail', 'description', 'destroy failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'Task');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'destroyed', v_destroyed,
    'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql;

-- sql/reducers/task_list_tasks.sql
CREATE OR REPLACE FUNCTION task_list_tasks(
  p_user_id BIGINT,
  p_list_id BIGINT
) RETURNS JSONB AS $$
DECLARE
  v_state  BIGINT;
  v_result JSONB;
BEGIN
  -- The worker read transaction is read-only. Authorize the list and fetch
  -- both its state and its tasks in the same statement snapshot.
  SELECT l.state_seq, COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
      'id', t.id::TEXT,
      'title', t.title,
      'description', t.description,
      'status', t.status,
      'priority', t.priority,
      'startAt', t.start_at,
      'dueAt', t.due_at,
      'reminderAt', t.reminder_at,
      'completedAt', t.completed_at,
      'assigneeUserId', t.assignee_user_id::TEXT,
      'assigneeEmail', au.email,
      'assigneeName', au.display_name,
      'parentId', t.parent_id::TEXT,
      'linkedMessageId', m.id::TEXT,
      'linkedMessageReceivedAt', m.received_at,
      'linkedEventId', t.linked_event_id::TEXT,
      'categories', t.categories,
      'recurrenceRule', t.rrule,
      'sortOrder', t.sort_order,
      'checklist', COALESCE(t.checklist, '[]'::JSONB),
      'listId', t.list_id::TEXT,
      'creatorEmail', mb.email,
      'creatorName', mb.display_name,
      'createdAt', t.created_at,
      'updatedAt', t.updated_at
    ) ORDER BY t.sort_order ASC, t.priority DESC, t.due_at NULLS LAST, t.created_at DESC)
    FROM tasks t
    LEFT JOIN users au ON au.id = t.assignee_user_id
    JOIN mailboxes mb ON mb.id = t.mailbox_id
    LEFT JOIN messages m ON m.mailbox_id = t.mailbox_id AND mb.user_id = p_user_id
      AND m.id = t.linked_message_id AND m.received_at = t.linked_message_received_at
      AND NOT m.is_deleted AND check_user_app_entitlement(p_user_id, 'mail')
    WHERE t.list_id = l.id
  ), '[]'::JSONB) INTO v_state, v_result
  FROM task_lists l
  WHERE l.id = p_list_id AND task_list_role(l.id, p_user_id) IS NOT NULL;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  RETURN jsonb_build_object('listId', p_list_id::TEXT, 'state', v_state::TEXT, 'list', v_result);
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION task_list_task_set(
  p_user_id  BIGINT,
  p_list_id  BIGINT,
  p_creates  JSONB DEFAULT NULL,
  p_updates  JSONB DEFAULT NULL,
  p_destroys JSONB DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_mailbox_id    BIGINT;
  v_old_state     BIGINT;
  v_new_state     BIGINT;
  v_created       JSONB := '{}'::JSONB;
  v_notCreated    JSONB := '{}'::JSONB;
  v_updated       JSONB := '[]'::JSONB;
  v_notUpdated    JSONB := '{}'::JSONB;
  v_destroyed     JSONB := '[]'::JSONB;
  v_notDestroyed  JSONB := '{}'::JSONB;
  v_key           TEXT;
  v_constraint    TEXT;
  v_client_key    TEXT;
  v_obj           JSONB;
  v_patch         JSONB;
  v_id            BIGINT;
  v_email         TEXT;
  v_assignee_id   BIGINT;
  v_assignee_set  BOOLEAN;
  v_row           tasks%ROWTYPE;
  v_prev_status   TEXT;
  v_prev_assignee BIGINT;
  v_prev_due     TIMESTAMPTZ;
  v_prev_reminder TIMESTAMPTZ;
  v_new_id        BIGINT;
  v_anchor        TIMESTAMPTZ;
  v_next          TIMESTAMPTZ;
  v_delta         INTERVAL;
  v_rr_count      INT;
  v_new_rrule     TEXT;
  v_user_ids      BIGINT[];
  v_mailbox_ids   BIGINT[];
BEGIN
  SELECT state_seq INTO v_old_state FROM task_lists
  WHERE id = p_list_id AND task_list_role(p_list_id, p_user_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  -- Canonical lock order: users (sorted) -> mailboxes (sorted) -> task_lists -> tasks (sorted).
  SELECT array_agg(DISTINCT u_id ORDER BY u_id) INTO v_user_ids
  FROM (
    SELECT p_user_id AS u_id WHERE p_user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(COALESCE(p_creates, '{}'::JSONB)) e(k, obj)
      CROSS JOIN LATERAL resolve_identity(NULLIF(btrim(e.obj->>'assigneeEmail'), '')) ri
     WHERE NULLIF(btrim(e.obj->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(COALESCE(p_updates, '{}'::JSONB)) e(k, patch)
      CROSS JOIN LATERAL resolve_identity(NULLIF(btrim(e.patch->>'assigneeEmail'), '')) ri
     WHERE (e.patch ? 'assigneeEmail')
       AND NULLIF(btrim(e.patch->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
  ) u;

  IF v_user_ids IS NOT NULL THEN
    PERFORM 1 FROM users WHERE id = ANY(v_user_ids) ORDER BY id FOR KEY SHARE;
  END IF;

  SELECT array_agg(DISTINCT mb_id ORDER BY mb_id) INTO v_mailbox_ids
  FROM (
    SELECT mb.id AS mb_id
      FROM mailboxes mb
     WHERE v_user_ids IS NOT NULL
       AND mb.user_id = ANY(v_user_ids)
       AND mb.is_primary
    UNION
    SELECT t.mailbox_id AS mb_id
      FROM tasks t
     WHERE t.list_id = p_list_id
       AND (
         (p_updates IS NOT NULL AND t.id IN (
           SELECT k::BIGINT FROM jsonb_object_keys(p_updates) AS k WHERE k ~ '^[0-9]+$'
         ))
         OR (p_destroys IS NOT NULL AND t.id IN (
           SELECT d::BIGINT FROM jsonb_array_elements_text(p_destroys) AS d WHERE d ~ '^[0-9]+$'
         ))
       )
  ) m;

  IF v_mailbox_ids IS NOT NULL THEN
    PERFORM 1 FROM mailboxes WHERE id = ANY(v_mailbox_ids) ORDER BY id FOR NO KEY UPDATE;
  END IF;

  SELECT state_seq INTO v_old_state FROM task_lists
  WHERE id = p_list_id AND task_list_role(p_list_id, p_user_id) IS NOT NULL
  FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  -- ── create ────────────────────────────────────────────────────────────
  IF p_creates IS NOT NULL THEN
    SELECT id INTO v_mailbox_id FROM mailboxes WHERE user_id = p_user_id AND is_primary;

    FOR v_client_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
    LOOP
      BEGIN
        IF v_mailbox_id IS NULL THEN
          RAISE EXCEPTION 'caller has no primary mailbox'
            USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"no primary mailbox"}';
        END IF;

        v_email := NULLIF(btrim(v_obj->>'assigneeEmail'), '');
        v_assignee_id := NULL;
        IF v_email IS NOT NULL THEN
          SELECT user_id INTO v_assignee_id FROM resolve_identity(v_email);
          IF v_assignee_id IS NULL OR task_list_role(p_list_id, v_assignee_id) IS NULL THEN
            RAISE EXCEPTION 'assigneeEmail % is not a member of this list', v_email
              USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"assignee is not a list member"}';
          END IF;
        END IF;

        v_key := NULL;
        IF v_obj->>'linkedMessageId' IS NOT NULL OR v_obj->>'linkedMessageReceivedAt' IS NOT NULL THEN
          v_key := task_message_key(v_mailbox_id, (v_obj->>'linkedMessageId')::BIGINT,
                                    (v_obj->>'linkedMessageReceivedAt')::TIMESTAMPTZ);
          IF v_key IS NULL THEN
            v_notCreated := v_notCreated || jsonb_build_object(v_client_key, jsonb_build_object('type','notFound'));
            CONTINUE;
          END IF;
        END IF;
        INSERT INTO tasks (
          mailbox_id, list_id, parent_id, title, description, status, priority,
          start_at, due_at, reminder_at, assignee_user_id,
          source_dedup_key, linked_message_id, linked_message_received_at, linked_event_id,
          categories, rrule, sort_order, checklist, jmap_state
        )
        SELECT v_mailbox_id, p_list_id,
          (SELECT id FROM tasks WHERE id = (v_obj->>'parentId')::BIGINT AND list_id = p_list_id),
          COALESCE(v_obj->>'title', 'Untitled Task'),
          v_obj->>'description',
          COALESCE(v_obj->>'status', 'needs-action'),
          COALESCE((v_obj->>'priority')::INT, 0),
          (v_obj->>'startAt')::TIMESTAMPTZ,
          (v_obj->>'dueAt')::TIMESTAMPTZ,
          (v_obj->>'reminderAt')::TIMESTAMPTZ,
          v_assignee_id,
          v_key, (v_obj->>'linkedMessageId')::BIGINT,
          (v_obj->>'linkedMessageReceivedAt')::TIMESTAMPTZ,
          (SELECT ce.id FROM calendar_events ce JOIN calendars c ON c.id = ce.calendar_id
            WHERE ce.id = (v_obj->>'linkedEventId')::BIGINT AND c.mailbox_id = v_mailbox_id),
          COALESCE(array(SELECT jsonb_array_elements_text(v_obj->'categories')), '{}'),
          v_obj->>'recurrenceRule',
          -- Board order is PER-LIST (the plan's "board order is per-list" call).
          COALESCE((v_obj->>'sortOrder')::DOUBLE PRECISION,
                   (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM tasks WHERE list_id = p_list_id)),
          task_checklist_normalize(v_obj->'checklist'),
          -- Per-row jmap_state stays scoped to the creator's MAILBOX (not the
          -- list) — trg_journal_task (V095) journals this write under
          -- v_mailbox_id automatically, keeping the creator's own personal
          -- Task/changes cursor truthful even though the row is list-owned.
          (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM tasks WHERE mailbox_id = v_mailbox_id)
        WHERE task_list_role(p_list_id, p_user_id) IS NOT NULL
        RETURNING id INTO v_id;

        IF NOT FOUND THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_client_key,
            jsonb_build_object('type', 'notFound', 'description', 'task list not found'));
          CONTINUE;
        END IF;
        PERFORM notify_task_list_state(p_list_id, 'task_created', v_id);

        IF v_assignee_id IS NOT NULL AND v_assignee_id IS DISTINCT FROM p_user_id THEN
          BEGIN
            PERFORM notify_task_assignee(v_mailbox_id, v_id, v_assignee_id, v_obj->>'title');
          EXCEPTION WHEN OTHERS THEN
            NULL; -- ponytail: best-effort notification, not load-bearing for the create
          END;
        END IF;

        v_created := v_created || jsonb_build_object(v_client_key, jsonb_build_object('id', v_id::TEXT));
      EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        IF v_constraint <> 'tasks_mailbox_source_dedup_uidx' THEN RAISE; END IF;
        v_notCreated := v_notCreated || jsonb_build_object(v_client_key, jsonb_build_object('type','alreadyExists'));
      WHEN OTHERS THEN
        v_notCreated := v_notCreated || jsonb_build_object(
          v_client_key, jsonb_build_object('type', 'invalidArguments', 'description', 'creation failed'));
      END;
    END LOOP;
  END IF;

  -- ── update ────────────────────────────────────────────────────────────
  IF p_updates IS NOT NULL THEN
    FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
    LOOP
      BEGIN
        v_assignee_set := v_patch ? 'assigneeEmail';
        v_assignee_id  := NULL;
        IF v_assignee_set THEN
          v_email := NULLIF(btrim(v_patch->>'assigneeEmail'), '');
          IF v_email IS NOT NULL THEN
            SELECT user_id INTO v_assignee_id FROM resolve_identity(v_email);
            IF v_assignee_id IS NULL OR task_list_role(p_list_id, v_assignee_id) IS NULL THEN
              RAISE EXCEPTION 'assigneeEmail % is not a member of this list', v_email
                USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"assignee is not a list member"}';
            END IF;
          END IF;
        END IF;

        SELECT status, assignee_user_id, due_at, reminder_at
        INTO v_prev_status, v_prev_assignee, v_prev_due, v_prev_reminder
        FROM tasks WHERE id = v_id AND list_id = p_list_id
          AND task_list_role(p_list_id, p_user_id) IS NOT NULL FOR UPDATE;

        UPDATE tasks SET
          title = COALESCE(v_patch->>'title', title),
          description = COALESCE(v_patch->>'description', description),
          status = COALESCE(v_patch->>'status', status),
          priority = COALESCE((v_patch->>'priority')::INT, priority),
          start_at = CASE WHEN v_patch ? 'startAt' THEN (v_patch->>'startAt')::TIMESTAMPTZ ELSE start_at END,
          due_at = CASE WHEN v_patch ? 'dueAt' THEN (v_patch->>'dueAt')::TIMESTAMPTZ ELSE due_at END,
          reminder_at = CASE WHEN v_patch ? 'reminderAt' THEN (v_patch->>'reminderAt')::TIMESTAMPTZ ELSE reminder_at END,
          completed_at = CASE
            WHEN v_patch->>'status' = 'completed' AND status != 'completed' AND NOT v_patch ? 'completedAt' THEN now()
            WHEN v_patch ? 'completedAt' THEN (v_patch->>'completedAt')::TIMESTAMPTZ
            WHEN v_patch ? 'status' AND v_patch->>'status' != 'completed' AND status = 'completed' THEN NULL
            ELSE completed_at
          END,
          assignee_user_id = CASE WHEN v_assignee_set THEN v_assignee_id ELSE assignee_user_id END,
          parent_id = CASE
            WHEN v_patch ? 'parentId' THEN
              (SELECT id FROM tasks WHERE id = NULLIF(v_patch->>'parentId', '')::BIGINT
                 AND list_id = p_list_id AND id <> v_id)
            ELSE parent_id
          END,
          categories = COALESCE(array(SELECT jsonb_array_elements_text(v_patch->'categories')), categories),
          rrule = COALESCE(v_patch->>'recurrenceRule', rrule),
          sort_order = COALESCE((v_patch->>'sortOrder')::DOUBLE PRECISION, sort_order),
          checklist = CASE WHEN v_patch ? 'checklist'
            THEN task_checklist_normalize(v_patch->'checklist') ELSE checklist END,
          updated_at = now(),
          jmap_state = jmap_state + 1
        WHERE id = v_id AND list_id = p_list_id
          AND task_list_role(p_list_id, p_user_id) IS NOT NULL
        RETURNING * INTO v_row;

        IF FOUND THEN
          PERFORM notify_task_list_state(p_list_id, 'task_updated', v_id);

          IF v_row.status IS DISTINCT FROM v_prev_status THEN
            INSERT INTO task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'status_change',
                    jsonb_build_object('old', v_prev_status, 'new', v_row.status));
          END IF;
          IF v_row.assignee_user_id IS DISTINCT FROM v_prev_assignee THEN
            INSERT INTO task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'assignee_change',
                    jsonb_build_object('old', v_prev_assignee, 'new', v_row.assignee_user_id));
          END IF;
          IF v_row.due_at IS DISTINCT FROM v_prev_due THEN
            INSERT INTO task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'due_change',
                    jsonb_build_object('old', v_prev_due, 'new', v_row.due_at));
          END IF;

          IF v_assignee_set AND v_assignee_id IS NOT NULL
             AND v_assignee_id IS DISTINCT FROM v_prev_assignee THEN
            BEGIN
              PERFORM notify_task_assignee(v_row.mailbox_id, v_id, v_assignee_id, v_row.title);
            EXCEPTION WHEN OTHERS THEN
              NULL; -- ponytail: best-effort notification, not load-bearing for the update
            END;
          END IF;

          -- Recurring regeneration (mirrors jmap_task_set_update): the
          -- spawned successor carries list_id forward so the series stays
          -- in the same shared list.
          IF v_patch->>'status' = 'completed'
             AND COALESCE(v_prev_status, '') <> 'completed'
             AND v_row.rrule IS NOT NULL AND v_row.rrule <> '' THEN

            v_rr_count := substring(v_row.rrule FROM 'COUNT=(\d+)')::INT;
            v_anchor   := COALESCE(v_row.due_at, v_row.start_at);

            IF v_anchor IS NOT NULL AND (v_rr_count IS NULL OR v_rr_count > 1) THEN
              SELECT MIN(occ_start) INTO v_next
              FROM expand_recurrence(v_anchor, v_anchor, v_row.rrule,
                                     v_anchor + INTERVAL '1 microsecond',
                                     'infinity'::TIMESTAMPTZ)
              WHERE occ_start > v_anchor;

              IF v_next IS NOT NULL THEN
                v_delta := v_next - v_anchor;
                v_new_rrule := CASE WHEN v_rr_count IS NOT NULL
                  THEN regexp_replace(v_row.rrule, 'COUNT=\d+', 'COUNT=' || (v_rr_count - 1))
                  ELSE v_row.rrule END;

                INSERT INTO tasks (
                  mailbox_id, list_id, parent_id, title, description, status, priority,
                  start_at, due_at, reminder_at, assignee_user_id,
                  linked_message_id, linked_message_received_at, linked_event_id,
                  categories, rrule, sort_order, jmap_state
                )
                SELECT v_row.mailbox_id, p_list_id, v_row.parent_id, v_row.title, v_row.description,
                  'needs-action', v_row.priority,
                  CASE WHEN v_row.start_at    IS NOT NULL THEN v_row.start_at    + v_delta END,
                  CASE WHEN v_row.due_at      IS NOT NULL THEN v_row.due_at      + v_delta END,
                  CASE WHEN v_row.reminder_at IS NOT NULL THEN v_row.reminder_at + v_delta END,
                  v_row.assignee_user_id,
                  v_row.linked_message_id, v_row.linked_message_received_at, v_row.linked_event_id,
                  v_row.categories, v_new_rrule,
                  (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM tasks WHERE list_id = p_list_id),
                  (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM tasks WHERE mailbox_id = v_row.mailbox_id)
                WHERE task_list_role(p_list_id, p_user_id) IS NOT NULL
                RETURNING id INTO v_new_id;

                IF FOUND THEN
                  PERFORM notify_task_list_state(p_list_id, 'task_created', v_new_id);
                END IF;
              END IF;
            END IF;
          END IF;
          IF v_row.reminder_at IS DISTINCT FROM v_prev_reminder
             OR v_row.status IN ('completed','cancelled') THEN
            PERFORM cancel_source_reminders(v_row.mailbox_id, 'task', v_id);
          END IF;
          IF v_prev_status NOT IN ('completed','cancelled') AND v_row.status IN ('completed','cancelled') THEN
            PERFORM finish_task_followup(v_row.mailbox_id, v_id, p_user_id);
          END IF;
          v_updated := v_updated || to_jsonb(v_id);
        ELSE
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'notFound', 'description', 'task not found'));
        END IF;
      EXCEPTION WHEN OTHERS THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
      END;
    END LOOP;
  END IF;

  -- ── destroy ───────────────────────────────────────────────────────────
  IF p_destroys IS NOT NULL THEN
    FOR v_id IN SELECT d::BIGINT FROM jsonb_array_elements_text(p_destroys) AS d ORDER BY d::BIGINT
    LOOP
      BEGIN
        DELETE FROM tasks WHERE id = v_id AND list_id = p_list_id
          AND task_list_role(p_list_id, p_user_id) IS NOT NULL RETURNING mailbox_id INTO v_mailbox_id;
        IF FOUND THEN
          PERFORM cancel_source_reminders(v_mailbox_id, 'task', v_id);
          v_destroyed := v_destroyed || to_jsonb(v_id);
          PERFORM notify_task_list_state(p_list_id, 'task_destroyed', v_id);
        ELSE
          v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'notFound', 'description', 'task not found'));
        END IF;
      EXCEPTION WHEN OTHERS THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'serverFail', 'description', 'destroy failed'));
      END;
    END LOOP;
  END IF;

  -- A revocation during the batch aborts any earlier mutations and pushes.
  SELECT state_seq INTO v_new_state FROM task_lists
  WHERE id = p_list_id AND task_list_role(p_list_id, p_user_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  RETURN jsonb_build_object(
    'listId', p_list_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created, 'notCreated', v_notCreated,
    'updated', v_updated, 'notUpdated', v_notUpdated,
    'destroyed', v_destroyed, 'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql;

-- sql/reducers/tasks_assigned.sql
CREATE OR REPLACE FUNCTION tasks_assigned_to_me(p_user_id BIGINT)
RETURNS JSONB AS $$
DECLARE
  v_out JSONB := '[]'::JSONB;
  v_row RECORD;
BEGIN
  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'tasks_assigned_to_me requires a user'
      USING ERRCODE = 'BZ034', HINT = '{"type":"missing_user"}';
  END IF;
  FOR v_row IN
    SELECT t.id, t.title, t.description, t.status, t.priority, t.start_at, t.due_at,
           t.completed_at, t.checklist, t.list_id, t.updated_at, tl.name AS list_name,
           mb.email AS owner_email, mb.display_name AS owner_name
    FROM tasks t
    LEFT JOIN task_lists tl ON tl.id = t.list_id
    JOIN mailboxes mb ON mb.id = t.mailbox_id
    WHERE t.assignee_user_id = p_user_id
      AND (t.list_id IS NULL OR task_list_role(t.list_id, p_user_id) IS NOT NULL)
    ORDER BY (t.status IN ('completed','cancelled')), t.due_at NULLS LAST, t.priority DESC, t.created_at DESC
  LOOP
    v_out := v_out || jsonb_build_object(
      'id', v_row.id::TEXT, 'title', v_row.title, 'description', v_row.description,
      'status', v_row.status, 'priority', v_row.priority,
      'startAt', v_row.start_at, 'dueAt', v_row.due_at, 'completedAt', v_row.completed_at,
      'checklist', COALESCE(v_row.checklist, '[]'::JSONB),
      'listId', v_row.list_id::TEXT, 'listName', v_row.list_name,
      'ownerEmail', v_row.owner_email, 'ownerName', v_row.owner_name,
      'updatedAt', v_row.updated_at);
  END LOOP;
  RETURN v_out;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.task_assignee_set_status(
  p_user_id BIGINT,
  p_task_id BIGINT,
  p_status  TEXT
) RETURNS JSONB AS $$
DECLARE
  v_row        public.tasks%ROWTYPE;
  v_prev_status TEXT;
  v_mailbox_id BIGINT;
  v_list_id    BIGINT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_status IS NULL OR p_status NOT IN ('needs-action', 'in-progress', 'completed', 'cancelled') THEN
    RAISE EXCEPTION 'invalid task status %', p_status
      USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"invalid status"}';
  END IF;

  SELECT mailbox_id, list_id INTO v_mailbox_id, v_list_id
  FROM public.tasks
  WHERE id = p_task_id
    AND assignee_user_id = p_user_id
    AND (list_id IS NULL OR public.task_list_role(list_id, p_user_id) IS NOT NULL);

  IF NOT FOUND THEN
    RAISE EXCEPTION 'task not found or not assigned to caller'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  -- Canonical lock order: users -> mailboxes -> task_lists -> tasks -> task_activity -> journal.
  PERFORM 1 FROM public.users WHERE id = p_user_id FOR KEY SHARE;
  PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR NO KEY UPDATE;
  IF v_list_id IS NOT NULL THEN
    PERFORM 1 FROM public.task_lists WHERE id = v_list_id FOR NO KEY UPDATE;
  END IF;

  SELECT status INTO v_prev_status FROM public.tasks
  WHERE id = p_task_id AND mailbox_id = v_mailbox_id AND assignee_user_id = p_user_id
    AND (list_id IS NULL OR public.task_list_role(list_id, p_user_id) IS NOT NULL) FOR UPDATE;

  UPDATE public.tasks SET
    status = p_status,
    completed_at = CASE
      WHEN p_status = 'completed' AND status != 'completed' THEN now()
      WHEN p_status != 'completed' AND status = 'completed' THEN NULL
      ELSE completed_at
    END,
    updated_at = now(),
    jmap_state = jmap_state + 1
  WHERE id = p_task_id AND mailbox_id = v_mailbox_id
    AND assignee_user_id = p_user_id
    AND (list_id IS NULL OR public.task_list_role(list_id, p_user_id) IS NOT NULL)
  RETURNING * INTO v_row;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'task not found or not assigned to caller'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  IF p_status IN ('completed','cancelled') AND v_prev_status NOT IN ('completed','cancelled') THEN
    PERFORM public.cancel_source_reminders(v_mailbox_id, 'task', p_task_id);
    PERFORM public.finish_task_followup(v_mailbox_id, p_task_id, p_user_id);
  END IF;

  INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
  VALUES (p_task_id, v_row.mailbox_id, p_user_id, 'status_change',
          jsonb_build_object('old', NULL, 'new', v_row.status));

  -- The OWNER's personal view syncs via the task secondary seam (their own
  -- mailbox channel); a list task ALSO gets the list seam so every member's
  -- board re-fetches.
  PERFORM public.notify_task_state(v_row.mailbox_id, 'task_updated', p_task_id);
  IF v_row.list_id IS NOT NULL THEN
    PERFORM public.notify_task_list_state(v_row.list_id, 'task_updated', p_task_id);
  END IF;

  RETURN jsonb_build_object('id', v_row.id::TEXT, 'status', v_row.status);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;
SELECT public.apply_worker_ownership('public.task_assignee_set_status(bigint,bigint,text)'::regprocedure);

-- sql/reducers/jmap_email.sql
CREATE OR REPLACE FUNCTION jmap_email_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_id           BIGINT;
  v_patch        JSONB;
  v_updated      JSONB    := '{}'::JSONB;
  v_notUpdated   JSONB    := '{}'::JSONB;
  v_old_state    BIGINT;
  v_new_state    BIGINT;
  v_folder_id    BIGINT;
  v_old_folder   BIGINT;
  v_msg_received_at TIMESTAMPTZ;
  v_is_read      BOOL;
  -- Patchable message fields before/after this message's patch, and whether
  -- anything (fields or labels) actually changed.
  v_fields_before JSONB;
  v_unflag BOOLEAN;
  v_trash BOOLEAN;
  v_fields_after  JSONB;
  v_changed       BOOL;
  -- RFC 8620 §5.3 JSON Pointer patch-path accumulators (per message).
  v_patch_key     TEXT;
  v_patch_val     JSONB;
  v_patch_type    TEXT;
  v_subkey        TEXT;
  v_patch_kw      JSONB;
  v_has_kw_patch  BOOL;
  v_patch_mb_add  BIGINT[];
  v_patch_mb_del  BIGINT[];
  v_has_mb_patch  BOOL;
  v_patch_err     TEXT;
  v_tag_id_chk    BIGINT;
  -- ponytail: collect successful ids → ONE bump + N journal rows + ONE push after loop.
  v_updated_ids  BIGINT[] := '{}'::BIGINT[];
BEGIN
  -- Capture oldState + acquire canonical #481 mailbox lock BEFORE locking messages.
  SELECT jmap_email_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  v_new_state := v_old_state;  -- fallback if no messages are updated

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      -- Verify message exists
      SELECT is_read, received_at,
             jsonb_build_array(is_read, is_flagged, is_answered, is_draft,
                               flag_due_at, flag_reminder_at, pinned_at)
      INTO v_is_read, v_msg_received_at, v_fields_before
      FROM messages WHERE id = v_id AND mailbox_id = p_mailbox_id FOR UPDATE;
      v_changed := FALSE;

      IF NOT FOUND THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;
      SELECT mt.tag_id INTO v_old_folder
      FROM message_tags mt JOIN tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
      WHERE mt.message_id = v_id AND mt.received_at = v_msg_received_at AND mt.is_primary
      LIMIT 1
      FOR UPDATE OF mt;

      IF jsonb_typeof(v_patch) != 'object' THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidPatch', 'description', 'Patch must be a JSON object'));
        CONTINUE;
      END IF;

      -- Parse and validate RFC 8620 §5.3 JSON Pointer patch paths (keywords/*, mailboxIds/*).
      -- Unsupported or conflicting slash paths fail with invalidPatch rather than being
      -- silently acknowledged in updated (#22/#255).
      v_patch_kw     := '{}'::JSONB;
      v_has_kw_patch := FALSE;
      v_patch_mb_add := '{}'::BIGINT[];
      v_patch_mb_del := '{}'::BIGINT[];
      v_has_mb_patch := FALSE;
      v_patch_err    := NULL;

      FOR v_patch_key, v_patch_val IN
        SELECT k, v FROM jsonb_each(v_patch) AS p(k, v) ORDER BY k
      LOOP
        IF position('/' IN v_patch_key) > 0 THEN
          IF v_patch_key LIKE 'keywords/%' THEN
            IF v_patch ? 'keywords' THEN
              v_patch_err := 'Cannot specify both keywords and keywords/* patch paths';
              EXIT;
            END IF;
            v_subkey := replace(replace(substring(v_patch_key FROM 10), '~1', '/'), '~0', '~');
            IF v_subkey NOT IN ('$seen', '$flagged', '$answered', '$draft') THEN
              v_patch_err := 'Unsupported keyword patch path: ' || v_patch_key;
              EXIT;
            END IF;
            v_patch_type := jsonb_typeof(v_patch_val);
            IF v_patch_type = 'boolean' THEN
              v_patch_kw := v_patch_kw || jsonb_build_object(v_subkey, v_patch_val);
            ELSIF v_patch_type = 'null' THEN
              v_patch_kw := v_patch_kw || jsonb_build_object(v_subkey, to_jsonb(FALSE));
            ELSE
              v_patch_err := 'Invalid keyword patch value for ' || v_patch_key;
              EXIT;
            END IF;
            v_has_kw_patch := TRUE;
          ELSIF v_patch_key LIKE 'mailboxIds/%' THEN
            IF v_patch ? 'mailboxIds' THEN
              v_patch_err := 'Cannot specify both mailboxIds and mailboxIds/* patch paths';
              EXIT;
            END IF;
            v_subkey := replace(replace(substring(v_patch_key FROM 12), '~1', '/'), '~0', '~');
            IF v_subkey !~ '^[1-9][0-9]{0,18}$'
               OR (length(v_subkey) = 19 AND v_subkey > '9223372036854775807')
            THEN
              v_patch_err := 'Invalid mailboxIds patch path: ' || v_patch_key;
              EXIT;
            END IF;
            v_tag_id_chk := v_subkey::BIGINT;
            PERFORM 1 FROM tags
            WHERE id = v_tag_id_chk AND mailbox_id = p_mailbox_id;
            IF NOT FOUND THEN
              RAISE EXCEPTION 'Tag not found'
                USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden","tag_id":"' || v_tag_id_chk || '"}';
            END IF;
            v_patch_type := jsonb_typeof(v_patch_val);
            IF v_patch_type = 'boolean' THEN
              IF v_patch_val = 'true'::JSONB THEN
                v_patch_mb_add := array_append(v_patch_mb_add, v_tag_id_chk);
              ELSE
                v_patch_mb_del := array_append(v_patch_mb_del, v_tag_id_chk);
              END IF;
            ELSIF v_patch_type = 'null' THEN
              v_patch_mb_del := array_append(v_patch_mb_del, v_tag_id_chk);
            ELSE
              v_patch_err := 'Invalid mailboxIds patch value for ' || v_patch_key;
              EXIT;
            END IF;
            v_has_mb_patch := TRUE;
          ELSE
            v_patch_err := 'Unsupported patch path: ' || v_patch_key;
            EXIT;
          END IF;
        END IF;
      END LOOP;

      IF v_patch_err IS NOT NULL THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidPatch', 'description', v_patch_err));
        CONTINUE;
      END IF;

      v_unflag := COALESCE((CASE WHEN v_has_kw_patch THEN v_patch_kw ELSE v_patch->'keywords' END
                            ->>'$flagged')::BOOLEAN = FALSE, FALSE);
      v_trash := FALSE;

      -- Handle keywords update (whole object or RFC 8620 keywords/* patch paths)
      IF v_patch ? 'keywords' OR v_has_kw_patch THEN
        DECLARE
          v_kw JSONB := CASE WHEN v_has_kw_patch THEN v_patch_kw ELSE v_patch->'keywords' END;
          v_new_read BOOL;
          v_old_read BOOL;
        BEGIN
          SELECT is_read INTO v_old_read
          FROM messages WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;

          UPDATE messages SET
            is_read = COALESCE((v_kw->>'$seen')::BOOL, is_read),
            is_flagged = COALESCE((v_kw->>'$flagged')::BOOL, is_flagged),
            is_answered = COALESCE((v_kw->>'$answered')::BOOL, is_answered),
            is_draft = COALESCE((v_kw->>'$draft')::BOOL, is_draft),
            -- Clearing the follow-up flag clears its due/reminder instants so a
            -- stale flag_reminder_at never fires for an un-flagged message (A2).
            flag_due_at = CASE WHEN (v_kw->>'$flagged') = 'false' THEN NULL ELSE flag_due_at END,
            flag_reminder_at = CASE WHEN (v_kw->>'$flagged') = 'false' THEN NULL ELSE flag_reminder_at END
          WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id
          RETURNING is_read INTO v_new_read;

          -- Adjust unread count on ALL tags for this message
          IF v_new_read IS DISTINCT FROM v_old_read THEN
            UPDATE tags SET
                unread_count = GREATEST(0, unread_count + CASE WHEN v_new_read THEN -1 ELSE 1 END),
                jmap_state   = jmap_state + 1
            WHERE mailbox_id = p_mailbox_id
              AND id IN (
                SELECT tag_id FROM message_tags
                WHERE message_id = v_id
                  AND received_at = v_msg_received_at
              );
          END IF;
        END;
      END IF;

      -- Only flagReminderAt schedules delivery. Unflag wins over dates in the same patch.
      IF NOT v_unflag AND v_patch ? 'flagDueAt' THEN
        UPDATE messages SET flag_due_at = NULLIF(v_patch->>'flagDueAt', '')::TIMESTAMPTZ
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;
      IF NOT v_unflag AND v_patch ? 'flagReminderAt' THEN
        UPDATE messages SET flag_reminder_at = NULLIF(v_patch->>'flagReminderAt', '')::TIMESTAMPTZ
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;

      -- Handle pinned toggle (true → NOW(), null/false → NULL)
      IF v_patch ? 'pinned' THEN
        UPDATE messages SET pinned_at = CASE WHEN (v_patch->>'pinned')::BOOL THEN NOW() ELSE NULL END
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;

      -- Handle mailboxIds (whole object or RFC 8620 mailboxIds/* patch paths)
      IF v_patch ? 'mailboxIds' OR v_has_mb_patch THEN
        DECLARE
          v_new_primary BIGINT;
          v_tag_id      BIGINT;
          v_add_group   TEXT;
          v_want_tags   BIGINT[] := '{}'::BIGINT[];
          v_inbox_id    BIGINT;
          v_return_to_inbox BOOLEAN;
        BEGIN
          IF v_patch ? 'mailboxIds' THEN
            -- Validate every tag before choosing the primary membership.
            FOR v_tag_id IN SELECT key::BIGINT FROM jsonb_each(v_patch->'mailboxIds')
            LOOP
              -- Verify tag belongs to p_mailbox_id's mailbox (R3: ownership check)
              PERFORM 1 FROM tags
              WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
              IF NOT FOUND THEN
                RAISE EXCEPTION 'Tag not found'
                  USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden","tag_id":"' || v_tag_id || '"}';
              END IF;

              v_want_tags := array_append(v_want_tags, v_tag_id);
            END LOOP;
          ELSE
            -- Start from current tag set and apply mailboxIds/* add/remove patches.
            SELECT COALESCE(array_agg(mt.tag_id ORDER BY mt.is_primary DESC, mt.tag_id), '{}'::BIGINT[])
            INTO v_want_tags
            FROM message_tags mt
            JOIN messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
            WHERE mt.message_id = v_id
              AND mt.received_at = v_msg_received_at
              AND m.mailbox_id = p_mailbox_id;

            IF array_length(v_patch_mb_del, 1) IS NOT NULL THEN
              SELECT COALESCE(array_agg(t), '{}'::BIGINT[])
              INTO v_want_tags
              FROM unnest(v_want_tags) AS t
              WHERE t <> ALL(v_patch_mb_del);
            END IF;

            FOREACH v_tag_id IN ARRAY v_patch_mb_add
            LOOP
              SELECT exclusive_group INTO v_add_group
              FROM tags WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
              IF v_add_group IS NOT NULL THEN
                SELECT COALESCE(array_agg(t), '{}'::BIGINT[])
                INTO v_want_tags
                FROM unnest(v_want_tags) AS t
                WHERE t = v_tag_id
                   OR NOT EXISTS (
                     SELECT 1 FROM tags tg
                     WHERE tg.id = t AND tg.mailbox_id = p_mailbox_id
                       AND tg.exclusive_group = v_add_group
                   );
              END IF;
              IF NOT (v_tag_id = ANY(v_want_tags)) THEN
                v_want_tags := array_append(v_want_tags, v_tag_id);
              END IF;
            END LOOP;
          END IF;

          SELECT id INTO v_inbox_id FROM public.tags
           WHERE mailbox_id = p_mailbox_id AND name = 'Inbox'
             AND exclusive_group = 'location' AND id = ANY(v_want_tags);
          IF v_old_folder IS NOT NULL AND v_old_folder = ANY(v_want_tags) THEN
            v_new_primary := v_old_folder;
          ELSIF v_patch ? 'mailboxIds' THEN
            -- A return from Trash needs a new primary. Preserve the existing
            -- whole-map behavior for label-only moves and other destinations.
            v_new_primary := COALESCE(v_inbox_id, v_old_folder, v_want_tags[1]);
          ELSE
            SELECT u.t INTO v_new_primary
            FROM unnest(v_want_tags) WITH ORDINALITY AS u(t, ord)
            JOIN tags tg ON tg.id = u.t AND tg.mailbox_id = p_mailbox_id
            ORDER BY (tg.exclusive_group IS NOT DISTINCT FROM 'location') DESC, u.ord
            LIMIT 1;
          END IF;

          -- Re-label only when the requested (tag, primary) set differs from the
          -- current one; an identical set is a no-op (#219).
          IF EXISTS (
            WITH cur AS (
              SELECT mt.tag_id, mt.is_primary
              FROM message_tags mt
              JOIN messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
              WHERE mt.message_id = v_id AND mt.received_at = v_msg_received_at
                AND m.mailbox_id = p_mailbox_id
            ), want AS (
              SELECT t AS tag_id, (v_new_primary IS NOT NULL AND t = v_new_primary) AS is_primary
              FROM unnest(v_want_tags) AS t
            )
            (SELECT * FROM cur EXCEPT SELECT * FROM want)
            UNION ALL
            (SELECT * FROM want EXCEPT SELECT * FROM cur)
          ) THEN
            -- Relabeling rewrites every membership, even an unchanged Inbox.
            -- Observe the old membership before deletion. rule_rescue verifies
            -- the final persisted Inbox after the exclusive-group trigger.
            v_return_to_inbox := v_inbox_id IS NOT NULL
              AND NOT public.rule_message_in_inbox(p_mailbox_id, v_id, v_msg_received_at);

            -- Remove all current tags (counters handled by trigger)
            DELETE FROM message_tags
            WHERE message_id = v_id AND received_at = v_msg_received_at
              AND EXISTS (SELECT 1 FROM messages m
                          WHERE m.id = v_id AND m.received_at = v_msg_received_at
                            AND m.mailbox_id = p_mailbox_id);

            FOREACH v_tag_id IN ARRAY v_want_tags
            LOOP
              INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
              VALUES (v_id, v_msg_received_at, v_tag_id, 'user',
                      v_new_primary IS NOT NULL AND v_tag_id = v_new_primary);
            END LOOP;

            v_trash := EXISTS (
              SELECT 1 FROM message_tags mt JOIN tags t ON t.id = mt.tag_id
              WHERE mt.message_id = v_id AND mt.received_at = v_msg_received_at
                AND t.mailbox_id = p_mailbox_id AND t.tag_type = 'system' AND t.name = 'Trash'
            );
            IF v_return_to_inbox THEN
              PERFORM public.rule_rescue(p_mailbox_id, v_id, v_msg_received_at, 'inbox');
            END IF;
            -- Bump mailbox state
            PERFORM bump_tag_mailbox_state(p_mailbox_id);
            v_changed := TRUE;
          END IF;
        END;
      END IF;

      IF v_trash THEN
        UPDATE messages SET flag_reminder_at = NULL
        WHERE mailbox_id = p_mailbox_id AND id = v_id AND received_at = v_msg_received_at;
      END IF;
      IF v_unflag OR v_trash OR (v_patch ? 'flagReminderAt' AND
          (v_fields_before->>5)::TIMESTAMPTZ IS DISTINCT FROM NULLIF(v_patch->>'flagReminderAt','')::TIMESTAMPTZ) THEN
        PERFORM cancel_source_reminders(p_mailbox_id, 'flag', v_id);
      END IF;

      -- Collect id for the post-loop batch bump (one bump + N journal rows + one
      -- push) only if a field or label actually changed (#219: no-op, no effect).
      IF NOT v_changed THEN
        SELECT jsonb_build_array(is_read, is_flagged, is_answered, is_draft,
                                 flag_due_at, flag_reminder_at, pinned_at)
        INTO v_fields_after
        FROM messages WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
        v_changed := v_fields_after IS DISTINCT FROM v_fields_before;
      END IF;
      IF v_changed THEN
        v_updated_ids := array_append(v_updated_ids, v_id);
      END IF;
      v_updated := v_updated || jsonb_build_object(v_id::TEXT, NULL);
    EXCEPTION WHEN OTHERS THEN
      IF SQLSTATE = 'BZ002' THEN
        RAISE;  -- Re-raise security violations (tag ownership)
      END IF;
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'Update failed'));
    END;
  END LOOP;

  -- Batch-collapse (offline #3): ONE bump + N precise journal rows at that seq + ONE push.
  -- All N ids land at the same state_seq; jmap_email_changes pages by seq (never splits a group).
  IF array_length(v_updated_ids, 1) IS NOT NULL THEN
    v_new_state := bump_email_state(p_mailbox_id);
    FOREACH v_id IN ARRAY v_updated_ids LOOP
      PERFORM append_email_change(p_mailbox_id, v_new_state, v_id, 'updated');
    END LOOP;
    PERFORM app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_email_set_destroy(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_destroyed      JSONB    := '[]'::JSONB;
  v_notDestroyed   JSONB    := '{}'::JSONB;
  v_old_state      BIGINT;
  v_new_state      BIGINT;
  v_id             BIGINT;
  v_received_at    TIMESTAMPTZ;
  v_trash_id       BIGINT;
  -- ponytail: collect successful ids → ONE bump + N journal rows + ONE push after loop.
  v_destroyed_ids  BIGINT[] := '{}'::BIGINT[];
  v_destroyed_tags BIGINT[] := '{}'::BIGINT[];
  v_destroyed_uids BIGINT[] := '{}'::BIGINT[];
  v_primary_tag    BIGINT;
  v_imap_uid       BIGINT;
  v_size_bytes     BIGINT;
  v_idx            INT;
BEGIN
  -- Capture oldState and lock mailbox before any tag/message reads or writes.
  SELECT jmap_email_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  v_new_state := v_old_state;

  SELECT id INTO v_trash_id FROM tags
  WHERE name = 'Trash' AND mailbox_id = p_mailbox_id;

  -- Capture oldState + acquire canonical #481 mailbox lock BEFORE mutating messages.
  SELECT jmap_email_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  v_new_state := v_old_state;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      -- Verify message exists and get metadata
      SELECT received_at, size_bytes, imap_uid INTO v_received_at, v_size_bytes, v_imap_uid
      FROM messages
      WHERE id = v_id AND mailbox_id = p_mailbox_id AND NOT is_deleted FOR UPDATE;

      IF NOT FOUND THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      UPDATE messages SET flag_reminder_at = NULL
      WHERE mailbox_id = p_mailbox_id AND id = v_id AND received_at = v_received_at;
      PERFORM cancel_source_reminders(p_mailbox_id, 'flag', v_id);

      -- Find current primary (location) tag
      SELECT tag_id INTO v_primary_tag
      FROM message_tags
      WHERE message_id = v_id AND received_at = v_received_at AND is_primary = TRUE
      LIMIT 1;

      IF v_trash_id IS NOT NULL AND v_primary_tag IS DISTINCT FROM v_trash_id THEN
        -- Move to Trash through the single location seam. p_notify=FALSE: the
        -- post-loop batch bump below owns the single bump + push.
        PERFORM transition_message_location(v_id, v_received_at, 'Trash', p_mailbox_id, 'user', FALSE);
      ELSE
        -- Already in Trash (or no Trash tag exists) → soft-delete
        DELETE FROM message_tags
        WHERE message_id = v_id AND received_at = v_received_at;

        UPDATE messages SET is_deleted = TRUE, deleted_at = NOW()
        WHERE id = v_id AND received_at = v_received_at
          AND mailbox_id = p_mailbox_id;

        -- Adjust quota: soft-deleted messages don't count
        UPDATE mailboxes SET used_bytes = GREATEST(0, used_bytes - v_size_bytes)
        WHERE id = p_mailbox_id;
      END IF;

      -- Collect id + pre-destroy folder/UID for the post-loop batch bump.
      v_destroyed_ids  := array_append(v_destroyed_ids,  v_id);
      v_destroyed_tags := array_append(v_destroyed_tags, v_primary_tag);
      v_destroyed_uids := array_append(v_destroyed_uids, v_imap_uid);
      v_destroyed := v_destroyed || to_jsonb(v_id::TEXT);
    EXCEPTION WHEN OTHERS THEN
      v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'Destroy failed'));
    END;
  END LOOP;

  -- Batch-collapse (offline #3, #554): ONE bump + N precise journal rows at that seq + ONE push.
  IF array_length(v_destroyed_ids, 1) IS NOT NULL THEN
    v_new_state := bump_email_state(p_mailbox_id);
    FOR v_idx IN 1..array_length(v_destroyed_ids, 1) LOOP
      PERFORM append_email_change(
        p_mailbox_id, v_new_state, v_destroyed_ids[v_idx], 'destroyed',
        v_destroyed_tags[v_idx], v_destroyed_uids[v_idx]
      );
    END LOOP;
    PERFORM app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'destroyed', v_destroyed,
    'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql;

-- sql/reducers/mail_work_outbox_dispatch_internal.sql
CREATE OR REPLACE FUNCTION public.mail_work_outbox_dispatch_internal(p_outbox_id bigint)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE v_out public.mail_work_outbox%ROWTYPE; v_event public.mail_thread_work_events%ROWTYPE;
  v_actor bigint; v_target bigint; v_result_id bigint; v_actor_mailbox bigint;
  v_subject text; v_task jsonb; v_sent jsonb; v_receipt jsonb; v_complete_event uuid:=gen_random_uuid();
  v_work public.mail_thread_work%ROWTYPE;
BEGIN
  SELECT * INTO v_out FROM public.mail_work_outbox WHERE id=p_outbox_id AND state='claimed' FOR UPDATE;
  IF NOT FOUND OR v_out.consumer_kind NOT IN ('task','chat','drive') THEN
    RAISE EXCEPTION 'mail-work internal action claim is unavailable' USING ERRCODE='BZ304';
  END IF;
  SELECT receipt INTO v_receipt FROM public.mail_work_consumer_effects WHERE outbox_id=p_outbox_id;
  IF FOUND THEN RETURN v_receipt||'{"replayed":true}'::jsonb; END IF;
  SELECT * INTO v_event FROM public.mail_thread_work_events WHERE id=v_out.event_id FOR SHARE;
  v_actor:=NULLIF(v_out.payload->>'actorUserId','')::bigint;
  v_target:=NULLIF(v_out.payload->>'targetId','')::bigint;
  IF v_event.id IS NULL OR v_actor IS NULL OR NOT public.mail_work_can_collaborate(v_event.mailbox_id,v_actor) THEN
    RAISE EXCEPTION 'mail-work internal action authority is unavailable' USING ERRCODE='BZ005';
  END IF;
  SELECT * INTO v_work FROM public.mail_thread_work
    WHERE mailbox_id=v_event.mailbox_id AND thread_id=v_event.thread_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'mail-work thread is unavailable' USING ERRCODE='BZ006'; END IF;

  IF v_out.consumer_kind='task' THEN
    SELECT id INTO v_actor_mailbox FROM public.mailboxes
      WHERE user_id=v_actor AND is_primary AND enabled ORDER BY id LIMIT 1;
    SELECT COALESCE(NULLIF(subject,''),'Shared mailbox conversation') INTO v_subject
      FROM public.messages WHERE mailbox_id=v_event.mailbox_id AND thread_id=v_event.thread_id
        AND NOT is_deleted ORDER BY received_at DESC,id DESC LIMIT 1;
    IF v_actor_mailbox IS NULL OR v_subject IS NULL THEN
      RAISE EXCEPTION 'task source is unavailable' USING ERRCODE='BZ005';
    END IF;
    v_task:=public.jmap_task_set_create(v_actor_mailbox,jsonb_build_object('mailwork',jsonb_build_object(
      -- User-requested title snapshot. Only mail_work_action_links stores the reference.
      'title',v_subject,
      'categories',jsonb_build_array('shared-mail'))));
    v_result_id:=NULLIF(v_task#>>'{created,mailwork,id}','')::bigint;
    IF v_result_id IS NULL THEN RAISE EXCEPTION 'task creation failed' USING ERRCODE='BZ304'; END IF;
  ELSIF v_out.consumer_kind='chat' THEN
    v_sent:=public.chat_message_send(v_actor,v_target,
      'Shared mailbox work: /inbox?accountId='||v_event.mailbox_id||'&threadId='||v_event.thread_id);
    v_result_id:=NULLIF(v_sent->>'messageId','')::bigint;
    IF v_result_id IS NULL THEN RAISE EXCEPTION 'chat post failed' USING ERRCODE='BZ304'; END IF;
  ELSE
    IF NOT public.drive_runtime_has_node_capability(v_actor,v_target,'read_metadata')
       OR NOT EXISTS(SELECT 1 FROM public.drive_nodes WHERE id=v_target AND deleted_at IS NULL) THEN
      RAISE EXCEPTION 'Drive target is unavailable' USING ERRCODE='BZ005';
    END IF;
    v_result_id:=v_target;
  END IF;

  INSERT INTO public.mail_work_action_links(mailbox_id,thread_id,action_kind,target_id,result_id,event_id,created_by)
  VALUES(v_event.mailbox_id,v_event.thread_id,v_out.consumer_kind,v_target,v_result_id,v_event.id,v_actor);
  UPDATE public.mail_thread_work SET generation=generation+1,last_activity_at=statement_timestamp(),last_event_id=v_complete_event
    WHERE mailbox_id=v_event.mailbox_id AND thread_id=v_event.thread_id RETURNING * INTO v_work;
  INSERT INTO public.mail_thread_work_events(id,mailbox_id,thread_id,generation,event_type,actor_user_id,
    actor_display_snapshot,before_state,after_state,reason)
  VALUES(v_complete_event,v_event.mailbox_id,v_event.thread_id,v_work.generation,'action_completed',v_actor,
    v_event.actor_display_snapshot,'{}'::jsonb,
    jsonb_build_object('actionKind',v_out.consumer_kind,'targetId',v_target,'resultId',v_result_id),
    'Approved internal action completed');
  PERFORM public.notify_mailwork_state(v_event.mailbox_id,'work',v_event.thread_id,'updated');
  v_receipt:=jsonb_build_object('outboxId',p_outbox_id::text,'eventId',v_event.id,
    'completionEventId',v_complete_event,'actionKind',v_out.consumer_kind,
    'targetId',CASE WHEN v_target IS NULL THEN NULL ELSE v_target::text END,
    'resultId',v_result_id::text,'outcome','completed','replayed',false);
  INSERT INTO public.mail_work_consumer_effects(outbox_id,receipt) VALUES(p_outbox_id,v_receipt);
  RETURN v_receipt;
END $$;
SELECT public.apply_worker_ownership('public.mail_work_outbox_dispatch_internal(bigint)'::regprocedure);

REVOKE ALL ON FUNCTION public.enqueue_scheduled_action(text,timestamptz,jsonb,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.enqueue_scheduled_action(text,timestamptz,jsonb,bigint,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.cancel_scheduled_action(bigint,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cancel_scheduled_action(bigint,text,jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.bump_reminder_state(bigint,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.bump_reminder_state(bigint,text,jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.reminder_sources(bigint,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reminder_sources(bigint,text[]) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.cancel_source_reminders(bigint,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cancel_source_reminders(bigint,text,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.reminder_dismiss(bigint,bigint,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reminder_dismiss(bigint,bigint,text[]) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.reminder_dismiss_all(bigint,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reminder_dismiss_all(bigint,text[]) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.reminder_snooze(bigint,bigint,timestamptz,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reminder_snooze(bigint,bigint,timestamptz,text[]) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.reminders_get(bigint,int4,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reminders_get(bigint,int4,text[]) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.scan_due_reminders() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.scan_due_reminders() TO setjoin_worker;
REVOKE ALL ON FUNCTION public.scheduled_action_remind(public.scheduled_actions) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.scheduled_action_remind(public.scheduled_actions) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_task_get(bigint,bigint[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_task_get(bigint,bigint[]) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_task_query(bigint,jsonb,jsonb,int4,int4) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_task_query(bigint,jsonb,jsonb,int4,int4) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.task_message_key(bigint,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.task_message_key(bigint,bigint,timestamptz) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.finish_task_followup(bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.finish_task_followup(bigint,bigint,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_task_set_create(bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_task_set_create(bigint,jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_task_set_update(bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_task_set_update(bigint,jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_task_set_destroy(bigint,bigint[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_task_set_destroy(bigint,bigint[]) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.task_list_tasks(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.task_list_tasks(bigint,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.task_list_task_set(bigint,bigint,jsonb,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.task_list_task_set(bigint,bigint,jsonb,jsonb,jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.tasks_assigned_to_me(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.tasks_assigned_to_me(bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.task_assignee_set_status(bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.task_assignee_set_status(bigint,bigint,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_email_set_update(bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_email_set_update(bigint,jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_email_set_destroy(bigint,bigint[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_email_set_destroy(bigint,bigint[]) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_work_outbox_dispatch_internal(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_work_outbox_dispatch_internal(bigint) TO setjoin_worker;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

DO $postcondition$
BEGIN
    IF current_user <> session_user
       OR pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE')
       OR pg_catalog.to_regprocedure('public.a08_scrub_flag_titles()') IS NOT NULL THEN
        RAISE EXCEPTION 'V020 temporary worker privileges or scrub routine still present';
    END IF;

    IF (SELECT count(*) FROM pg_catalog.pg_class WHERE oid IN (
        'public.tasks'::regclass, 'public.reminders'::regclass,
        'public.messages'::regclass, 'public.scheduled_actions'::regclass
    ) AND relrowsecurity AND relforcerowsecurity) <> 4
       OR NOT pg_catalog.has_table_privilege('setjoin_app','public.scheduled_actions','INSERT')
       OR NOT pg_catalog.has_table_privilege('setjoin_app','public.scheduled_actions','DELETE')
       OR NOT pg_catalog.has_table_privilege('setjoin_app','public.reminders','UPDATE') THEN
        RAISE EXCEPTION 'V020 missing isolation or request grants';
    END IF;

    -- Check exact overloads, including effective privileges inherited through roles.
    -- ACL defaults can grant PUBLIC execution even when proacl is NULL.
    IF EXISTS (
        SELECT 1 FROM (VALUES
            ('public.enqueue_scheduled_action(text,timestamptz,jsonb,bigint,text)'::regprocedure, true, false),
            ('public.cancel_scheduled_action(bigint,text,jsonb)'::regprocedure, true, false),
            ('public.bump_reminder_state(bigint,text,jsonb)'::regprocedure, true, false),
            ('public.reminder_sources(bigint,text[])'::regprocedure, true, false),
            ('public.cancel_source_reminders(bigint,text,bigint)'::regprocedure, true, false),
            ('public.reminder_dismiss(bigint,bigint,text[])'::regprocedure, true, false),
            ('public.reminder_dismiss_all(bigint,text[])'::regprocedure, true, false),
            ('public.reminder_snooze(bigint,bigint,timestamptz,text[])'::regprocedure, true, false),
            ('public.reminders_get(bigint,int4,text[])'::regprocedure, true, false),
            ('public.scan_due_reminders()'::regprocedure, false, false),
            ('public.scheduled_action_remind(public.scheduled_actions)'::regprocedure, false, false),
            ('public.jmap_task_get(bigint,bigint[])'::regprocedure, true, false),
            ('public.jmap_task_query(bigint,jsonb,jsonb,int4,int4)'::regprocedure, true, false),
            ('public.task_message_key(bigint,bigint,timestamptz)'::regprocedure, true, false),
            ('public.finish_task_followup(bigint,bigint,bigint)'::regprocedure, true, false),
            ('public.jmap_task_set_create(bigint,jsonb)'::regprocedure, true, false),
            ('public.jmap_task_set_update(bigint,jsonb)'::regprocedure, true, false),
            ('public.jmap_task_set_destroy(bigint,bigint[])'::regprocedure, true, false),
            ('public.task_list_tasks(bigint,bigint)'::regprocedure, true, false),
            ('public.task_list_task_set(bigint,bigint,jsonb,jsonb,jsonb)'::regprocedure, true, false),
            ('public.tasks_assigned_to_me(bigint)'::regprocedure, true, false),
            ('public.task_assignee_set_status(bigint,bigint,text)'::regprocedure, true, true),
            ('public.jmap_email_set_update(bigint,jsonb)'::regprocedure, true, false),
            ('public.jmap_email_set_destroy(bigint,bigint[])'::regprocedure, true, false),
            ('public.mail_work_outbox_dispatch_internal(bigint)'::regprocedure, false, true)
        ) AS expected(id, app_execute, is_definer)
        LEFT JOIN pg_catalog.pg_proc p ON p.oid = expected.id
        WHERE p.oid IS NULL
           OR p.prosecdef IS DISTINCT FROM expected.is_definer
           OR (expected.is_definer AND (
               p.proowner <> 'setjoin_worker'::regrole
               OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public']))
           OR pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
                IS DISTINCT FROM expected.app_execute
           OR pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE') IS NOT TRUE
           OR EXISTS (
               SELECT FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner)))
               WHERE grantee = 0 AND privilege_type = 'EXECUTE')
    ) THEN
        RAISE EXCEPTION 'V020 reducer execution grants, owner or search path not confirmed';
    END IF;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (20);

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
       OR NOT pg_catalog.pg_has_role(current_user, 'setjoin_worker', 'SET')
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

SET LOCAL search_path = public, pg_temp;

-- V001 already admits enqueued. Terminal history must not reserve queue keys.
DROP INDEX public.scheduled_actions_dedup_idx;
CREATE UNIQUE INDEX scheduled_actions_dedup_idx
    ON public.scheduled_actions USING btree (mailbox_id, dedup_key)
    WHERE (dedup_key IS NOT NULL AND status IN ('pending', 'enqueued', 'processing'));

ALTER TABLE public.tasks ADD COLUMN IF NOT EXISTS source_dedup_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS tasks_mailbox_source_dedup_uidx
    ON public.tasks (mailbox_id, source_dedup_key) WHERE source_dedup_key IS NOT NULL;

-- Preflight rules out a pre-existing grant. Revoke before checking the final ACLs.
GRANT CREATE ON SCHEMA public TO setjoin_worker;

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
    ON CONFLICT (mailbox_id, dedup_key)
        WHERE dedup_key IS NOT NULL AND status IN ('pending','enqueued','processing')
        DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;

    RETURN v_id;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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

    PERFORM public.app_notify(
        'tag:' || p_mailbox_id,
        (COALESCE(p_detail, '{}'::JSONB)
           || jsonb_build_object('event', COALESCE(p_event, 'reminder_changed'),
                                 'state', v_state))::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Reminder');
    RETURN v_state;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
$$ SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION cancel_source_reminders(
    p_mailbox_id BIGINT, p_source_type TEXT, p_source_id BIGINT
) RETURNS VOID AS $$
BEGIN
    PERFORM public.cancel_scheduled_action(p_mailbox_id, 'remind',
        jsonb_build_object('source_type', p_source_type, 'source_id', p_source_id));
    UPDATE public.reminders SET dismissed_at = now()
    WHERE mailbox_id = p_mailbox_id AND source_type = p_source_type
      AND source_id = p_source_id AND dismissed_at IS NULL;
    IF FOUND THEN PERFORM public.bump_reminder_state(p_mailbox_id); END IF;

    -- Only a real source edit can re-arm a previously delivered instant.
    -- Keep its ledger identity. Ordinary scans and dismissals cannot reopen it.
    UPDATE public.reminders r SET dismissed_at = NULL, fired_at = NULL, snoozed_until = NULL
    WHERE r.mailbox_id = p_mailbox_id AND r.source_type = p_source_type
      AND r.source_id = p_source_id AND r.dismissed_at IS NOT NULL AND (
        (p_source_type = 'task' AND EXISTS (
            SELECT 1 FROM public.tasks t WHERE t.mailbox_id = p_mailbox_id AND t.id = p_source_id
              AND t.status NOT IN ('completed','cancelled') AND t.reminder_at = r.fire_at))
        OR (p_source_type = 'flag' AND EXISTS (
            SELECT 1 FROM public.messages m WHERE m.mailbox_id = p_mailbox_id AND m.id = p_source_id
              AND NOT m.is_deleted AND m.is_flagged AND m.flag_reminder_at = r.fire_at))
      );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION reminder_dismiss(
    p_mailbox_id  BIGINT,
    p_reminder_id BIGINT,
    p_allowed_source_types TEXT[] DEFAULT '{event,task,flag}'::TEXT[]
) RETURNS JSONB AS $$
DECLARE
    v_found INT;
BEGIN
    PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;
    p_allowed_source_types := public.reminder_sources(p_mailbox_id, p_allowed_source_types);
    WITH upd AS (
        UPDATE public.reminders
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

    PERFORM public.cancel_scheduled_action(p_mailbox_id, 'remind',
        jsonb_build_object('kind','snooze_wakeup','reminder_id',p_reminder_id));
    PERFORM public.bump_reminder_state(p_mailbox_id);
    RETURN jsonb_build_object('dismissed', TRUE, 'reminderId', p_reminder_id::TEXT);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION reminder_dismiss_all(
    p_mailbox_id BIGINT,
    p_allowed_source_types TEXT[] DEFAULT '{event,task,flag}'::TEXT[]
) RETURNS JSONB AS $$
DECLARE
    v_count INT := 0;
    v_id BIGINT;
BEGIN
    PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;
    p_allowed_source_types := public.reminder_sources(p_mailbox_id, p_allowed_source_types);
    FOR v_id IN
        UPDATE public.reminders SET dismissed_at = now()
        WHERE mailbox_id = p_mailbox_id AND dismissed_at IS NULL
          AND source_type = ANY(p_allowed_source_types)
        RETURNING id
    LOOP
        PERFORM public.cancel_scheduled_action(p_mailbox_id, 'remind',
            jsonb_build_object('kind','snooze_wakeup','reminder_id',v_id));
        v_count := v_count + 1;
    END LOOP;
    IF v_count > 0 THEN
        PERFORM public.bump_reminder_state(p_mailbox_id);
    END IF;
    RETURN jsonb_build_object('dismissed', v_count);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION reminder_snooze(
    p_mailbox_id  BIGINT,
    p_reminder_id BIGINT,
    p_until       TIMESTAMPTZ,
    p_allowed_source_types TEXT[] DEFAULT '{event,task,flag}'::TEXT[]
) RETURNS JSONB AS $$
DECLARE
    v_row public.reminders%ROWTYPE;
    v_wakeup UUID;
    v_match JSONB := jsonb_build_object('kind','snooze_wakeup','reminder_id',p_reminder_id);
    v_response JSONB := jsonb_build_object('snoozed', TRUE, 'reminderId', p_reminder_id::TEXT, 'until', p_until);
BEGIN
    PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;
    p_allowed_source_types := public.reminder_sources(p_mailbox_id, p_allowed_source_types);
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

    -- The mailbox and reminder locks serialize requests. Processing work cannot
    -- stand in for a fresh wakeup, even when it carries the same timestamp.
    IF v_row.snoozed_until = p_until AND v_row.dismissed_at IS NULL AND EXISTS (
        SELECT 1 FROM public.scheduled_actions a
        WHERE a.mailbox_id = p_mailbox_id AND a.action_kind = 'remind'
          AND a.status IN ('pending','enqueued') AND a.fire_at = p_until
          AND a.payload @> v_match
          AND a.payload @> jsonb_build_object('source_type',v_row.source_type,'source_id',v_row.source_id)
          AND (a.payload->>'fire_at')::TIMESTAMPTZ = p_until
        FOR UPDATE SKIP LOCKED
    ) THEN RETURN v_response; END IF;

    PERFORM public.cancel_scheduled_action(p_mailbox_id, 'remind', v_match);
    -- A fresh arm must not collide with an earlier processing arm. The locked
    -- ledger provides idempotency here. Only the periodic scan needs a key.
    v_wakeup := public.enqueue_scheduled_action('remind', p_until,
        v_match || jsonb_build_object('source_type',v_row.source_type,'source_id',v_row.source_id,
                                      'mailbox_id',p_mailbox_id,'fire_at',p_until),
        p_mailbox_id);
    UPDATE public.reminders SET snoozed_until = p_until, dismissed_at = NULL
    WHERE id = p_reminder_id AND mailbox_id = p_mailbox_id
      AND source_type = ANY(p_allowed_source_types)
      AND EXISTS (
          SELECT 1 FROM public.scheduled_actions a
          WHERE a.id = v_wakeup AND a.mailbox_id = p_mailbox_id
            AND a.status IN ('pending','enqueued') AND a.fire_at = p_until
            AND a.action_kind = 'remind' AND a.payload @> v_match
      );
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Reminder not found'
            USING ERRCODE = 'BZ038', HINT = '{"type":"reminder_not_found"}';
    END IF;
    PERFORM public.bump_reminder_state(p_mailbox_id);
    RETURN v_response;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
    p_allowed_source_types := public.reminder_sources(p_mailbox_id, p_allowed_source_types);
    SELECT jmap_reminder_state INTO v_state FROM public.mailboxes WHERE id = p_mailbox_id;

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
          AND NOT EXISTS (
              SELECT 1 FROM public.message_tags mt JOIN public.tags t ON t.id = mt.tag_id
              WHERE mt.message_id = m.id AND mt.received_at = m.received_at
                AND t.mailbox_id = m.mailbox_id AND t.tag_type = 'system' AND t.name = 'Trash'
          )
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
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
          AND NOT EXISTS (
              SELECT 1 FROM public.message_tags mt JOIN public.tags t ON t.id = mt.tag_id
              WHERE mt.message_id = m.id AND mt.received_at = m.received_at
                AND t.mailbox_id = m.mailbox_id AND t.tag_type = 'system' AND t.name = 'Trash'
          )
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
              AND (r.fired_at IS NOT NULL OR r.dismissed_at IS NOT NULL)
        ) THEN CONTINUE; END IF;

        -- A pre-upgrade queue entry can still be awaiting dispatch without a key.
        IF EXISTS (
            SELECT 1 FROM public.scheduled_actions a
            WHERE a.mailbox_id = v_rec.mailbox_id AND a.action_kind = 'remind'
              AND a.dedup_key IS NULL AND a.status IN ('pending','enqueued','processing')
              AND a.fire_at = v_fire AND a.payload @> jsonb_build_object(
                  'source_type', v_rec.source_type, 'source_id', v_rec.source_id)
        ) THEN CONTINUE; END IF;
        v_id := public.enqueue_scheduled_action('remind', v_fire,
            jsonb_build_object('source_type', v_rec.source_type, 'source_id', v_rec.source_id,
                               'mailbox_id', v_rec.mailbox_id, 'fire_at', v_fire),
            v_rec.mailbox_id, concat_ws(':', 'remind', v_rec.mailbox_id,
                v_rec.source_type, v_rec.source_id, extract(epoch FROM v_fire)));
        IF v_id IS NOT NULL THEN RETURN NEXT v_id; END IF;
    END LOOP;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
    v_user_id BIGINT;
    v_updated_id BIGINT;
BEGIN
    IF v_mailbox_id IS NULL OR v_source_type IS NULL OR v_source_id IS NULL THEN
        RETURN jsonb_build_object('status', 'permanent_fail', 'note', 'remind action missing source reference');
    END IF;

    SELECT user_id INTO v_user_id FROM public.mailboxes WHERE id = v_mailbox_id FOR NO KEY UPDATE;
    IF NOT public.check_user_app_entitlement(v_user_id, CASE v_source_type
        WHEN 'task' THEN 'tasks' WHEN 'event' THEN 'calendar' WHEN 'flag' THEN 'mail' END) THEN
        RETURN jsonb_build_object('status', 'ok', 'note', 'source access withdrawn');
    END IF;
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
          AND NOT EXISTS (
              SELECT 1 FROM public.message_tags mt JOIN public.tags t ON t.id = mt.tag_id
              WHERE mt.message_id = m.id AND mt.received_at = m.received_at
                AND t.mailbox_id = m.mailbox_id AND t.tag_type = 'system' AND t.name = 'Trash'
          )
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
        ON CONFLICT (mailbox_id, source_type, source_id, fire_at) DO UPDATE
        SET fired_at = EXCLUDED.fired_at, title = EXCLUDED.title, body = EXCLUDED.body
        WHERE reminders.mailbox_id = v_mailbox_id AND reminders.fired_at IS NULL
          AND reminders.dismissed_at IS NULL
        RETURNING id INTO v_updated_id;
    END IF;
    IF v_updated_id IS NULL THEN
        RETURN jsonb_build_object('status', 'ok', 'note', 'already fired');
    END IF;
    PERFORM public.bump_reminder_state(v_mailbox_id, 'reminder_fired',
                                jsonb_build_object('reminderId', v_updated_id));
    RETURN jsonb_build_object('status', 'ok', 'note', 'fired');
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
  v_state := public.entity_state(p_mailbox_id, 'Task');

  FOR v_row IN
    WITH requested AS (
      SELECT t.*
      FROM public.tasks t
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
    LEFT JOIN public.messages m ON m.mailbox_id = p_mailbox_id AND m.id = t.linked_message_id
      AND m.received_at = t.linked_message_received_at AND NOT m.is_deleted
      AND public.check_user_app_entitlement((SELECT user_id FROM public.mailboxes WHERE id = p_mailbox_id), 'mail')
    -- A direct users join under application RLS only labels the caller.
    -- Resolve visible people once, and skip the directory on unassigned lists.
    LEFT JOIN (
      SELECT v.id, v.email, v.display_name
      FROM public.directory_visible_users(p_mailbox_id) v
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

  RETURN public.build_jmap_get_response(
    p_mailbox_id, v_state, v_result, v_found,
    CASE WHEN p_ids IS NOT NULL
      THEN ARRAY(SELECT x::TEXT FROM unnest(p_ids) AS x) END
  );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
  v_state := public.entity_state(p_mailbox_id, 'Task');

  p_filter := COALESCE(NULLIF(p_filter, 'null'::JSONB), '{}'::JSONB);
  WITH matching AS (
    SELECT id, sort_order, priority, due_at, created_at FROM public.tasks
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
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION notify_task_assignee(
  p_owner_mailbox_id BIGINT,
  p_task_id          BIGINT,
  p_assignee_id      BIGINT,
  p_title            TEXT
) RETURNS VOID AS $$
DECLARE
  v_owner_email    TEXT;
  v_owner_name     TEXT;
  v_assignee_email TEXT;
  v_body           TEXT;
BEGIN
  SELECT email, display_name INTO v_owner_email, v_owner_name
  FROM public.mailboxes WHERE id = p_owner_mailbox_id;

  SELECT email INTO v_assignee_email
  FROM public.mailboxes WHERE user_id = p_assignee_id AND is_primary;

  IF v_assignee_email IS NULL THEN
    RETURN; -- no primary mailbox to deliver into (defensive; nothing to notify)
  END IF;

  v_body := COALESCE(v_owner_name, v_owner_email, 'Someone') ||
    ' assigned you a task: ' || COALESCE(p_title, 'Untitled Task');

  PERFORM public.deliver(
    'task-assign/' || p_task_id::TEXT || '/' || extract(epoch FROM clock_timestamp())::BIGINT,
    '<task-assign-' || p_task_id::TEXT || '-' || extract(epoch FROM clock_timestamp())::BIGINT || '@mailserver.local>',
    COALESCE(v_owner_email, 'tasks@mailserver.local'),
    COALESCE(v_owner_name, 'Tasks'),
    v_assignee_email,
    jsonb_build_array(jsonb_build_object('email', v_assignee_email)),
    '[]'::JSONB, '[]'::JSONB,
    'Task assigned to you: ' || COALESCE(p_title, 'Untitled Task'),
    NULL, NULL,
    v_body, NULL,
    octet_length(v_body)::BIGINT, FALSE, now(),
    'pass', NULL, NULL, 0.0, NULL
  );
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION task_checklist_normalize(p_checklist JSONB)
RETURNS JSONB AS $$
DECLARE
  v_item JSONB;
  v_text TEXT;
  v_id   TEXT;
  v_out  JSONB := '[]'::JSONB;
BEGIN
  IF p_checklist IS NULL THEN RETURN '[]'::JSONB; END IF;
  IF jsonb_typeof(p_checklist) <> 'array' THEN
    RAISE EXCEPTION 'checklist must be an array'
      USING ERRCODE = 'BZ040',
            HINT = '{"type":"invalidArguments","detail":"checklist must be an array"}';
  END IF;
  FOR v_item IN SELECT jsonb_array_elements(p_checklist)
  LOOP
    v_text := NULLIF(btrim(COALESCE(v_item->>'text', '')), '');
    IF v_text IS NULL THEN
      RAISE EXCEPTION 'checklist item text is required'
        USING ERRCODE = 'BZ040',
              HINT = '{"type":"invalidArguments","detail":"checklist item text is required"}';
    END IF;
    IF v_item ? 'done' AND jsonb_typeof(v_item->'done') <> 'boolean' THEN
      RAISE EXCEPTION 'checklist item done must be boolean'
        USING ERRCODE = 'BZ040',
              HINT = '{"type":"invalidArguments","detail":"checklist item done must be boolean"}';
    END IF;
    v_id := NULLIF(btrim(COALESCE(v_item->>'id', '')), '');
    IF v_id IS NULL THEN v_id := gen_random_uuid()::TEXT; END IF;
    v_out := v_out || jsonb_build_object(
      'id',   v_id,
      'text', v_text,
      'done', COALESCE((v_item->>'done')::BOOLEAN, FALSE)
    );
  END LOOP;
  RETURN v_out;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION task_message_key(
  p_mailbox_id BIGINT, p_message_id BIGINT, p_received_at TIMESTAMPTZ
) RETURNS TEXT AS $$
BEGIN
  PERFORM 1 FROM public.messages m JOIN public.mailboxes mb ON mb.id = m.mailbox_id
  WHERE m.mailbox_id = p_mailbox_id AND m.id = p_message_id
    AND m.received_at = p_received_at AND NOT m.is_deleted
    AND public.check_user_app_entitlement(mb.user_id, 'mail') FOR SHARE OF m;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN encode(sha256(convert_to(concat_ws(':', p_mailbox_id, p_message_id,
    to_char(p_received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')), 'UTF8')), 'hex');
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
  IF v_message_id IS NULL OR NOT public.check_user_app_entitlement(p_actor_id, 'mail') THEN RETURN; END IF;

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
    PERFORM public.cancel_source_reminders(p_mailbox_id, 'flag', v_message_id);
    PERFORM public.notify_state_change(p_mailbox_id, NULL, v_message_id, 'updated');
  END IF;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
  v_old_state := public.entity_state(p_mailbox_id, 'Task');

  SELECT user_id INTO v_owner_user_id FROM public.mailboxes WHERE id = p_mailbox_id;

  -- Canonical lock order: users (sorted) -> mailboxes (sorted, incl. assignees' primary mailboxes) -> tasks.
  SELECT array_agg(DISTINCT u_id ORDER BY u_id) INTO v_user_ids
  FROM (
    SELECT v_owner_user_id AS u_id WHERE v_owner_user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(p_creates) e(k, obj)
      CROSS JOIN LATERAL public.resolve_identity(NULLIF(btrim(e.obj->>'assigneeEmail'), '')) ri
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
        SELECT user_id INTO v_assignee_id FROM public.resolve_identity(v_email);
        IF v_assignee_id IS NULL THEN
          RAISE EXCEPTION 'assigneeEmail % does not resolve to an internal user', v_email
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"invalidArguments","detail":"assigneeEmail is not an internal user"}';
        END IF;
      END IF;

      v_key := NULL;
      IF v_obj->>'linkedMessageId' IS NOT NULL OR v_obj->>'linkedMessageReceivedAt' IS NOT NULL THEN
        v_key := public.task_message_key(p_mailbox_id, (v_obj->>'linkedMessageId')::BIGINT,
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
        public.task_checklist_normalize(v_obj->'checklist'),
        -- The Task/changes token is MAX(tasks.jmap_state). A literal 1 would not
        -- advance the cursor when the mailbox already has tasks past state 1, so a
        -- state-polling client would miss the create. Stamp MAX+1 (monotonic).
        (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM public.tasks WHERE mailbox_id = p_mailbox_id)
      )
      RETURNING id INTO v_id;

      -- Push on 'task:{mailbox_id}' through the task seam (the per-row jmap_state
      -- bump above already advanced the Task/changes token; the seam is push-only).
      PERFORM public.notify_task_state(p_mailbox_id, 'task_created', v_id);

      -- Assigned to someone other than the owner → notify them (closes the silent
      -- no-op). Nested BEGIN/EXCEPTION: a notify failure must not undo the create.
      IF v_assignee_id IS NOT NULL AND v_assignee_id IS DISTINCT FROM v_owner_user_id THEN
        BEGIN
          PERFORM public.notify_task_assignee(p_mailbox_id, v_id, v_assignee_id, v_obj->>'title');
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

  v_new_state := public.entity_state(p_mailbox_id, 'Task');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
  v_row          public.tasks%ROWTYPE;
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
  SELECT user_id INTO v_owner_user_id FROM public.mailboxes WHERE id = p_mailbox_id;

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
      CROSS JOIN LATERAL public.resolve_identity(NULLIF(btrim(e.patch->>'assigneeEmail'), '')) ri
     WHERE (e.patch ? 'assigneeEmail')
       AND NULLIF(btrim(e.patch->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
    UNION
    SELECT t.assignee_user_id AS u_id
      FROM public.tasks t
     WHERE v_update_ids IS NOT NULL
       AND t.id = ANY(v_update_ids)
       AND t.mailbox_id = p_mailbox_id
       AND t.assignee_user_id IS NOT NULL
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

  IF v_update_ids IS NOT NULL THEN
    SELECT array_agg(DISTINCT list_id ORDER BY list_id) INTO v_list_ids
      FROM public.tasks
     WHERE id = ANY(v_update_ids)
       AND mailbox_id = p_mailbox_id
       AND list_id IS NOT NULL;
    IF v_list_ids IS NOT NULL THEN
      -- Tolerate 0 rows under FORCE RLS (non-owner member editing a shared-list task via personal surface).
      PERFORM 1 FROM public.task_lists WHERE id = ANY(v_list_ids) ORDER BY id FOR NO KEY UPDATE;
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
          SELECT user_id INTO v_assignee_id FROM public.resolve_identity(v_email);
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
      FROM public.tasks WHERE id = v_id AND mailbox_id = p_mailbox_id FOR UPDATE;

      IF (v_patch->>'linkedMessageId' IS NOT NULL OR
          (NOT v_patch ? 'linkedMessageId' AND v_patch->>'linkedMessageReceivedAt' IS NOT NULL))
         AND public.task_message_key(p_mailbox_id, (v_patch->>'linkedMessageId')::BIGINT,
                              (v_patch->>'linkedMessageReceivedAt')::TIMESTAMPTZ) IS NULL THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT, jsonb_build_object('type','notFound'));
        CONTINUE;
      END IF;
      UPDATE public.tasks SET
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
          (SELECT ce.id FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id
            WHERE ce.id = (v_patch->>'linkedEventId')::BIGINT AND c.mailbox_id = p_mailbox_id),
          linked_event_id),
        -- Subtask parent (guard on `? 'parentId'` so a plain edit leaves it alone):
        -- accept only a parent task IN THIS mailbox and never self (a foreign/dangling/
        -- self id resolves to NULL → the task becomes top-level rather than carrying a
        -- cross-tenant or self-cyclic parent). An explicit null/'' clears the parent.
        parent_id = CASE
          WHEN v_patch ? 'parentId' THEN
            (SELECT id FROM public.tasks WHERE id = NULLIF(v_patch->>'parentId', '')::BIGINT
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
          THEN public.task_checklist_normalize(v_patch->'checklist') ELSE checklist END,
        updated_at = now(),
        jmap_state = jmap_state + 1
      WHERE id = v_id AND mailbox_id = p_mailbox_id
      RETURNING * INTO v_row;

      IF FOUND THEN
        PERFORM public.notify_task_state(p_mailbox_id, 'task_updated', v_id);

        -- C1 fix: a shared-list task (v_row.list_id NOT NULL) still carries the
        -- CREATOR's mailbox_id, so it is reachable through this personal Task/set
        -- surface too (not just task_list_task_set). Without this, editing/
        -- destroying it here silently skipped task_lists.state_seq — other
        -- members' task_list_tasks poll never saw the change (state token frozen).
        IF v_row.list_id IS NOT NULL THEN
          PERFORM public.notify_task_list_state(v_row.list_id, 'task_updated', v_id);
        END IF;

        -- Change history (QoL #17): record a task_activity row whenever status,
        -- assignee, or due_at ACTUALLY changed — the system-entry half of the
        -- unified feed, written alongside the notify_task_assignee call below (not
        -- a new mechanism). author = the mailbox owner; meta carries old→new.
        IF v_row.status IS DISTINCT FROM v_prev_status THEN
          INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
          VALUES (v_id, p_mailbox_id, v_owner_user_id, 'status_change',
                  jsonb_build_object('old', v_prev_status, 'new', v_row.status));
        END IF;
        IF v_row.assignee_user_id IS DISTINCT FROM v_prev_assignee THEN
          INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
          VALUES (v_id, p_mailbox_id, v_owner_user_id, 'assignee_change',
                  jsonb_build_object('old', v_prev_assignee, 'new', v_row.assignee_user_id));
        END IF;
        IF v_row.due_at IS DISTINCT FROM v_prev_due THEN
          INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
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
            PERFORM public.notify_task_assignee(p_mailbox_id, v_id, v_assignee_id, v_row.title);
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
            FROM public.expand_recurrence(v_anchor, v_anchor, v_row.rrule,
                                   v_anchor + INTERVAL '1 microsecond',
                                   'infinity'::TIMESTAMPTZ)
            WHERE occ_start > v_anchor;

            IF v_next IS NOT NULL THEN
              v_delta := v_next - v_anchor;
              -- Decrement COUNT on the copy so the regeneration chain stays bounded.
              v_new_rrule := CASE WHEN v_rr_count IS NOT NULL
                THEN regexp_replace(v_row.rrule, 'COUNT=\d+', 'COUNT=' || (v_rr_count - 1))
                ELSE v_row.rrule END;

              INSERT INTO public.tasks (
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
                (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM public.tasks WHERE mailbox_id = p_mailbox_id),
                (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM public.tasks WHERE mailbox_id = p_mailbox_id)
              )
              RETURNING id INTO v_new_id;

              PERFORM public.notify_task_state(p_mailbox_id, 'task_created', v_new_id);
            END IF;
          END IF;
        END IF;
        IF v_row.reminder_at IS DISTINCT FROM v_prev_reminder
           OR v_prev_status IN ('completed','cancelled')
           OR v_row.status IN ('completed','cancelled') THEN
          PERFORM public.cancel_source_reminders(v_row.mailbox_id, 'task', v_id);
        END IF;
        IF v_prev_status NOT IN ('completed','cancelled') AND v_row.status IN ('completed','cancelled') THEN
          PERFORM public.finish_task_followup(v_row.mailbox_id, v_id, v_owner_user_id);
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

  v_new_state := public.entity_state(p_mailbox_id, 'Task');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;

  SELECT array_agg(DISTINCT list_id ORDER BY list_id) INTO v_list_ids
    FROM public.tasks
   WHERE id = ANY(COALESCE(p_ids, ARRAY[]::BIGINT[]))
     AND mailbox_id = p_mailbox_id
     AND list_id IS NOT NULL;
  IF v_list_ids IS NOT NULL THEN
    -- Tolerate 0 rows under FORCE RLS (non-owner member destroying a shared-list task via personal surface).
    PERFORM 1 FROM public.task_lists WHERE id = ANY(v_list_ids) ORDER BY id FOR NO KEY UPDATE;
  END IF;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      DELETE FROM public.tasks
      WHERE id = v_id AND mailbox_id = p_mailbox_id
      RETURNING list_id INTO v_list_id;

      IF FOUND THEN
        PERFORM public.cancel_source_reminders(p_mailbox_id, 'task', v_id);
        v_destroyed := v_destroyed || to_jsonb(v_id);
        PERFORM public.notify_task_state(p_mailbox_id, 'task_destroyed', v_id);
        -- C1 fix: same shared-list reachability gap as jmap_task_set_update.
        IF v_list_id IS NOT NULL THEN
          PERFORM public.notify_task_list_state(v_list_id, 'task_destroyed', v_id);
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

  v_new_state := public.entity_state(p_mailbox_id, 'Task');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'destroyed', v_destroyed,
    'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
    FROM public.tasks t
    LEFT JOIN public.users au ON au.id = t.assignee_user_id
    JOIN public.mailboxes mb ON mb.id = t.mailbox_id
    LEFT JOIN public.messages m ON m.mailbox_id = t.mailbox_id AND mb.user_id = p_user_id
      AND m.id = t.linked_message_id AND m.received_at = t.linked_message_received_at
      AND NOT m.is_deleted AND public.check_user_app_entitlement(p_user_id, 'mail')
    WHERE t.list_id = l.id
  ), '[]'::JSONB) INTO v_state, v_result
  FROM public.task_lists l
  WHERE l.id = p_list_id AND public.task_list_role(l.id, p_user_id) IS NOT NULL;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  RETURN jsonb_build_object('listId', p_list_id::TEXT, 'state', v_state::TEXT, 'list', v_result);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
  v_row           public.tasks%ROWTYPE;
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
  SELECT state_seq INTO v_old_state FROM public.task_lists
  WHERE id = p_list_id AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL;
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
      CROSS JOIN LATERAL public.resolve_identity(NULLIF(btrim(e.obj->>'assigneeEmail'), '')) ri
     WHERE NULLIF(btrim(e.obj->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(COALESCE(p_updates, '{}'::JSONB)) e(k, patch)
      CROSS JOIN LATERAL public.resolve_identity(NULLIF(btrim(e.patch->>'assigneeEmail'), '')) ri
     WHERE (e.patch ? 'assigneeEmail')
       AND NULLIF(btrim(e.patch->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
  ) u;

  IF v_user_ids IS NOT NULL THEN
    PERFORM 1 FROM public.users WHERE id = ANY(v_user_ids) ORDER BY id FOR KEY SHARE;
  END IF;

  SELECT array_agg(DISTINCT mb_id ORDER BY mb_id) INTO v_mailbox_ids
  FROM (
    SELECT mb.id AS mb_id
      FROM public.mailboxes mb
     WHERE v_user_ids IS NOT NULL
       AND mb.user_id = ANY(v_user_ids)
       AND mb.is_primary
    UNION
    SELECT t.mailbox_id AS mb_id
      FROM public.tasks t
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
    PERFORM 1 FROM public.mailboxes WHERE id = ANY(v_mailbox_ids) ORDER BY id FOR NO KEY UPDATE;
  END IF;

  SELECT state_seq INTO v_old_state FROM public.task_lists
  WHERE id = p_list_id AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL
  FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  -- ── create ────────────────────────────────────────────────────────────
  IF p_creates IS NOT NULL THEN
    SELECT id INTO v_mailbox_id FROM public.mailboxes WHERE user_id = p_user_id AND is_primary;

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
          SELECT user_id INTO v_assignee_id FROM public.resolve_identity(v_email);
          IF v_assignee_id IS NULL OR public.task_list_role(p_list_id, v_assignee_id) IS NULL THEN
            RAISE EXCEPTION 'assigneeEmail % is not a member of this list', v_email
              USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"assignee is not a list member"}';
          END IF;
        END IF;

        v_key := NULL;
        IF v_obj->>'linkedMessageId' IS NOT NULL OR v_obj->>'linkedMessageReceivedAt' IS NOT NULL THEN
          v_key := public.task_message_key(v_mailbox_id, (v_obj->>'linkedMessageId')::BIGINT,
                                    (v_obj->>'linkedMessageReceivedAt')::TIMESTAMPTZ);
          IF v_key IS NULL THEN
            v_notCreated := v_notCreated || jsonb_build_object(v_client_key, jsonb_build_object('type','notFound'));
            CONTINUE;
          END IF;
        END IF;
        INSERT INTO public.tasks (
          mailbox_id, list_id, parent_id, title, description, status, priority,
          start_at, due_at, reminder_at, assignee_user_id,
          source_dedup_key, linked_message_id, linked_message_received_at, linked_event_id,
          categories, rrule, sort_order, checklist, jmap_state
        )
        SELECT v_mailbox_id, p_list_id,
          (SELECT id FROM public.tasks WHERE id = (v_obj->>'parentId')::BIGINT AND list_id = p_list_id),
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
            WHERE ce.id = (v_obj->>'linkedEventId')::BIGINT AND c.mailbox_id = v_mailbox_id),
          COALESCE(array(SELECT jsonb_array_elements_text(v_obj->'categories')), '{}'),
          v_obj->>'recurrenceRule',
          -- Board order is PER-LIST (the plan's "board order is per-list" call).
          COALESCE((v_obj->>'sortOrder')::DOUBLE PRECISION,
                   (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM public.tasks WHERE list_id = p_list_id)),
          public.task_checklist_normalize(v_obj->'checklist'),
          -- Per-row jmap_state stays scoped to the creator's MAILBOX (not the
          -- list) — trg_journal_task (V095) journals this write under
          -- v_mailbox_id automatically, keeping the creator's own personal
          -- Task/changes cursor truthful even though the row is list-owned.
          (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM public.tasks WHERE mailbox_id = v_mailbox_id)
        WHERE public.task_list_role(p_list_id, p_user_id) IS NOT NULL
        RETURNING id INTO v_id;

        IF NOT FOUND THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_client_key,
            jsonb_build_object('type', 'notFound', 'description', 'task list not found'));
          CONTINUE;
        END IF;
        PERFORM public.notify_task_list_state(p_list_id, 'task_created', v_id);

        IF v_assignee_id IS NOT NULL AND v_assignee_id IS DISTINCT FROM p_user_id THEN
          BEGIN
            PERFORM public.notify_task_assignee(v_mailbox_id, v_id, v_assignee_id, v_obj->>'title');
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
            SELECT user_id INTO v_assignee_id FROM public.resolve_identity(v_email);
            IF v_assignee_id IS NULL OR public.task_list_role(p_list_id, v_assignee_id) IS NULL THEN
              RAISE EXCEPTION 'assigneeEmail % is not a member of this list', v_email
                USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"assignee is not a list member"}';
            END IF;
          END IF;
        END IF;

        SELECT status, assignee_user_id, due_at, reminder_at
        INTO v_prev_status, v_prev_assignee, v_prev_due, v_prev_reminder
        FROM public.tasks WHERE id = v_id AND list_id = p_list_id
          AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL FOR UPDATE;

        UPDATE public.tasks SET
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
              (SELECT id FROM public.tasks WHERE id = NULLIF(v_patch->>'parentId', '')::BIGINT
                 AND list_id = p_list_id AND id <> v_id)
            ELSE parent_id
          END,
          categories = COALESCE(array(SELECT jsonb_array_elements_text(v_patch->'categories')), categories),
          rrule = COALESCE(v_patch->>'recurrenceRule', rrule),
          sort_order = COALESCE((v_patch->>'sortOrder')::DOUBLE PRECISION, sort_order),
          checklist = CASE WHEN v_patch ? 'checklist'
            THEN public.task_checklist_normalize(v_patch->'checklist') ELSE checklist END,
          updated_at = now(),
          jmap_state = jmap_state + 1
        WHERE id = v_id AND list_id = p_list_id
          AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL
        RETURNING * INTO v_row;

        IF FOUND THEN
          PERFORM public.notify_task_list_state(p_list_id, 'task_updated', v_id);

          IF v_row.status IS DISTINCT FROM v_prev_status THEN
            INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'status_change',
                    jsonb_build_object('old', v_prev_status, 'new', v_row.status));
          END IF;
          IF v_row.assignee_user_id IS DISTINCT FROM v_prev_assignee THEN
            INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'assignee_change',
                    jsonb_build_object('old', v_prev_assignee, 'new', v_row.assignee_user_id));
          END IF;
          IF v_row.due_at IS DISTINCT FROM v_prev_due THEN
            INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'due_change',
                    jsonb_build_object('old', v_prev_due, 'new', v_row.due_at));
          END IF;

          IF v_assignee_set AND v_assignee_id IS NOT NULL
             AND v_assignee_id IS DISTINCT FROM v_prev_assignee THEN
            BEGIN
              PERFORM public.notify_task_assignee(v_row.mailbox_id, v_id, v_assignee_id, v_row.title);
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
              FROM public.expand_recurrence(v_anchor, v_anchor, v_row.rrule,
                                     v_anchor + INTERVAL '1 microsecond',
                                     'infinity'::TIMESTAMPTZ)
              WHERE occ_start > v_anchor;

              IF v_next IS NOT NULL THEN
                v_delta := v_next - v_anchor;
                v_new_rrule := CASE WHEN v_rr_count IS NOT NULL
                  THEN regexp_replace(v_row.rrule, 'COUNT=\d+', 'COUNT=' || (v_rr_count - 1))
                  ELSE v_row.rrule END;

                INSERT INTO public.tasks (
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
                  (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM public.tasks WHERE list_id = p_list_id),
                  (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM public.tasks WHERE mailbox_id = v_row.mailbox_id)
                WHERE public.task_list_role(p_list_id, p_user_id) IS NOT NULL
                RETURNING id INTO v_new_id;

                IF FOUND THEN
                  PERFORM public.notify_task_list_state(p_list_id, 'task_created', v_new_id);
                END IF;
              END IF;
            END IF;
          END IF;
          IF v_row.reminder_at IS DISTINCT FROM v_prev_reminder
             OR v_prev_status IN ('completed','cancelled')
             OR v_row.status IN ('completed','cancelled') THEN
            PERFORM public.cancel_source_reminders(v_row.mailbox_id, 'task', v_id);
          END IF;
          IF v_prev_status NOT IN ('completed','cancelled') AND v_row.status IN ('completed','cancelled') THEN
            PERFORM public.finish_task_followup(v_row.mailbox_id, v_id, p_user_id);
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
        DELETE FROM public.tasks WHERE id = v_id AND list_id = p_list_id
          AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL RETURNING mailbox_id INTO v_mailbox_id;
        IF FOUND THEN
          PERFORM public.cancel_source_reminders(v_mailbox_id, 'task', v_id);
          v_destroyed := v_destroyed || to_jsonb(v_id);
          PERFORM public.notify_task_list_state(p_list_id, 'task_destroyed', v_id);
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
  SELECT state_seq INTO v_new_state FROM public.task_lists
  WHERE id = p_list_id AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL;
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
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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
    FROM public.tasks t
    LEFT JOIN public.task_lists tl ON tl.id = t.list_id
    JOIN public.mailboxes mb ON mb.id = t.mailbox_id
    WHERE t.assignee_user_id = p_user_id
      AND (t.list_id IS NULL OR public.task_list_role(t.list_id, p_user_id) IS NOT NULL)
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
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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

  IF (p_status IN ('completed','cancelled')) <> (v_prev_status IN ('completed','cancelled')) THEN
    PERFORM public.cancel_source_reminders(v_mailbox_id, 'task', p_task_id);
  END IF;
  IF p_status IN ('completed','cancelled') AND v_prev_status NOT IN ('completed','cancelled') THEN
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
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public AS $$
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
  SELECT jmap_email_state INTO v_old_state FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  v_new_state := v_old_state;  -- fallback if no messages are updated

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      -- Verify message exists
      SELECT is_read, received_at,
             jsonb_build_array(is_read, is_flagged, is_answered, is_draft,
                               flag_due_at, flag_reminder_at, pinned_at)
      INTO v_is_read, v_msg_received_at, v_fields_before
      FROM public.messages WHERE id = v_id AND mailbox_id = p_mailbox_id FOR UPDATE;
      v_changed := FALSE;

      IF NOT FOUND THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;
      SELECT mt.tag_id INTO v_old_folder
      FROM public.message_tags mt JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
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
            PERFORM 1 FROM public.tags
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
          FROM public.messages WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;

          UPDATE public.messages SET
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
            UPDATE public.tags SET
                unread_count = GREATEST(0, unread_count + CASE WHEN v_new_read THEN -1 ELSE 1 END),
                jmap_state   = jmap_state + 1
            WHERE mailbox_id = p_mailbox_id
              AND id IN (
                SELECT tag_id FROM public.message_tags
                WHERE message_id = v_id
                  AND received_at = v_msg_received_at
              );
          END IF;
        END;
      END IF;

      -- Only flagReminderAt schedules delivery. Unflag wins over dates in the same patch.
      IF NOT v_unflag AND v_patch ? 'flagDueAt' THEN
        UPDATE public.messages SET flag_due_at = NULLIF(v_patch->>'flagDueAt', '')::TIMESTAMPTZ
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;
      IF NOT v_unflag AND v_patch ? 'flagReminderAt' THEN
        UPDATE public.messages SET flag_reminder_at = NULLIF(v_patch->>'flagReminderAt', '')::TIMESTAMPTZ
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;

      -- Handle pinned toggle (true → NOW(), null/false → NULL)
      IF v_patch ? 'pinned' THEN
        UPDATE public.messages SET pinned_at = CASE WHEN (v_patch->>'pinned')::BOOL THEN NOW() ELSE NULL END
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
              PERFORM 1 FROM public.tags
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
            FROM public.message_tags mt
            JOIN public.messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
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
              FROM public.tags WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
              IF v_add_group IS NOT NULL THEN
                SELECT COALESCE(array_agg(t), '{}'::BIGINT[])
                INTO v_want_tags
                FROM unnest(v_want_tags) AS t
                WHERE t = v_tag_id
                   OR NOT EXISTS (
                     SELECT 1 FROM public.tags tg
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
            JOIN public.tags tg ON tg.id = u.t AND tg.mailbox_id = p_mailbox_id
            ORDER BY (tg.exclusive_group IS NOT DISTINCT FROM 'location') DESC, u.ord
            LIMIT 1;
          END IF;

          -- Re-label only when the requested (tag, primary) set differs from the
          -- current one; an identical set is a no-op (#219).
          IF EXISTS (
            WITH cur AS (
              SELECT mt.tag_id, mt.is_primary
              FROM public.message_tags mt
              JOIN public.messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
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
            DELETE FROM public.message_tags
            WHERE message_id = v_id AND received_at = v_msg_received_at
              AND EXISTS (SELECT 1 FROM public.messages m
                          WHERE m.id = v_id AND m.received_at = v_msg_received_at
                            AND m.mailbox_id = p_mailbox_id);

            FOREACH v_tag_id IN ARRAY v_want_tags
            LOOP
              INSERT INTO public.message_tags (message_id, received_at, tag_id, added_by, is_primary)
              VALUES (v_id, v_msg_received_at, v_tag_id, 'user',
                      v_new_primary IS NOT NULL AND v_tag_id = v_new_primary);
            END LOOP;

            IF v_return_to_inbox THEN
              PERFORM public.rule_rescue(p_mailbox_id, v_id, v_msg_received_at, 'inbox');
            END IF;
            -- Bump mailbox state
            PERFORM public.bump_tag_mailbox_state(p_mailbox_id);
            v_changed := TRUE;
          END IF;
        END;
      END IF;

      -- Inspect final membership even when only the follow-up instant changed.
      IF v_patch ? 'flagReminderAt' OR v_patch ? 'mailboxIds' OR v_has_mb_patch THEN
        v_trash := EXISTS (
          SELECT 1 FROM public.message_tags mt JOIN public.tags t ON t.id = mt.tag_id
          WHERE mt.message_id = v_id AND mt.received_at = v_msg_received_at
            AND t.mailbox_id = p_mailbox_id AND t.tag_type = 'system' AND t.name = 'Trash'
        );
      END IF;
      IF v_trash THEN
        UPDATE public.messages SET flag_reminder_at = NULL
        WHERE mailbox_id = p_mailbox_id AND id = v_id AND received_at = v_msg_received_at;
      END IF;
      IF v_unflag OR v_trash OR (v_patch ? 'flagReminderAt' AND
          (v_fields_before->>5)::TIMESTAMPTZ IS DISTINCT FROM NULLIF(v_patch->>'flagReminderAt','')::TIMESTAMPTZ) THEN
        PERFORM public.cancel_source_reminders(p_mailbox_id, 'flag', v_id);
      END IF;

      -- Collect id for the post-loop batch bump (one bump + N journal rows + one
      -- push) only if a field or label actually changed (#219: no-op, no effect).
      IF NOT v_changed THEN
        SELECT jsonb_build_array(is_read, is_flagged, is_answered, is_draft,
                                 flag_due_at, flag_reminder_at, pinned_at)
        INTO v_fields_after
        FROM public.messages WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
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
    v_new_state := public.bump_email_state(p_mailbox_id);
    FOREACH v_id IN ARRAY v_updated_ids LOOP
      PERFORM public.append_email_change(p_mailbox_id, v_new_state, v_id, 'updated');
    END LOOP;
    PERFORM public.app_notify('tag:' || p_mailbox_id, json_build_object(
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
  SELECT jmap_email_state INTO v_old_state FROM public.mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  v_new_state := v_old_state;

  SELECT id INTO v_trash_id FROM public.tags
  WHERE name = 'Trash' AND mailbox_id = p_mailbox_id;

  -- Capture oldState + acquire canonical #481 mailbox lock BEFORE mutating messages.
  SELECT jmap_email_state INTO v_old_state FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  v_new_state := v_old_state;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      -- Verify message exists and get metadata
      SELECT received_at, size_bytes, imap_uid INTO v_received_at, v_size_bytes, v_imap_uid
      FROM public.messages
      WHERE id = v_id AND mailbox_id = p_mailbox_id AND NOT is_deleted FOR UPDATE;

      IF NOT FOUND THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      UPDATE public.messages SET flag_reminder_at = NULL
      WHERE mailbox_id = p_mailbox_id AND id = v_id AND received_at = v_received_at;
      PERFORM public.cancel_source_reminders(p_mailbox_id, 'flag', v_id);

      -- Find current primary (location) tag
      SELECT tag_id INTO v_primary_tag
      FROM public.message_tags
      WHERE message_id = v_id AND received_at = v_received_at AND is_primary = TRUE
      LIMIT 1;

      IF v_trash_id IS NOT NULL AND v_primary_tag IS DISTINCT FROM v_trash_id THEN
        -- Move to Trash through the single location seam. p_notify=FALSE: the
        -- post-loop batch bump below owns the single bump + push.
        PERFORM public.transition_message_location(v_id, v_received_at, 'Trash', p_mailbox_id, 'user', FALSE);
      ELSE
        -- Already in Trash (or no Trash tag exists) → soft-delete
        DELETE FROM public.message_tags
        WHERE message_id = v_id AND received_at = v_received_at;

        UPDATE public.messages SET is_deleted = TRUE, deleted_at = NOW()
        WHERE id = v_id AND received_at = v_received_at
          AND mailbox_id = p_mailbox_id;

        -- Adjust quota: soft-deleted messages don't count
        UPDATE public.mailboxes SET used_bytes = GREATEST(0, used_bytes - v_size_bytes)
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
    v_new_state := public.bump_email_state(p_mailbox_id);
    FOR v_idx IN 1..array_length(v_destroyed_ids, 1) LOOP
      PERFORM public.append_email_change(
        p_mailbox_id, v_new_state, v_destroyed_ids[v_idx], 'destroyed',
        v_destroyed_tags[v_idx], v_destroyed_uids[v_idx]
      );
    END LOOP;
    PERFORM public.app_notify('tag:' || p_mailbox_id, json_build_object(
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
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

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

-- sql/reducers/task_lists.sql
CREATE OR REPLACE FUNCTION task_list_role(p_list_id BIGINT, p_user_id BIGINT)
RETURNS TEXT AS $$
  SELECT CASE
    WHEN EXISTS (SELECT 1 FROM public.task_lists WHERE id = p_list_id AND owner_user_id = p_user_id) THEN 'owner'
    WHEN EXISTS (SELECT 1 FROM public.task_list_members WHERE list_id = p_list_id AND user_id = p_user_id) THEN
      (SELECT role FROM public.task_list_members WHERE list_id = p_list_id AND user_id = p_user_id)
    END;
$$ LANGUAGE sql STABLE SET search_path = pg_catalog, public;

-- sql/reducers/notify_task_state.sql
CREATE OR REPLACE FUNCTION notify_task_state(
  p_mailbox_id BIGINT,
  p_event      TEXT,
  p_task_id    BIGINT DEFAULT NULL
) RETURNS BIGINT AS $$
DECLARE
  v_state BIGINT;
BEGIN
  IF p_mailbox_id IS NULL THEN
    RAISE EXCEPTION 'notify_task_state requires a mailbox'
      USING ERRCODE = 'BZ034',
            HINT = jsonb_build_object('type', 'missing_mailbox')::TEXT;
  END IF;

  SELECT COALESCE(MAX(jmap_state), 0) INTO v_state
  FROM public.tasks WHERE mailbox_id = p_mailbox_id;

  PERFORM public.app_notify(
    'task:' || p_mailbox_id,
    jsonb_build_object(
      'event',   p_event,
      'task_id', p_task_id
    )::TEXT
  );
  PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Task');

  RETURN v_state;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- sql/reducers/notify_task_list_state.sql
CREATE OR REPLACE FUNCTION notify_task_list_state(
  p_list_id BIGINT,
  p_event   TEXT,
  p_task_id BIGINT DEFAULT NULL
) RETURNS BIGINT AS $$
DECLARE
  v_state BIGINT;
  v_mb    BIGINT;
BEGIN
  IF p_list_id IS NULL THEN
    RAISE EXCEPTION 'notify_task_list_state requires a list'
      USING ERRCODE = 'BZ034', HINT = '{"type":"missing_list"}';
  END IF;

  UPDATE public.task_lists SET state_seq = state_seq + 1, updated_at = now()
  WHERE id = p_list_id
  RETURNING state_seq INTO v_state;
  IF v_state IS NULL THEN RETURN 0; END IF;  -- list vanished mid-txn: nothing to push

  FOR v_mb IN
    SELECT mb.id FROM public.task_list_members m
    JOIN public.mailboxes mb ON mb.user_id = m.user_id AND mb.is_primary
    WHERE m.list_id = p_list_id
  LOOP
    PERFORM public.app_notify('task:' || v_mb,
      jsonb_build_object('event', 'tasklist_changed', 'list_id', p_list_id,
                         'task_id', p_task_id, 'list_state', v_state::TEXT)::TEXT);
  END LOOP;
  RETURN v_state;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- sql/reducers/app_notify.sql
CREATE OR REPLACE FUNCTION app_notify(
  p_channel TEXT,
  p_payload TEXT
) RETURNS VOID AS $$
BEGIN
  IF coalesce(current_setting('app.capture_notify', TRUE), '') = 'on' THEN
    INSERT INTO public._test_notify_log(channel, payload, seq)
      VALUES (p_channel, p_payload, pg_catalog.nextval('public._test_notify_log_seq'::regclass));
  END IF;

  PERFORM public.app_notify_enqueue_intent(p_channel, p_payload);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- sql/reducers/notify_state_change.sql
CREATE OR REPLACE FUNCTION notify_state_change(
  p_mailbox_id BIGINT,
  p_tag_id     BIGINT,
  p_message_id BIGINT DEFAULT NULL,
  p_op         TEXT   DEFAULT NULL
) RETURNS BIGINT AS $$
DECLARE
  v_email_state BIGINT;
BEGIN
  IF p_mailbox_id IS NULL THEN
    RAISE EXCEPTION 'notify_state_change requires a mailbox'
      USING ERRCODE = 'BZ034',
            HINT = jsonb_build_object('type', 'missing_mailbox')::TEXT;
  END IF;

  v_email_state := public.bump_email_state(p_mailbox_id);

  -- Offline #3: id-bearing callers thread (message_id, op) → precise journal row
  -- in the SAME txn as the bump. NULL callers (transition_message_location et al.)
  -- fall to the ELSE and emit a resync sentinel so every state bump has a record.
  -- Task 4 upgrades these sites to precise rows.
  -- ponytail: resync on null-caller path forces BZ011 cannotCalculateChanges for
  -- any spanning delta until Task 4 threads message_id; conservative but correct.
  -- Guard on v_email_state IS NOT NULL: a foreign / non-existent mailbox_id yields
  -- NULL from bump_email_state → skip the append (no-op, not a crash).
  IF v_email_state IS NOT NULL THEN
    IF p_message_id IS NOT NULL AND p_op IS NOT NULL THEN
      PERFORM public.append_email_change(p_mailbox_id, v_email_state, p_message_id, p_op, p_tag_id);
    ELSE
      PERFORM public.append_email_change(p_mailbox_id, v_email_state, NULL, 'resync');
    END IF;
  END IF;

  IF p_tag_id IS NOT NULL THEN
    PERFORM public.bump_tag_mailbox_state(p_mailbox_id);
    IF v_email_state IS NOT NULL THEN
      UPDATE public.tags
         SET imap_modseq = GREATEST(COALESCE(imap_modseq, 0), GREATEST(v_email_state, 0) + 1)
       WHERE id = p_tag_id
         AND mailbox_id = p_mailbox_id;
    END IF;
  END IF;

  PERFORM public.app_notify(
    'tag:' || p_mailbox_id,
    json_build_object(
      'event',  'state_change',
      'tag_id', p_tag_id,
      'state',  v_email_state
    )::TEXT
  );
  PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');

  RETURN v_email_state;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- sql/reducers/utils.sql
CREATE OR REPLACE FUNCTION bump_email_state(p_mailbox_id BIGINT) RETURNS BIGINT AS $$
DECLARE
  v_state BIGINT;
BEGIN
  UPDATE public.mailboxes SET jmap_email_state = jmap_email_state + 1
  WHERE id = p_mailbox_id
  RETURNING jmap_email_state INTO v_state;
  RETURN v_state;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- sql/reducers/utils_tags.sql
CREATE OR REPLACE FUNCTION bump_tag_mailbox_state(p_mailbox_id BIGINT) RETURNS BIGINT AS $$
DECLARE
    v_state BIGINT;
BEGIN
    UPDATE public.mailboxes SET jmap_tag_state = jmap_tag_state + 1
    WHERE id = p_mailbox_id
    RETURNING jmap_tag_state INTO v_state;
    RETURN v_state;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- sql/reducers/append_change.sql
CREATE OR REPLACE FUNCTION append_change(
  p_mailbox_id    BIGINT,
  p_datatype      TEXT,
  p_state_seq     BIGINT,
  p_entity_id     BIGINT,
  p_op            TEXT,
  p_collection_id BIGINT DEFAULT NULL,
  p_resource_uid  TEXT   DEFAULT NULL,
  p_imap_uid      BIGINT DEFAULT NULL
) RETURNS VOID AS $$
DECLARE
  v_entity BIGINT;
  v_op     TEXT;
BEGIN
  IF p_entity_id IS NULL OR p_op = 'resync' THEN
    v_entity := 0;
    v_op     := 'resync';
  ELSE
    v_entity := p_entity_id;
    v_op     := p_op;
  END IF;

  -- R2: mailbox_id is the reducer's auth-derived p_mailbox_id, never req.*.
  -- ponytail: upsert op on same (mailbox_id, datatype, state_seq, entity_id) — a
  -- same-seq same-id dup (rare, same batch) keeps latest op; collapse is at READ time.
  INSERT INTO public.jmap_changes_journal (
    mailbox_id, datatype, state_seq, entity_id, op, collection_id, resource_uid, imap_uid
  )
  VALUES (
    p_mailbox_id, p_datatype, p_state_seq, v_entity, v_op, p_collection_id, p_resource_uid, p_imap_uid
  )
  ON CONFLICT (mailbox_id, datatype, state_seq, entity_id)
    DO UPDATE SET op            = EXCLUDED.op,
                  collection_id = COALESCE(EXCLUDED.collection_id, jmap_changes_journal.collection_id),
                  resource_uid  = COALESCE(EXCLUDED.resource_uid,  jmap_changes_journal.resource_uid),
                  imap_uid      = COALESCE(EXCLUDED.imap_uid,      jmap_changes_journal.imap_uid);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION append_email_change(
  p_mailbox_id  BIGINT,
  p_state_seq   BIGINT,
  p_message_id  BIGINT,
  p_op          TEXT,
  p_tag_id      BIGINT DEFAULT NULL,
  p_imap_uid    BIGINT DEFAULT NULL
) RETURNS VOID AS $$
DECLARE
  v_uid             BIGINT := p_imap_uid;
  v_tag_id          BIGINT := p_tag_id;
  v_msg_uid         BIGINT;
  v_msg_tag_id      BIGINT;
  v_msg_received_at TIMESTAMPTZ;
  v_modseq          BIGINT := GREATEST(COALESCE(p_state_seq, 0), 0) + 1;
BEGIN
  IF p_message_id IS NOT NULL AND p_op IS DISTINCT FROM 'resync' THEN
    IF p_op IN ('created', 'updated', 'destroyed') THEN
      UPDATE public.messages
         SET imap_modseq = v_modseq
       WHERE id = p_message_id
         AND mailbox_id = p_mailbox_id
      RETURNING imap_uid, folder_id, received_at
        INTO v_msg_uid, v_msg_tag_id, v_msg_received_at;

      IF v_msg_received_at IS NOT NULL THEN
        UPDATE public.message_tags
           SET imap_modseq = v_modseq
         WHERE message_id = p_message_id
           AND received_at = v_msg_received_at
           AND EXISTS (SELECT 1 FROM public.messages m
                       WHERE m.id = p_message_id AND m.received_at = v_msg_received_at
                         AND m.mailbox_id = p_mailbox_id);
      END IF;
    END IF;
    v_uid    := COALESCE(v_uid, v_msg_uid);
    v_tag_id := COALESCE(v_tag_id, v_msg_tag_id);

    UPDATE public.tags
       SET imap_modseq = GREATEST(COALESCE(imap_modseq, 0), v_modseq)
     WHERE mailbox_id = p_mailbox_id
       AND (
         id = v_tag_id
         OR (
           v_msg_received_at IS NOT NULL
           AND id IN (
             SELECT tag_id
               FROM public.message_tags
              WHERE message_id = p_message_id
                AND received_at = v_msg_received_at
           )
         )
       );
  END IF;

  PERFORM public.append_change(
    p_mailbox_id, 'email', p_state_seq, p_message_id, p_op,
    v_tag_id, NULL, v_uid
  );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- sql/reducers/entity_state.sql
CREATE OR REPLACE FUNCTION entity_state(p_mailbox_id BIGINT, p_datatype TEXT)
RETURNS BIGINT AS $$
  SELECT COALESCE((SELECT seq FROM public.jmap_entity_state
                    WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype), 0);
$$ LANGUAGE sql STABLE SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION bump_entity_state(p_mailbox_id BIGINT, p_datatype TEXT)
RETURNS BIGINT AS $$
DECLARE v_seq BIGINT;
BEGIN
  INSERT INTO public.jmap_entity_state (mailbox_id, datatype, seq)
  VALUES (p_mailbox_id, p_datatype, 1)
  ON CONFLICT (mailbox_id, datatype) DO UPDATE SET seq = jmap_entity_state.seq + 1
  RETURNING seq INTO v_seq;
  RETURN v_seq;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- sql/reducers/journal_op.sql
CREATE OR REPLACE FUNCTION journal_op(
  p_mailbox_id    BIGINT,
  p_datatype      TEXT,
  p_entity_id     BIGINT,
  p_tg_op         TEXT,
  p_collection_id BIGINT DEFAULT NULL,
  p_resource_uid  TEXT   DEFAULT NULL
) RETURNS VOID AS $$
DECLARE
  v_op TEXT := CASE p_tg_op
                 WHEN 'DELETE' THEN 'destroyed'
                 WHEN 'INSERT' THEN 'created'
                 ELSE 'updated'
               END;
BEGIN
  IF p_mailbox_id IS NULL OR NOT EXISTS (SELECT 1 FROM public.mailboxes WHERE id = p_mailbox_id) THEN
    RETURN;  -- parent-table join found nothing or mailbox deleted (cascade) — nothing to journal
  END IF;
  PERFORM public.append_change(p_mailbox_id, p_datatype,
                        public.bump_entity_state(p_mailbox_id, p_datatype),
                        p_entity_id, v_op, p_collection_id, p_resource_uid);
EXCEPTION WHEN insufficient_privilege THEN
  -- best-effort under FORCE RLS (F5): cross-mailbox / no-GUC write on the app pool
  -- can't write the mailbox-scoped journal — skip the delta, don't break the mutation.
  NULL;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- sql/reducers/journal_task_change.sql
CREATE OR REPLACE FUNCTION public.journal_task_change() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    PERFORM public.journal_op(OLD.mailbox_id, 'Task', OLD.id, 'DELETE');
  ELSE
    PERFORM public.journal_op(NEW.mailbox_id, 'Task', NEW.id, TG_OP);
  END IF;
  RETURN NULL;
END;
$$ SET search_path = pg_catalog, public;

-- sql/reducers/check_user_app_entitlement.sql
CREATE OR REPLACE FUNCTION check_user_app_entitlement(
    p_user_id BIGINT,
    p_app     TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE
    v_toggle_key     TEXT;
    v_toggle_enabled BOOLEAN;
    v_is_guest       BOOLEAN;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.users WHERE id = p_user_id) THEN
        RETURN FALSE;
    END IF;

    CASE p_app
    WHEN 'mail'     THEN v_toggle_key := NULL;
    WHEN 'calendar' THEN v_toggle_key := 'feature.caldav';
    WHEN 'contacts' THEN v_toggle_key := 'feature.carddav';
    WHEN 'tasks'    THEN v_toggle_key := 'feature.tasks';
    WHEN 'drive'    THEN v_toggle_key := 'feature.drive';
    WHEN 'chat'     THEN v_toggle_key := 'feature.chat';
    WHEN 'meet'     THEN v_toggle_key := 'feature.meet';
    WHEN 'notes'    THEN v_toggle_key := 'feature.notes';
    ELSE RETURN FALSE;
    END CASE;

    -- Notes is fail-closed: an explicit enabled user_app_entitlements row is
    -- required (no default-allow), the feature toggle row must exist and be
    -- enabled, the user must be enabled, and Guest accounts never receive Notes.
    IF v_toggle_key = 'feature.notes' THEN
        RETURN EXISTS (SELECT 1 FROM public.users u WHERE u.id = p_user_id AND u.enabled)
            AND NOT COALESCE(public.is_guest_account(p_user_id), TRUE)
            AND COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.notes'), FALSE)
            AND COALESCE((SELECT enabled FROM public.user_app_entitlements
                           WHERE user_id = p_user_id AND app = 'notes'), FALSE);
    END IF;

    v_toggle_enabled := v_toggle_key IS NULL OR COALESCE(
        (SELECT enabled FROM public.feature_toggles WHERE key = v_toggle_key),
        TRUE
    );

    v_is_guest := COALESCE(public.is_guest_account(p_user_id), TRUE);

    -- The Guest Accounts program toggle is an independent runtime belt. A
    -- pre-existing guest identity and its derived entitlement rows must become
    -- inert immediately when the program is disabled; member access is
    -- intentionally unaffected by that toggle.
    IF v_is_guest AND NOT COALESCE(
        (SELECT enabled FROM public.feature_toggles WHERE key = 'feature.guest_accounts'),
        FALSE
    ) THEN
        RETURN FALSE;
    END IF;

    RETURN v_toggle_enabled AND COALESCE(
        (SELECT enabled FROM public.user_app_entitlements
          WHERE user_id = p_user_id AND app = p_app),
        NOT v_is_guest
    );
END;
$$;
SELECT public.apply_worker_ownership('public.check_user_app_entitlement(bigint,text)'::regprocedure);

-- sql/reducers/guest_account.sql
CREATE OR REPLACE FUNCTION is_guest_account(p_user_id bigint) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT EXISTS (SELECT 1 FROM public.guest_accounts WHERE user_id = p_user_id);
$$;
SELECT public.apply_worker_ownership('public.is_guest_account(bigint)'::regprocedure);

-- sql/reducers/resolve_identity.sql
CREATE OR REPLACE FUNCTION resolve_identity(
  p_address TEXT
) RETURNS TABLE(
  user_id          BIGINT,
  primary_mailbox  BIGINT,
  domain_id        BIGINT
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NULLIF(current_setting('app.current_user_id', true), '') IS NULL
       AND NULLIF(current_setting('app.current_mailbox_id', true), '') IS NULL THEN
      RETURN;
    END IF;
  END IF;

  RETURN QUERY
  SELECT
    u.id,
    (SELECT mb.id FROM public.mailboxes mb
       WHERE mb.user_id = u.id AND mb.is_primary
       ORDER BY mb.id LIMIT 1),
    u.domain_id
  FROM public.users u
  WHERE u.enabled = TRUE
    AND p_address IS NOT NULL
    AND (
      lower(u.email) = lower(p_address)
      OR lower(u.ad_upn) = lower(p_address)
      OR EXISTS (
        SELECT 1 FROM public.aliases a
        JOIN public.mailboxes mb ON mb.id = a.mailbox_id
        WHERE mb.user_id = u.id AND lower(a.email) = lower(p_address)
      )
    )
    AND public.identity_address_claim_count(lower(p_address)) = 1
    AND NOT public.identity_address_quarantined(lower(p_address))
  ORDER BY u.id
  LIMIT 1;
END;
$$;
SELECT public.apply_worker_ownership('public.resolve_identity(text)'::regprocedure);

-- sql/reducers/identity_address_claims.sql
CREATE OR REPLACE FUNCTION public.identity_address_claims(p_address text) RETURNS TABLE(user_id bigint)
    LANGUAGE sql STABLE
    SET search_path = pg_catalog, public
    AS $$
  SELECT u.id
    FROM public.users u
   WHERE u.enabled = TRUE
     AND (
       lower(u.email) = lower(p_address)
       OR lower(u.ad_upn) = lower(p_address)
       OR EXISTS (
         SELECT 1 FROM public.aliases a
         JOIN public.mailboxes m ON m.id = a.mailbox_id
         WHERE m.user_id = u.id AND lower(a.email) = lower(p_address)
       )
     )
$$;

CREATE OR REPLACE FUNCTION public.identity_address_claim_count(p_address text) RETURNS bigint
    LANGUAGE sql STABLE
    SET search_path = pg_catalog, public
    AS $$
  SELECT count(*)::bigint FROM public.identity_address_claims(p_address)
$$;

-- sql/reducers/search_extraction.sql
CREATE OR REPLACE FUNCTION search_scheduled_action_doc_id(p_action_id uuid)
RETURNS bigint
LANGUAGE sql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
    WITH d AS (
        SELECT pg_catalog.sha256(
            pg_catalog.convert_to('scheduled_action:' || lower(p_action_id::text), 'UTF8')
        ) AS h
    ),
    u63 AS (
        SELECT (
            ((pg_catalog.get_byte(h, 0) & 127)::bigint << 56) |
            (pg_catalog.get_byte(h, 1)::bigint << 48) |
            (pg_catalog.get_byte(h, 2)::bigint << 40) |
            (pg_catalog.get_byte(h, 3)::bigint << 32) |
            (pg_catalog.get_byte(h, 4)::bigint << 24) |
            (pg_catalog.get_byte(h, 5)::bigint << 16) |
            (pg_catalog.get_byte(h, 6)::bigint << 8)  |
            pg_catalog.get_byte(h, 7)::bigint
        ) AS pos
        FROM d
    )
    SELECT -GREATEST(pos, 1::bigint) FROM u63;
$$;

CREATE OR REPLACE FUNCTION search_index_outbox_trg_fn()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_mailbox_id bigint;
    v_name       text;
    v_scope_id   bigint;
    v_entity_id  bigint;
    v_corpus     text;
    v_op         text;
    v_is_chat    boolean;
    v_chan_text  text;
    v_mb_text    text;
    v_txid       xid8;
    v_src        text;
BEGIN
    -- Zero outbox/WorkQueue writes when Tier-2 search has not been initialized.
    IF NOT EXISTS (SELECT 1 FROM public.search_index_watermarks LIMIT 1) THEN
        RETURN COALESCE(NEW, OLD);
    END IF;

    v_txid := pg_catalog.pg_current_xact_id();
    v_src := CASE WHEN TG_NARGS > 0 THEN TG_ARGV[0] ELSE TG_TABLE_NAME END;

    IF v_src = 'messages_before_delete' THEN
        -- Runs BEFORE ON DELETE CASCADE deletes message_attachments so each child
        -- attachment tombstone captures the real OLD.mailbox_id instead of scope_id = 0.
        IF TG_OP = 'DELETE' THEN
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, content_sha256, txid)
            SELECT 'mail_attachment', 'delete', OLD.mailbox_id, OLD.id, ma.id, OLD.received_at, ma.blob_sha256, v_txid
              FROM public.message_attachments ma
             WHERE ma.message_id = OLD.id
               AND ma.received_at = OLD.received_at;
            IF FOUND THEN
                PERFORM public.work_enqueue(
                    'search.index_batch',
                    jsonb_build_object('corpus', 'mail_attachment'),
                    'search.index_batch:mail_attachment',
                    now(),
                    0::smallint,
                    5
                );
            END IF;
        END IF;
        RETURN OLD;
    ELSIF v_src = 'messages' THEN
        IF TG_OP = 'DELETE' THEN
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, txid)
            VALUES ('mail', 'delete', OLD.mailbox_id, OLD.id, 0, OLD.received_at, v_txid);
        ELSE
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, txid)
            VALUES ('mail', 'upsert', NEW.mailbox_id, NEW.id, 0, NEW.received_at, v_txid);
        END IF;
        PERFORM public.work_enqueue(
            'search.index_batch',
            jsonb_build_object('corpus', 'mail'),
            'search.index_batch:mail',
            now(),
            0::smallint,
            5
        );
    ELSIF v_src = 'message_attachments' THEN
        IF TG_OP = 'DELETE' THEN
            SELECT m.mailbox_id INTO v_mailbox_id
              FROM public.messages m
             WHERE m.id = OLD.message_id AND m.received_at = OLD.received_at;
            -- When v_mailbox_id IS NULL, the parent message was deleted via CASCADE
            -- and trg_search_outbox_messages_before_delete already emitted scoped tombstones.
            IF v_mailbox_id IS NOT NULL THEN
                INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, content_sha256, txid)
                VALUES
                    ('mail_attachment', 'delete', v_mailbox_id, OLD.message_id, OLD.id, OLD.received_at, OLD.blob_sha256, v_txid),
                    ('mail', 'upsert', v_mailbox_id, OLD.message_id, 0, OLD.received_at, NULL, v_txid);
                PERFORM public.work_enqueue(
                    'search.index_batch',
                    jsonb_build_object('corpus', 'mail_attachment'),
                    'search.index_batch:mail_attachment',
                    now(),
                    0::smallint,
                    5
                );
                PERFORM public.work_enqueue(
                    'search.index_batch',
                    jsonb_build_object('corpus', 'mail'),
                    'search.index_batch:mail',
                    now(),
                    0::smallint,
                    5
                );
            END IF;
        ELSE
            SELECT m.mailbox_id INTO v_mailbox_id
              FROM public.messages m
             WHERE m.id = NEW.message_id AND m.received_at = NEW.received_at;
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, content_sha256, txid)
            VALUES
                ('mail_attachment', 'upsert', COALESCE(v_mailbox_id, 0), NEW.message_id, NEW.id, NEW.received_at, NEW.blob_sha256, v_txid),
                ('mail', 'upsert', COALESCE(v_mailbox_id, 0), NEW.message_id, 0, NEW.received_at, NEW.blob_sha256, v_txid);
            IF NEW.blob_sha256 ~ '^[0-9a-f]{64}$'
               AND NOT EXISTS (
                   SELECT 1 FROM public.search_extracted_text et
                    WHERE et.content_sha256 = NEW.blob_sha256
               ) THEN
                PERFORM public.work_enqueue(
                    'search.extract',
                    jsonb_build_object(
                        'content_sha256', NEW.blob_sha256,
                        'storage_plane', 'blob',
                        'content_type', NEW.content_type,
                        'filename', NEW.filename
                    ),
                    'search.extract:blob:' || NEW.blob_sha256,
                    now(),
                    0::smallint,
                    5
                );
            END IF;
            PERFORM public.work_enqueue(
                'search.index_batch',
                jsonb_build_object('corpus', 'mail_attachment'),
                'search.index_batch:mail_attachment',
                now(),
                0::smallint,
                5
            );
            PERFORM public.work_enqueue(
                'search.index_batch',
                jsonb_build_object('corpus', 'mail'),
                'search.index_batch:mail',
                now(),
                0::smallint,
                5
            );
        END IF;
    ELSIF v_src = 'chat_messages' THEN
        IF TG_OP = 'DELETE' THEN
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, txid)
            VALUES ('chat', 'delete', OLD.channel_id, OLD.id, 0, OLD.created_at, v_txid);
        ELSE
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, txid)
            VALUES ('chat', 'upsert', NEW.channel_id, NEW.id, 0, NEW.created_at, v_txid);
        END IF;
        PERFORM public.work_enqueue(
            'search.index_batch',
            jsonb_build_object('corpus', 'chat'),
            'search.index_batch:chat',
            now(),
            0::smallint,
            5
        );
    ELSIF v_src = 'chat_message_revisions' THEN
        IF TG_OP = 'DELETE' THEN
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, txid)
            VALUES ('chat', 'upsert', OLD.channel_id, OLD.message_id, 0, OLD.created_at, v_txid);
        ELSE
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, txid)
            VALUES ('chat', 'upsert', NEW.channel_id, NEW.message_id, 0, NEW.created_at, v_txid);
        END IF;
        PERFORM public.work_enqueue(
            'search.index_batch',
            jsonb_build_object('corpus', 'chat'),
            'search.index_batch:chat',
            now(),
            0::smallint,
            5
        );
    ELSIF v_src = 'chat_message_attachments' THEN
        IF TG_OP = 'DELETE' THEN
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, txid)
            VALUES ('chat', 'upsert', OLD.channel_id, OLD.message_id, 0, OLD.created_at, v_txid);
        ELSE
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, txid)
            VALUES ('chat', 'upsert', NEW.channel_id, NEW.message_id, 0, NEW.created_at, v_txid);
        END IF;
        PERFORM public.work_enqueue(
            'search.index_batch',
            jsonb_build_object('corpus', 'chat'),
            'search.index_batch:chat',
            now(),
            0::smallint,
            5
        );
    ELSIF v_src = 'drive_nodes' THEN
        IF TG_OP = 'DELETE' THEN
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, txid)
            VALUES ('drive', 'delete', OLD.space_id, OLD.id, 0, OLD.created_at, v_txid);
        ELSE
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, txid)
            VALUES ('drive', 'upsert', NEW.space_id, NEW.id, 0, NEW.created_at, v_txid);
        END IF;
        PERFORM public.work_enqueue(
            'search.index_batch',
            jsonb_build_object('corpus', 'drive'),
            'search.index_batch:drive',
            now(),
            0::smallint,
            5
        );
    ELSIF v_src = 'drive_file_versions' THEN
        IF TG_OP = 'DELETE' THEN
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, content_sha256, txid)
            VALUES ('drive_file', 'delete', OLD.space_id, OLD.file_node_id, OLD.id, OLD.created_at, OLD.content_sha256, v_txid);
            PERFORM public.work_enqueue(
                'search.index_batch',
                jsonb_build_object('corpus', 'drive_file'),
                'search.index_batch:drive_file',
                now(),
                0::smallint,
                5
            );
        ELSE
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, content_sha256, txid)
            VALUES
                ('drive_file', 'upsert', NEW.space_id, NEW.file_node_id, NEW.id, NEW.created_at, NEW.content_sha256, v_txid),
                ('drive', 'upsert', NEW.space_id, NEW.file_node_id, 0, NEW.created_at, NEW.content_sha256, v_txid);
            IF NEW.content_sha256 ~ '^[0-9a-f]{64}$'
               AND NOT EXISTS (
                   SELECT 1 FROM public.search_extracted_text et
                    WHERE et.content_sha256 = NEW.content_sha256
               ) THEN
                SELECT dn.name INTO v_name
                  FROM public.drive_nodes dn
                 WHERE dn.id = NEW.file_node_id;
                PERFORM public.work_enqueue(
                    'search.extract',
                    jsonb_build_object(
                        'content_sha256', NEW.content_sha256,
                        'storage_plane', 'drive_file_version',
                        'drive_version_id', NEW.id,
                        'content_type', NEW.content_type,
                        'filename', v_name
                    ),
                    'search.extract:drive_file_version:' || NEW.content_sha256,
                    now(),
                    0::smallint,
                    5
                );
            END IF;
            PERFORM public.work_enqueue(
                'search.index_batch',
                jsonb_build_object('corpus', 'drive_file'),
                'search.index_batch:drive_file',
                now(),
                0::smallint,
                5
            );
            PERFORM public.work_enqueue(
                'search.index_batch',
                jsonb_build_object('corpus', 'drive'),
                'search.index_batch:drive',
                now(),
                0::smallint,
                5
            );
        END IF;
    ELSIF v_src = 'scheduled_actions' THEN
        IF TG_OP = 'DELETE' THEN
            v_is_chat := (
                lower(OLD.action_kind) LIKE '%chat%'
                OR (OLD.payload ? 'channelId')
                OR (OLD.payload ? 'channel_id')
            );
            IF NOT v_is_chat AND OLD.action_kind <> 'send' AND OLD.mailbox_id IS NULL THEN
                RETURN OLD;
            END IF;
            v_corpus := CASE WHEN v_is_chat THEN 'chat' ELSE 'mail' END;
            v_entity_id := public.search_scheduled_action_doc_id(OLD.id);
            IF v_is_chat THEN
                v_chan_text := COALESCE(NULLIF(OLD.payload->>'channelId', ''), NULLIF(OLD.payload->>'channel_id', ''));
                BEGIN
                    v_scope_id := COALESCE(v_chan_text::bigint, 0);
                EXCEPTION WHEN OTHERS THEN
                    v_scope_id := 0;
                END;
            ELSE
                v_mb_text := NULLIF(OLD.payload->>'mailbox_id', '');
                BEGIN
                    v_scope_id := COALESCE(OLD.mailbox_id, v_mb_text::bigint, 0);
                EXCEPTION WHEN OTHERS THEN
                    v_scope_id := COALESCE(OLD.mailbox_id, 0);
                END;
            END IF;
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, action_id, txid)
            VALUES (v_corpus, 'delete', v_scope_id, v_entity_id, 0, OLD.fire_at, OLD.id, v_txid);
            PERFORM public.work_enqueue(
                'search.index_batch',
                jsonb_build_object('corpus', v_corpus),
                'search.index_batch:' || v_corpus,
                now(),
                0::smallint,
                5
            );
        ELSE
            v_is_chat := (
                lower(NEW.action_kind) LIKE '%chat%'
                OR (NEW.payload ? 'channelId')
                OR (NEW.payload ? 'channel_id')
            );
            IF NOT v_is_chat AND NEW.action_kind <> 'send' AND NEW.mailbox_id IS NULL THEN
                RETURN NEW;
            END IF;
            v_corpus := CASE WHEN v_is_chat THEN 'chat' ELSE 'mail' END;
            v_entity_id := public.search_scheduled_action_doc_id(NEW.id);
            IF v_is_chat THEN
                v_chan_text := COALESCE(NULLIF(NEW.payload->>'channelId', ''), NULLIF(NEW.payload->>'channel_id', ''));
                BEGIN
                    v_scope_id := COALESCE(v_chan_text::bigint, 0);
                EXCEPTION WHEN OTHERS THEN
                    v_scope_id := 0;
                END;
            ELSE
                v_mb_text := NULLIF(NEW.payload->>'mailbox_id', '');
                BEGIN
                    v_scope_id := COALESCE(NEW.mailbox_id, v_mb_text::bigint, 0);
                EXCEPTION WHEN OTHERS THEN
                    v_scope_id := COALESCE(NEW.mailbox_id, 0);
                END;
            END IF;
            IF TG_OP = 'UPDATE' AND NOT v_is_chat AND OLD.fire_at IS DISTINCT FROM NEW.fire_at THEN
                INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, action_id, txid)
                VALUES ('mail', 'delete', v_scope_id, v_entity_id, 0, OLD.fire_at, OLD.id, v_txid);
            END IF;
            v_op := CASE WHEN NEW.status = 'done' THEN 'delete' ELSE 'upsert' END;
            INSERT INTO public.search_index_outbox (corpus, op, scope_id, entity_id, sub_id, received_at, action_id, txid)
            VALUES (v_corpus, v_op, v_scope_id, v_entity_id, 0, NEW.fire_at, NEW.id, v_txid);
            PERFORM public.work_enqueue(
                'search.index_batch',
                jsonb_build_object('corpus', v_corpus),
                'search.index_batch:' || v_corpus,
                now(),
                0::smallint,
                5
            );
        END IF;
    END IF;

    RETURN COALESCE(NEW, OLD);
END;
$$;
SELECT public.apply_worker_ownership('public.search_index_outbox_trg_fn()'::regprocedure);

-- sql/reducers/search_ha_leader.sql
CREATE OR REPLACE FUNCTION search_chat_revision_doc_id(p_message_id bigint)
RETURNS bigint
LANGUAGE sql
IMMUTABLE
STRICT
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
    WITH d AS (
        SELECT pg_catalog.sha256(
            pg_catalog.convert_to('chat_message_revisions:' || p_message_id::text, 'UTF8')
        ) AS h
    ),
    u63 AS (
        SELECT (
            ((pg_catalog.get_byte(h, 0) & 127)::bigint << 56) |
            (pg_catalog.get_byte(h, 1)::bigint << 48) |
            (pg_catalog.get_byte(h, 2)::bigint << 40) |
            (pg_catalog.get_byte(h, 3)::bigint << 32) |
            (pg_catalog.get_byte(h, 4)::bigint << 24) |
            (pg_catalog.get_byte(h, 5)::bigint << 16) |
            (pg_catalog.get_byte(h, 6)::bigint << 8)  |
            pg_catalog.get_byte(h, 7)::bigint
        ) AS pos
        FROM d
    )
    SELECT -GREATEST(pos, 1::bigint) FROM u63;
$$;

CREATE OR REPLACE FUNCTION search_purge_evict_trg_fn()
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_src       text;
    v_att       record;
    v_ver       record;
    v_rev_id    bigint;
    v_scope_id  bigint;
    v_ts        timestamptz;
    v_is_chat   boolean;
    v_corpus    text;
    v_entity_id bigint;
    v_chan_text text;
    v_mb_text   text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.search_index_watermarks LIMIT 1) THEN
        RETURN OLD;
    END IF;

    v_src := CASE WHEN TG_NARGS > 0 THEN TG_ARGV[0] ELSE TG_TABLE_NAME END;

    IF v_src = 'messages_before_delete' THEN
        FOR v_att IN
            SELECT ma.id
              FROM public.message_attachments ma
             WHERE ma.message_id = OLD.id
               AND ma.received_at = OLD.received_at
        LOOP
            PERFORM public.work_enqueue(
                'search.purge_evict',
                jsonb_build_object(
                    'corpus', 'mail_attachment',
                    'scope_id', OLD.mailbox_id,
                    'entity_id', OLD.id,
                    'sub_id', v_att.id,
                    'received_at', OLD.received_at
                ),
                format('search.purge_evict:mail_attachment:%s:%s:%s', OLD.mailbox_id, OLD.id, v_att.id),
                now(),
                10::smallint,
                10
            );
        END LOOP;
        RETURN OLD;
    ELSIF v_src = 'message_attachments' THEN
        SELECT m.mailbox_id INTO v_scope_id
          FROM public.messages m
         WHERE m.id = OLD.message_id
           AND m.received_at = OLD.received_at;
        IF v_scope_id IS NOT NULL THEN
            PERFORM public.work_enqueue(
                'search.purge_evict',
                jsonb_build_object(
                    'corpus', 'mail_attachment',
                    'scope_id', v_scope_id,
                    'entity_id', OLD.message_id,
                    'sub_id', OLD.id,
                    'received_at', OLD.received_at
                ),
                format('search.purge_evict:mail_attachment:%s:%s:%s', v_scope_id, OLD.message_id, OLD.id),
                now(),
                10::smallint,
                10
            );
            -- Also physically evict + compact the parent Mail document whose indexed text
            -- previously included this deleted attachment (V298's AFTER DELETE trigger enqueues
            -- a fresh Mail upsert to re-index the surviving parent Mail without this attachment).
            PERFORM public.work_enqueue(
                'search.purge_evict',
                jsonb_build_object(
                    'corpus', 'mail',
                    'scope_id', v_scope_id,
                    'entity_id', OLD.message_id,
                    'sub_id', 0,
                    'received_at', OLD.received_at
                ),
                format('search.purge_evict:mail:%s:%s:0', v_scope_id, OLD.message_id),
                now(),
                10::smallint,
                10
            );
        END IF;
        RETURN OLD;
    ELSIF v_src = 'messages' THEN
        PERFORM public.work_enqueue(
            'search.purge_evict',
            jsonb_build_object(
                'corpus', 'mail',
                'scope_id', OLD.mailbox_id,
                'entity_id', OLD.id,
                'sub_id', 0,
                'received_at', OLD.received_at
            ),
            format('search.purge_evict:mail:%s:%s:0', OLD.mailbox_id, OLD.id),
            now(),
            10::smallint,
            10
        );
    ELSIF v_src = 'chat_messages' THEN
        v_rev_id := public.search_chat_revision_doc_id(OLD.id);
        PERFORM public.work_enqueue(
            'search.purge_evict',
            jsonb_build_object(
                'corpus', 'chat',
                'scope_id', OLD.channel_id,
                'entity_id', OLD.id,
                'sub_id', 0,
                'received_at', OLD.created_at
            ),
            format('search.purge_evict:chat:%s:%s:0', OLD.channel_id, OLD.id),
            now(),
            10::smallint,
            10
        );
        PERFORM public.work_enqueue(
            'search.purge_evict',
            jsonb_build_object(
                'corpus', 'chat',
                'scope_id', OLD.channel_id,
                'entity_id', v_rev_id,
                'sub_id', 0,
                'received_at', OLD.created_at
            ),
            format('search.purge_evict:chat:%s:%s:0', OLD.channel_id, v_rev_id),
            now(),
            10::smallint,
            10
        );
    ELSIF v_src = 'drive_nodes_before_delete' THEN
        FOR v_ver IN
            SELECT dfv.id
              FROM public.drive_file_versions dfv
             WHERE dfv.file_node_id = OLD.id
        LOOP
            PERFORM public.work_enqueue(
                'search.purge_evict',
                jsonb_build_object(
                    'corpus', 'drive_file',
                    'scope_id', OLD.space_id,
                    'entity_id', OLD.id,
                    'sub_id', v_ver.id,
                    'received_at', OLD.created_at
                ),
                format('search.purge_evict:drive_file:%s:%s:%s', OLD.space_id, OLD.id, v_ver.id),
                now(),
                10::smallint,
                10
            );
        END LOOP;
        RETURN OLD;
    ELSIF v_src = 'drive_file_versions' THEN
        SELECT n.space_id, n.created_at INTO v_scope_id, v_ts
          FROM public.drive_nodes n
         WHERE n.id = OLD.file_node_id;
        IF v_scope_id IS NOT NULL THEN
            PERFORM public.work_enqueue(
                'search.purge_evict',
                jsonb_build_object(
                    'corpus', 'drive_file',
                    'scope_id', v_scope_id,
                    'entity_id', OLD.file_node_id,
                    'sub_id', OLD.id,
                    'received_at', v_ts
                ),
                format('search.purge_evict:drive_file:%s:%s:%s', v_scope_id, OLD.file_node_id, OLD.id),
                now(),
                10::smallint,
                10
            );
        END IF;
        RETURN OLD;
    ELSIF v_src = 'drive_nodes' THEN
        PERFORM public.work_enqueue(
            'search.purge_evict',
            jsonb_build_object(
                'corpus', 'drive',
                'scope_id', OLD.space_id,
                'entity_id', OLD.id,
                'sub_id', 0,
                'received_at', OLD.created_at
            ),
            format('search.purge_evict:drive:%s:%s:0', OLD.space_id, OLD.id),
            now(),
            10::smallint,
            10
        );
    ELSIF v_src = 'scheduled_actions' THEN
        v_is_chat := (
            lower(OLD.action_kind) LIKE '%chat%'
            OR (OLD.payload ? 'channelId')
            OR (OLD.payload ? 'channel_id')
        );
        IF NOT v_is_chat AND OLD.action_kind <> 'send' AND OLD.mailbox_id IS NULL THEN
            RETURN OLD;
        END IF;
        v_corpus := CASE WHEN v_is_chat THEN 'chat' ELSE 'mail' END;
        v_entity_id := public.search_scheduled_action_doc_id(OLD.id);
        IF v_is_chat THEN
            v_chan_text := COALESCE(
                NULLIF(OLD.payload->>'channelId', ''),
                NULLIF(OLD.payload->>'channel_id', '')
            );
            BEGIN
                v_scope_id := COALESCE(v_chan_text::bigint, 0);
            EXCEPTION WHEN OTHERS THEN
                v_scope_id := 0;
            END;
        ELSE
            v_mb_text := NULLIF(OLD.payload->>'mailbox_id', '');
            BEGIN
                v_scope_id := COALESCE(OLD.mailbox_id, v_mb_text::bigint, 0);
            EXCEPTION WHEN OTHERS THEN
                v_scope_id := COALESCE(OLD.mailbox_id, 0);
            END;
        END IF;
        PERFORM public.work_enqueue(
            'search.purge_evict',
            jsonb_build_object(
                'corpus', v_corpus,
                'scope_id', v_scope_id,
                'entity_id', v_entity_id,
                'sub_id', 0,
                'received_at', OLD.fire_at
            ),
            format('search.purge_evict:%s:%s:%s:0', v_corpus, v_scope_id, v_entity_id),
            now(),
            10::smallint,
            10
        );
        RETURN OLD;
    END IF;

    RETURN OLD;
END;
$$;
SELECT public.apply_worker_ownership('public.search_purge_evict_trg_fn()'::regprocedure);

-- sql/reducers/trg_mailbox_primary_enforce.sql
CREATE OR REPLACE FUNCTION public.trg_mailbox_primary_enforce() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, public
    AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.user_id IS NOT NULL AND OLD.is_primary THEN
      IF NOT EXISTS (
        SELECT 1 FROM public.mailboxes
        WHERE user_id = OLD.user_id AND is_primary AND id != OLD.id
      ) THEN
        RAISE EXCEPTION 'User % must have at least one primary mailbox; reassign before deleting', OLD.user_id
          USING ERRCODE = 'BZ013', HINT = jsonb_build_object('type', 'must_set_primary', 'user_id', OLD.user_id)::TEXT;
      END IF;
    END IF;
    RETURN OLD;
  ELSIF TG_OP IN ('INSERT', 'UPDATE') THEN
    IF NEW.user_id IS NOT NULL THEN
      IF NOT EXISTS (
        SELECT 1 FROM public.mailboxes
        WHERE user_id = NEW.user_id AND id != COALESCE(NEW.id, 0) AND is_primary
      ) AND NOT NEW.is_primary THEN
        RAISE EXCEPTION 'User % has no primary mailbox; set is_primary = TRUE on one mailbox', NEW.user_id
          USING ERRCODE = 'BZ014', HINT = jsonb_build_object('type', 'no_primary', 'user_id', NEW.user_id)::TEXT;
      END IF;
    END IF;
    RETURN NEW;
  END IF;
  RETURN NULL;
END;
$$;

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
REVOKE ALL ON FUNCTION public.notify_task_assignee(bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notify_task_assignee(bigint,bigint,bigint,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.task_checklist_normalize(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.task_checklist_normalize(jsonb) TO setjoin_app, setjoin_worker;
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
REVOKE ALL ON FUNCTION public.task_list_role(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.task_list_role(bigint,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notify_task_state(bigint,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notify_task_state(bigint,text,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notify_task_list_state(bigint,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notify_task_list_state(bigint,text,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.app_notify(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.app_notify(text,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notify_state_change(bigint,bigint,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notify_state_change(bigint,bigint,bigint,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.bump_email_state(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.bump_email_state(bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.bump_tag_mailbox_state(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.bump_tag_mailbox_state(bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.append_change(bigint,text,bigint,bigint,text,bigint,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.append_change(bigint,text,bigint,bigint,text,bigint,text,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.append_email_change(bigint,bigint,bigint,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.append_email_change(bigint,bigint,bigint,text,bigint,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.entity_state(bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.entity_state(bigint,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.bump_entity_state(bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.bump_entity_state(bigint,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.journal_op(bigint,text,bigint,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.journal_op(bigint,text,bigint,text,bigint,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.journal_task_change() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.journal_task_change() TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.check_user_app_entitlement(bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.check_user_app_entitlement(bigint,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.is_guest_account(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_guest_account(bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.resolve_identity(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_identity(text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.identity_address_claims(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.identity_address_claims(text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.identity_address_claim_count(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.identity_address_claim_count(text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.search_scheduled_action_doc_id(uuid) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.search_scheduled_action_doc_id(uuid) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.search_index_outbox_trg_fn() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.search_index_outbox_trg_fn() TO setjoin_worker;
REVOKE ALL ON FUNCTION public.search_chat_revision_doc_id(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.search_chat_revision_doc_id(bigint) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.search_purge_evict_trg_fn() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.search_purge_evict_trg_fn() TO setjoin_worker;
REVOKE ALL ON FUNCTION public.trg_mailbox_primary_enforce() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.trg_mailbox_primary_enforce() TO setjoin_app, setjoin_worker;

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

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

DO $postcondition$
BEGIN
    IF current_user <> session_user
       OR pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE')
       OR pg_catalog.to_regprocedure('public.a08_scrub_flag_titles()') IS NOT NULL THEN
        RAISE EXCEPTION 'V020 temporary worker privileges or scrub routine still present';
    END IF;

    IF pg_catalog.to_regprocedure('public.reminders_get(bigint,int4)') IS NOT NULL
       OR pg_catalog.to_regprocedure('public.reminder_dismiss(bigint,bigint)') IS NOT NULL
       OR pg_catalog.to_regprocedure('public.reminder_dismiss_all(bigint)') IS NOT NULL
       OR pg_catalog.to_regprocedure('public.reminder_snooze(bigint,bigint,timestamptz)') IS NOT NULL
       OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_index
           WHERE indexrelid = pg_catalog.to_regclass('public.tasks_mailbox_source_dedup_uidx')
             AND indrelid = 'public.tasks'::regclass AND indisunique AND indisvalid AND indpred IS NOT NULL
       ) OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_index
           WHERE indexrelid = pg_catalog.to_regclass('public.scheduled_actions_dedup_idx')
             AND indrelid = 'public.scheduled_actions'::regclass AND indisunique AND indisvalid AND indpred IS NOT NULL
       ) THEN
        RAISE EXCEPTION 'V020 legacy reminder overloads or missing deduplication indexes';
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
            ('public.notify_task_assignee(bigint,bigint,bigint,text)'::regprocedure, true, false),
            ('public.task_checklist_normalize(jsonb)'::regprocedure, true, false),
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
            ('public.mail_work_outbox_dispatch_internal(bigint)'::regprocedure, false, true),
            ('public.task_list_role(bigint,bigint)'::regprocedure, true, false),
            ('public.notify_task_state(bigint,text,bigint)'::regprocedure, true, false),
            ('public.notify_task_list_state(bigint,text,bigint)'::regprocedure, true, false),
            ('public.app_notify(text,text)'::regprocedure, true, false),
            ('public.notify_state_change(bigint,bigint,bigint,text)'::regprocedure, true, false),
            ('public.bump_email_state(bigint)'::regprocedure, true, false),
            ('public.bump_tag_mailbox_state(bigint)'::regprocedure, true, false),
            ('public.append_change(bigint,text,bigint,bigint,text,bigint,text,bigint)'::regprocedure, true, false),
            ('public.append_email_change(bigint,bigint,bigint,text,bigint,bigint)'::regprocedure, true, false),
            ('public.entity_state(bigint,text)'::regprocedure, true, false),
            ('public.bump_entity_state(bigint,text)'::regprocedure, true, false),
            ('public.journal_op(bigint,text,bigint,text,bigint,text)'::regprocedure, true, false),
            ('public.journal_task_change()'::regprocedure, true, false),
            ('public.check_user_app_entitlement(bigint,text)'::regprocedure, true, true),
            ('public.is_guest_account(bigint)'::regprocedure, true, true),
            ('public.resolve_identity(text)'::regprocedure, true, true),
            ('public.identity_address_claims(text)'::regprocedure, true, false),
            ('public.identity_address_claim_count(text)'::regprocedure, true, false),
            ('public.search_scheduled_action_doc_id(uuid)'::regprocedure, false, false),
            ('public.search_index_outbox_trg_fn()'::regprocedure, false, true),
            ('public.search_chat_revision_doc_id(bigint)'::regprocedure, false, false),
            ('public.search_purge_evict_trg_fn()'::regprocedure, false, true),
            ('public.trg_mailbox_primary_enforce()'::regprocedure, true, false)
        ) AS expected(id, app_execute, is_definer)
        LEFT JOIN pg_catalog.pg_proc p ON p.oid = expected.id
        WHERE p.oid IS NULL
           OR p.prosecdef IS DISTINCT FROM expected.is_definer
           OR (expected.is_definer AND p.proowner <> 'setjoin_worker'::regrole)
           OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public']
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

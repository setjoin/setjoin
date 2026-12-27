-- reminders_get.sql: Reminder/get read path. Returns the active reminders for the
-- owner (R1): fired, not dismissed, and not currently snoozed into the future.
-- Active := fired_at IS NOT NULL AND dismissed_at IS NULL
--           AND (snoozed_until IS NULL OR snoozed_until <= now()).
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

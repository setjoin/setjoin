-- Worker scan. Absolute VALARMs, open tasks and live follow-up reminders
-- share one ledger check and a timezone-independent queue key.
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

REVOKE ALL ON FUNCTION public.scan_due_reminders() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.scan_due_reminders() TO setjoin_worker;

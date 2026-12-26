-- Cancellation cannot remove a processing action. Lock mailbox, source,
-- then ledger on both initial delivery and wakeup.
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

REVOKE ALL ON FUNCTION public.scheduled_action_remind(public.scheduled_actions) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.scheduled_action_remind(public.scheduled_actions) TO setjoin_worker;

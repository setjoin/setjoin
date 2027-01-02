-- Canonical webcal subscription lifecycle reducers (#205; folded from
-- rust_calendar_subscribe / rust_calendar_unsubscribe).
-- Ownership comes from auth context (p_mailbox_id / p_user_id), never request fields.

-- Creates the mirrored calendar and its calendar_subscriptions row in one
-- transaction with last_fetch_at = now() so the periodic sync tick does not
-- claim it before the caller's immediate first fetch.
CREATE OR REPLACE FUNCTION calendar_subscription_create(
    p_mailbox_id BIGINT,
    p_user_id    BIGINT,
    p_name       TEXT,
    p_url        TEXT
) RETURNS TABLE (sub_id BIGINT, calendar_id BIGINT) LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    v_calendar BIGINT;
    v_sub      BIGINT;
BEGIN
    PERFORM 1 FROM users WHERE id = p_user_id FOR KEY SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account not found'
            USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
    END IF;
    PERFORM 1 FROM mailboxes
     WHERE id = p_mailbox_id AND user_id = p_user_id FOR KEY SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account not found'
            USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
    END IF;
    INSERT INTO calendars (mailbox_id, name, color)
        VALUES (p_mailbox_id, p_name, '#6366f1') RETURNING id INTO v_calendar;
    INSERT INTO calendar_subscriptions (user_id, calendar_id, url, last_fetch_at, last_status)
        VALUES (p_user_id, v_calendar, p_url, now(), 'pending') RETURNING id INTO v_sub;
    RETURN QUERY SELECT v_sub, v_calendar;
END;
$$;

-- Locks mailbox -> calendar in canonical lock order before deleting the owned
-- subscription calendar (cascading through calendar_subscriptions and events).
-- Ownership (s.user_id = p_user_id) is re-checked in the DELETE statement (R3).
CREATE OR REPLACE FUNCTION calendar_subscription_delete(
    p_mailbox_id      BIGINT,
    p_user_id         BIGINT,
    p_subscription_id BIGINT
) RETURNS BIGINT LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    v_cal_id      BIGINT;
    v_cal_mailbox BIGINT;
    v_rows        BIGINT := 0;
BEGIN
    IF COALESCE(p_mailbox_id, -1) < 0 THEN
        RETURN 0;
    END IF;
    SELECT c.id, c.mailbox_id INTO v_cal_id, v_cal_mailbox
      FROM calendar_subscriptions s
      JOIN calendars c ON c.id = s.calendar_id
      JOIN mailboxes m ON m.id = c.mailbox_id AND m.user_id = s.user_id
     WHERE s.id = p_subscription_id AND s.user_id = p_user_id
       AND (p_mailbox_id = 0 OR c.mailbox_id = p_mailbox_id);
    IF v_cal_id IS NULL THEN
        RETURN 0;
    END IF;
    -- The user-scoped HTTP delete supplies 0. Resolve its mailbox from the
    -- verified owner pair, and recheck both after waiting on any lock.
    PERFORM 1 FROM mailboxes
     WHERE id = v_cal_mailbox AND user_id = p_user_id ORDER BY id FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN 0;
    END IF;
    PERFORM 1 FROM calendars WHERE id = v_cal_id AND mailbox_id = v_cal_mailbox FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 0;
    END IF;
    DELETE FROM calendars c
     USING calendar_subscriptions s, mailboxes m
     WHERE c.id = v_cal_id
       AND c.mailbox_id = v_cal_mailbox
       AND m.id = c.mailbox_id AND m.user_id = p_user_id
       AND s.calendar_id = c.id
       AND s.id = p_subscription_id
       AND s.user_id = p_user_id;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows;
END;
$$;

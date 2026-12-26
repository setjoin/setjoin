-- One result per requested calendar, including a closed unknown for denied or missing targets.
CREATE OR REPLACE FUNCTION calendar_free_busy_multi(
    p_mailbox_id BIGINT,
    p_cal_ids    BIGINT[],
    p_start      TIMESTAMPTZ,
    p_end        TIMESTAMPTZ
) RETURNS JSONB AS $$
DECLARE
    v_result     JSONB := '[]'::JSONB;
    v_cal_id     BIGINT;
    v_intervals  JSONB;
    v_cal        RECORD;
    v_gate       BOOLEAN;
    v_viewer_uid BIGINT;
BEGIN
    IF NOT public.rls_caller_is_privileged() THEN
        IF NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
            RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
        END IF;
    END IF;

    v_gate := coalesce((SELECT enabled FROM feature_toggles WHERE key = 'sharing.defaults'), false);
    SELECT user_id INTO v_viewer_uid FROM account_scope(p_mailbox_id);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
    END IF;
    FOREACH v_cal_id IN ARRAY p_cal_ids LOOP
        SELECT c.mailbox_id, c.resource_type, coalesce(u.email, m.email, c.name || '@resources') AS email
          INTO v_cal FROM calendars c
          JOIN mailboxes m ON m.id = c.mailbox_id
          LEFT JOIN users u ON u.id = m.user_id
         WHERE c.id = v_cal_id;
        v_intervals := NULL;
        IF calendar_availability_visible(v_viewer_uid, v_cal.mailbox_id, v_cal_id, v_gate) THEN
            BEGIN
                v_intervals := calendar_busy_intervals(v_cal.mailbox_id, v_cal_id, p_start, p_end);
            EXCEPTION WHEN data_exception THEN
                v_intervals := NULL;
            END;
        END IF;
        IF v_intervals IS NULL THEN
            v_result := v_result || jsonb_build_object('state', 'unknown', 'intervals', NULL);
        ELSE
            v_result := v_result || jsonb_build_object(
                'entity_id', v_cal_id::text, 'email', v_cal.email, 'state', 'known',
                'type', CASE WHEN v_cal.resource_type IN ('room','equipment')
                             THEN v_cal.resource_type ELSE 'user' END,
                'intervals', v_intervals);
        END IF;
    END LOOP;

    RETURN v_result;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public;

SELECT public.apply_worker_ownership('public.calendar_free_busy_multi(bigint,bigint[],timestamptz,timestamptz)'::regprocedure);

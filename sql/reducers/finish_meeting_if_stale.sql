-- The worker observed this live room before polling the SFU. A successful,
-- complete room list is only evidence of absence for that exact binding.
CREATE OR REPLACE FUNCTION public.finish_meeting_if_stale(
    p_meeting_id bigint, p_room_name uuid, p_stale_window_secs integer
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
    v_cutoff timestamptz;
BEGIN
    IF p_stale_window_secs IS NULL OR p_stale_window_secs < 600 THEN
        RETURN false;
    END IF;
    PERFORM public.meeting_activity_lock(p_meeting_id);
    v_cutoff := statement_timestamp() - make_interval(secs => p_stale_window_secs);
    PERFORM 1 FROM meetings
     WHERE id = p_meeting_id AND room_name = p_room_name AND state = 'live'
       AND created_at < v_cutoff
       FOR UPDATE;
    IF NOT FOUND OR EXISTS (
        SELECT 1 FROM meeting_participants
         WHERE meeting_id = p_meeting_id
           AND (left_at IS NULL OR joined_at >= v_cutoff OR left_at >= v_cutoff)
    ) THEN
        RETURN false;
    END IF;

    -- A device can heartbeat after its participant disconnects. Lock every
    -- live lease before deciding whether any renewed deadline still protects it.
    PERFORM 1 FROM meeting_local_capture_leases
     WHERE meeting_id = p_meeting_id AND lease_state = 'live' ORDER BY id FOR UPDATE;
    IF EXISTS (
        SELECT 1 FROM meeting_local_capture_leases
         WHERE meeting_id = p_meeting_id AND lease_state = 'live'
           AND expires_at > statement_timestamp()
    ) THEN
        RETURN false;
    END IF;

    RETURN public.meeting_end_transition(p_meeting_id, NULL, statement_timestamp()) IS NOT NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.finish_meeting_if_stale(bigint,uuid,integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.finish_meeting_if_stale(bigint,uuid,integer) TO setjoin_worker;

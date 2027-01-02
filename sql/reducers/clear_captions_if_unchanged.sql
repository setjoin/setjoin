-- Compare the original nullable JSON string, not a rounded epoch or a
-- timestamp reformatted in the worker's time zone. Legacy ON rows have no
-- generation stamp. A restart writes one and defeats the stale NULL token.
CREATE OR REPLACE FUNCTION public.clear_captions_if_unchanged(
    p_meeting_id bigint, p_room_name uuid, p_captions_since text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
    v_since timestamptz;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    IF p_captions_since IS NOT NULL THEN
        IF NOT pg_input_is_valid(p_captions_since, 'timestamptz') THEN
            RETURN false;
        END IF;
        v_since := p_captions_since::timestamptz;
        IF NOT isfinite(v_since) OR v_since >= statement_timestamp() - interval '60 seconds' THEN
            RETURN false;
        END IF;
    END IF;
    UPDATE meetings
       SET settings = jsonb_set(settings, '{captionsOn}', 'false')
     WHERE id = p_meeting_id AND room_name = p_room_name
       AND settings->'captionsOn' = 'true'::jsonb
       AND settings->>'captionsSince' IS NOT DISTINCT FROM p_captions_since;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM notify_meet_state(p_meeting_id, 'captions_state',
        jsonb_build_object('on', false, 'botIdentity', 'cc:' || p_meeting_id));
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION public.clear_captions_if_unchanged(bigint,uuid,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.clear_captions_if_unchanged(bigint,uuid,text) TO setjoin_worker;

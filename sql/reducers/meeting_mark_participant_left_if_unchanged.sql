-- A lost leave needs two confirmed observations of the same participant
-- version. Even a rejoin which only clears left_at rewrites the tuple.
CREATE OR REPLACE FUNCTION public.meeting_mark_participant_left_if_unchanged(
    p_meeting_id bigint, p_identity text, p_observed_version text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    UPDATE meeting_participants p
       SET left_at = statement_timestamp()
     WHERE p.meeting_id = p_meeting_id AND p.identity = p_identity
       AND p.role = 'member' AND p.left_at IS NULL AND p.banned_at IS NULL
       AND p.xmin::text = p_observed_version
       AND EXISTS (SELECT 1 FROM meetings m WHERE m.id = p.meeting_id AND m.state = 'live');
    RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION public.meeting_mark_participant_left_if_unchanged(bigint,text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.meeting_mark_participant_left_if_unchanged(bigint,text,text) TO setjoin_worker;

-- The meetings UPDATE policy hides rows from ordinary joiners. Serialize
-- activity without granting them a write lock or a privileged meeting read.
-- Acquire any custodian/channel and guest lifecycle locks first, then this
-- transaction lock, then the meeting, request, participant and lease rows.
-- Re-read decision inputs after acquisition. A bounded sweeper may skip
-- contended meetings instead of waiting while it owns other meeting locks.
CREATE OR REPLACE FUNCTION public.meeting_activity_lock(
    p_meeting_id bigint, p_skip_locked boolean DEFAULT false
) RETURNS boolean
LANGUAGE plpgsql VOLATILE STRICT SET search_path = pg_catalog, public AS $$
DECLARE
    v_key bigint := hashtextextended('meeting-activity:' || p_meeting_id::text, 0);
BEGIN
    IF p_skip_locked THEN
        RETURN pg_try_advisory_xact_lock(v_key);
    END IF;
    PERFORM pg_advisory_xact_lock(v_key);
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION public.meeting_activity_lock(bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.meeting_activity_lock(bigint,boolean) TO setjoin_app, setjoin_worker;

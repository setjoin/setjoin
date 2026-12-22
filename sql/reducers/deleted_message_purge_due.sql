-- A retention day is 86,400 elapsed seconds, regardless of month length or DST.
-- Compare exact epochs so even the largest int4 window cannot overflow a timestamp.
CREATE OR REPLACE FUNCTION public.deleted_message_purge_due(
    p_deleted_at timestamptz, p_as_of timestamptz, p_days integer
) RETURNS boolean
LANGUAGE sql STABLE PARALLEL SAFE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE WHEN p_days > 0 AND isfinite(p_deleted_at) AND isfinite(p_as_of)
        THEN extract(epoch FROM p_as_of) - extract(epoch FROM p_deleted_at) >= p_days::bigint * 86400
        ELSE false
    END
$$;

REVOKE ALL ON FUNCTION public.deleted_message_purge_due(timestamptz,timestamptz,integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.deleted_message_purge_due(timestamptz,timestamptz,integer) TO setjoin_worker;

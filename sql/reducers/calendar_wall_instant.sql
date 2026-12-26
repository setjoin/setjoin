-- RFC 5545 section 3.3.5. PostgreSQL already applies the pre-gap offset.
-- On a fold, try the previous day's offset and keep the earlier instant
-- only when it round-trips to the requested wall time (including half-hour folds).
CREATE OR REPLACE FUNCTION public.calendar_wall_instant(p_wall timestamp, p_zone text)
RETURNS timestamptz LANGUAGE sql STABLE STRICT SET search_path = pg_catalog, public AS $$
  SELECT CASE WHEN earlier < standard AND earlier AT TIME ZONE p_zone = p_wall
              THEN earlier ELSE standard END
    FROM (SELECT p_wall AT TIME ZONE p_zone AS standard,
                 ((p_wall - interval '1 day') AT TIME ZONE p_zone) + interval '24 hours' AS earlier) t;
$$;

REVOKE ALL ON FUNCTION public.calendar_wall_instant(timestamp,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_wall_instant(timestamp,text) TO setjoin_app, setjoin_worker;

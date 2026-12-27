-- UTC and floating legacy values need no catalog scan.
CREATE OR REPLACE FUNCTION public.calendar_valid_timezone(p_zone text)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
  SELECT CASE WHEN p_zone IS NULL OR p_zone IN ('', 'UTC') THEN true
              WHEN p_zone ~ '^(posix/|right/|localtime$|Factory$)' THEN false
              ELSE EXISTS (SELECT 1 FROM pg_catalog.pg_timezone_names z WHERE z.name = p_zone)
         END;
$$;

REVOKE ALL ON FUNCTION public.calendar_valid_timezone(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_valid_timezone(text) TO setjoin_app, setjoin_worker;

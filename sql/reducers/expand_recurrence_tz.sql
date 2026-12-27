-- Use the UTC date engine on wall-clock coordinates, then recover instants.
-- COUNT applies after positioning and before EXDATE. Explicit dates are instants.
CREATE OR REPLACE FUNCTION public.expand_recurrence_tz(
  p_start_at timestamptz, p_end_at timestamptz, p_rrule text,
  p_range_start timestamptz, p_range_end timestamptz, p_timezone text,
  p_rdate timestamptz[] DEFAULT NULL, p_exdate timestamptz[] DEFAULT NULL
) RETURNS TABLE(occ_start timestamptz, occ_end timestamptz)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public SET timezone = 'UTC' AS $$
DECLARE
  -- NULL means a legacy floating event. Never replace an invalid named zone.
  v_zone text := coalesce(nullif(p_timezone, ''), 'UTC');
  v_length interval := p_end_at - p_start_at;
  v_rule text := regexp_replace(upper(nullif(btrim(p_rrule), '')), '^RRULE:', '');
  v_unit text;
  v_positions integer[];
  v_count integer;
  v_until_text text;
  v_until timestamptz;
  v_shift interval := interval '0';
  v_anchor timestamp;
  v_through timestamp;
  v_days integer;
  v_starts timestamptz[] := ARRAY[p_start_at];
BEGIN
  IF NOT public.calendar_valid_timezone(v_zone) THEN
    RAISE EXCEPTION 'Invalid calendar time zone' USING ERRCODE = '22023';
  END IF;
  IF v_rule IS NOT NULL THEN
    SELECT string_agg(btrim(part), ';') INTO v_rule FROM unnest(string_to_array(v_rule, ';')) AS parts(part);
    v_unit := CASE substring(v_rule FROM 'FREQ=([^;]+)')
      WHEN 'YEARLY' THEN 'year' WHEN 'MONTHLY' THEN 'month'
      WHEN 'WEEKLY' THEN 'week' WHEN 'DAILY' THEN 'day' END;
    IF v_unit IS NULL THEN
      RAISE EXCEPTION 'Unsupported recurrence frequency' USING ERRCODE = '22023';
    END IF;
    v_positions := string_to_array(substring(v_rule FROM 'BYSETPOS=([^;]+)'), ',')::integer[];
    v_count := substring(v_rule FROM 'COUNT=([^;]+)')::integer;
    v_until_text := substring(v_rule FROM 'UNTIL=([^;]+)');
    IF right(v_until_text, 1) = 'Z' THEN
      v_until := v_until_text::timestamptz;
    ELSE
      v_until := public.calendar_wall_instant(v_until_text::timestamp, v_zone);
    END IF;
    v_anchor := p_start_at AT TIME ZONE v_zone;
    v_through := least(p_range_end, v_until + interval '1 microsecond') AT TIME ZONE v_zone;
    v_starts := '{}';
    IF p_start_at < p_range_end THEN
      -- Finish the local day even when the right edge falls in a DST fold.
      IF v_positions IS NOT NULL THEN
        IF v_unit = 'week' THEN
          v_shift := make_interval(days => public.day_of_week_num(
            coalesce(substring(v_rule FROM 'WKST=([^;]+)'), 'MO')) - 1);
        END IF;
        v_anchor := date_trunc(v_unit, v_anchor - v_shift) + v_shift
                    + (v_anchor - date_trunc('day', v_anchor));
        v_through := date_trunc(v_unit, v_through - interval '1 microsecond' - v_shift)
                     + v_shift + ('1 ' || v_unit)::interval;
      ELSE
        v_through := date_trunc('day', v_through - interval '1 microsecond') + interval '1 day';
      END IF;
      v_days := (v_through - interval '1 microsecond')::date - v_anchor::date + 1;
      IF v_days > 36600 OR extract(year FROM v_anchor) < 1 THEN
        RAISE EXCEPTION 'Recurrence exceeds projection bound' USING ERRCODE = '22023';
      END IF;

      SELECT string_agg(part, ';') INTO v_rule
        FROM unnest(string_to_array(v_rule, ';')) AS parts(part)
       WHERE split_part(part, '=', 1) NOT IN ('BYSETPOS','COUNT','UNTIL');
      WITH candidates AS (
        SELECT r.occ_start AT TIME ZONE 'UTC' AS wall
          FROM public.expand_recurrence(v_anchor, v_anchor + v_length, v_rule,
               v_anchor, v_through, NULL, NULL, v_days + 1) AS r
      ), numbered AS (
        SELECT wall, row_number() OVER (period ORDER BY wall) AS forward_pos,
               row_number() OVER (period ORDER BY wall DESC) AS reverse_pos
          FROM candidates
          WINDOW period AS (PARTITION BY date_trunc(v_unit, wall - v_shift))
      ), instants AS (
        SELECT CASE WHEN wall = p_start_at AT TIME ZONE v_zone THEN p_start_at
                    ELSE public.calendar_wall_instant(wall, v_zone) END AS t
          FROM numbered
         WHERE v_positions IS NULL OR forward_pos = ANY(v_positions) OR -reverse_pos = ANY(v_positions)
      ), picked AS (
        SELECT t FROM instants
         WHERE t >= p_start_at AND t < p_range_end AND (v_until IS NULL OR t <= v_until)
         ORDER BY t LIMIT v_count
      )
      SELECT array_agg(t) INTO v_starts FROM picked WHERE t + v_length > p_range_start;
    END IF;
  END IF;
  RETURN QUERY
    SELECT t, t + v_length FROM (
      SELECT unnest(v_starts || p_rdate) AS t
      EXCEPT SELECT unnest(p_exdate)
    ) AS starts
    WHERE t < p_range_end AND t + v_length > p_range_start ORDER BY t;
END;
$$;

REVOKE ALL ON FUNCTION public.expand_recurrence_tz(timestamptz,timestamptz,text,timestamptz,timestamptz,text,timestamptz[],timestamptz[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.expand_recurrence_tz(timestamptz,timestamptz,text,timestamptz,timestamptz,text,timestamptz[],timestamptz[]) TO setjoin_app, setjoin_worker;

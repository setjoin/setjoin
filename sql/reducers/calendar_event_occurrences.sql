-- Called under the reader's existing calendar scope. A moved instance
-- contributes at its actual start even if its old slot is outside the window.
CREATE OR REPLACE FUNCTION public.calendar_event_occurrences(
  p_calendar_id bigint, p_start timestamptz, p_end timestamptz
) RETURNS TABLE(event_id bigint, occ_start timestamptz, occ_end timestamptz)
LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
  SELECT ce.id, o.occ_start, o.occ_end
    FROM public.calendar_events ce
    CROSS JOIN LATERAL public.expand_recurrence_tz(
      ce.start_at, ce.end_at, ce.rrule, p_start, p_end, ce.timezone, ce.rdate, ce.exdate
    ) o
   WHERE ce.calendar_id = p_calendar_id AND ce.status <> 'cancelled'
     AND ce.component_type = 'VEVENT'
     AND (ce.start_at < p_end OR ce.rdate IS NOT NULL)
     AND (ce.end_at > p_start OR ce.rrule IS NOT NULL OR ce.rdate IS NOT NULL)
     AND (ce.recurrence_override IS NOT NULL OR NOT EXISTS (
       SELECT 1 FROM public.calendar_events exc
        WHERE exc.calendar_id = ce.calendar_id
          AND coalesce(exc.parent_event_uid, exc.uid) = ce.uid
          AND exc.recurrence_override = o.occ_start
     ));
$$;

REVOKE ALL ON FUNCTION public.calendar_event_occurrences(bigint,timestamptz,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_event_occurrences(bigint,timestamptz,timestamptz) TO setjoin_app, setjoin_worker;

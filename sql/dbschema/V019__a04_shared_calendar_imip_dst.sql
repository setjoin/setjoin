-- V019 / #975. Direct migration runner owns the transaction.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V019 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
       OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
        RAISE EXCEPTION 'V019 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V019 requires the owned standard V018 prefix';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                   AND NOT (rolsuper OR rolbypassrls OR rolcreaterole))
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                      AND rolbypassrls AND NOT rolsuper)
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER')
       OR pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE') THEN
        RAISE EXCEPTION 'V019 isolated runtime roles required';
    END IF;
    IF current_user <> 'setjoin_owner' THEN
        IF (SELECT count(*) FROM pg_catalog.pg_class
            WHERE oid IN ('public.users'::regclass, 'public.mailboxes'::regclass)
              AND relkind IN ('r', 'p') AND relowner = v_owner) <> 2 THEN
            RAISE EXCEPTION 'V019 fresh owned catalog required';
        END IF;
        IF pg_catalog.row_security_active('public.users'::regclass)
           OR pg_catalog.row_security_active('public.mailboxes'::regclass) THEN
            RAISE EXCEPTION 'V019 unrestricted bootstrap visibility required';
        END IF;
        IF EXISTS (SELECT 1 FROM public.users) OR EXISTS (SELECT 1 FROM public.mailboxes) THEN
            RAISE EXCEPTION 'V019 empty bootstrap required';
        END IF;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                        WHERE oid = v_owner AND rolcanlogin
                          AND NOT (rolsuper OR rolbypassrls OR rolcreatedb))
           OR NOT pg_catalog.pg_has_role(v_owner, 'setjoin_worker', 'MEMBER') THEN
            RAISE EXCEPTION 'V019 isolated migration owner required';
        END IF;
    END IF;
END;
$preflight$;

-- Required only for ownership transfers in this transaction.
GRANT CREATE ON SCHEMA public TO setjoin_worker;
SET LOCAL search_path = public, pg_temp;

-- sql/reducers/calendar_valid_timezone.sql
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

-- sql/reducers/calendar_wall_instant.sql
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

-- sql/reducers/expand_recurrence_tz.sql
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

-- sql/reducers/calendar_event_occurrences.sql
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

-- sql/reducers/calendar_effective_acl.sql
-- calendar_effective_acl.sql — the headline (viewer, owner) visibility
-- resolver (spec 2026-06-27-sharing-delegation-design.md §5).
--
--   1. EXPLICIT GRANT — a calendar_acls row for (O's primary calendar, V)
--      returns that level (D5: explicit always wins; D6: the default unit is
--      the owner's PRIMARY calendar — secondary-calendar grants keep their
--      per-calendar meaning in the shared-read reducers, they do not decide
--      this per-owner answer).
--   2. sharing.defaults toggle OFF → 'none' (D11: the ladder is skipped
--      entirely; explicit-only = today's behavior, byte-identical).
--   3. DEFAULTS LADDER — sharing_default_resolve (most-specific-wins across
--      tiers, most-permissive within a tier, D4); fail-closed 'none' (D10).
--
-- viewer = owner short-circuits to 'admin' (owners reach their own calendars
-- through the owned path; this keeps the resolver total and safe).
CREATE OR REPLACE FUNCTION calendar_effective_acl(
  p_viewer_user_id BIGINT,
  p_owner_user_id  BIGINT
) RETURNS TEXT AS $$
DECLARE
  v_primary_cal BIGINT;
  v_level       TEXT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_viewer_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
       AND NOT EXISTS (
         SELECT 1 FROM public.mailboxes m
          WHERE m.user_id = p_viewer_user_id
            AND public.rls_mailbox_in_scope(m.id)
       ) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_viewer_user_id = p_owner_user_id THEN
    RETURN 'admin';
  END IF;

  -- O's primary calendar: the default calendar on O's primary mailbox
  -- (calendars_default_idx guarantees at most one is_default per mailbox;
  -- fall back to the lowest id if none is flagged).
  SELECT c.id INTO v_primary_cal
    FROM public.calendars c
    JOIN public.mailboxes m ON m.id = c.mailbox_id
   WHERE m.user_id = p_owner_user_id AND m.is_primary
   ORDER BY c.is_default DESC, c.id
   LIMIT 1;

  IF v_primary_cal IS NOT NULL THEN
    SELECT permission INTO v_level FROM public.calendar_acls
     WHERE calendar_id = v_primary_cal AND user_id = p_viewer_user_id;
    IF v_level IS NOT NULL THEN
      RETURN v_level;
    END IF;
  END IF;

  -- D11: toggle OFF ⇒ explicit-only (the ladder never runs).
  IF NOT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'sharing.defaults'), FALSE) THEN
    RETURN 'none';
  END IF;

  RETURN sharing_default_resolve(p_viewer_user_id, p_owner_user_id, 'calendar');
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

SELECT public.apply_worker_ownership('public.calendar_effective_acl(bigint,bigint)'::regprocedure);

-- sql/reducers/calendar_availability_caller.sql
-- Both free/busy entry points bind the caller before inspecting any target.
CREATE OR REPLACE FUNCTION public.calendar_availability_caller(p_mailbox_id bigint)
RETURNS bigint LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_viewer bigint;
BEGIN
  IF NOT public.rls_caller_is_privileged() AND public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  SELECT u.id INTO v_viewer FROM public.account_scope(p_mailbox_id) a
    JOIN public.mailboxes m ON m.id = a.mailbox_id AND m.user_id = a.user_id
    JOIN public.users u ON u.id = a.user_id
   WHERE m.id = p_mailbox_id AND m.type = 'personal' AND m.is_primary AND m.enabled AND u.enabled
     AND NOT public.is_guest_account(u.id)
     AND public.mailbox_lifecycle_access_allowed(m.id)
     AND public.check_user_app_entitlement(u.id, 'calendar');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
  END IF;
  IF NOT public.rls_caller_is_privileged()
     AND v_viewer IS DISTINCT FROM nullif(current_setting('app.current_user_id',true), '')::bigint THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  RETURN v_viewer;
END;
$$;

REVOKE ALL ON FUNCTION public.calendar_availability_caller(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.calendar_availability_caller(bigint) TO setjoin_worker;

-- sql/reducers/calendar_availability_visible.sql
-- Invoker helper for the two scoped worker readers. An absent owner is
-- admissible only for an actual room or equipment calendar.
CREATE OR REPLACE FUNCTION public.calendar_availability_visible(
  p_viewer_id bigint, p_target_mailbox_id bigint, p_calendar_id bigint, p_gate boolean
) RETURNS boolean LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1 FROM public.mailboxes m
    LEFT JOIN public.users u ON u.id = m.user_id
    WHERE m.id = p_target_mailbox_id AND m.enabled
      AND public.mailbox_lifecycle_access_allowed(m.id)
      AND (EXISTS (
        SELECT 1 FROM public.calendars c
         WHERE c.mailbox_id = m.id AND c.resource_type IN ('room','equipment')
           AND (c.id = p_calendar_id OR (p_calendar_id IS NULL AND m.user_id IS NULL))
      ) OR (
        u.enabled AND m.type = 'personal' AND m.is_primary AND (p_viewer_id = u.id OR NOT m.hidden_from_gal)
        AND EXISTS (SELECT 1 FROM public.calendars c WHERE c.mailbox_id = m.id
                     AND c.resource_type = 'personal' AND (p_calendar_id IS NULL OR c.id = p_calendar_id))
        AND NOT public.is_guest_account(u.id)
        AND public.check_user_app_entitlement(u.id, 'calendar')
        AND (p_viewer_id = u.id OR CASE
          -- Defaults and the primary grant do not authorize a named secondary.
          WHEN p_calendar_id IS NULL OR p_calendar_id = (
            SELECT c.id FROM public.calendars c WHERE c.mailbox_id = m.id
             ORDER BY c.is_default DESC, c.id LIMIT 1)
          THEN NOT p_gate OR public.calendar_effective_acl(p_viewer_id, u.id) IN ('freebusy','read','write','admin')
          ELSE EXISTS (SELECT 1 FROM public.calendar_acls a
                        WHERE a.calendar_id = p_calendar_id AND a.user_id = p_viewer_id
                          AND a.permission IN ('freebusy','read','write','admin'))
        END)
      ))
  );
END;
$$;

REVOKE ALL ON FUNCTION public.calendar_availability_visible(bigint,bigint,bigint,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.calendar_availability_visible(bigint,bigint,bigint,boolean) TO setjoin_worker;

-- sql/reducers/calendar_query_availability.sql
-- Personal scheduling. The organizer is the authenticated primary mailbox.
-- Extra positions are directory user IDs, never mailbox or calendar IDs.
-- A NULL position or incomplete projection is unknown, never evidence of free time.
CREATE OR REPLACE FUNCTION public.calendar_query_availability(
  p_mailbox_id       bigint,
  p_actor_user_id    bigint,
  p_person_ids       bigint[],
  p_windows          jsonb,
  p_duration_minutes integer,
  p_time_zone        text
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
SET timezone = 'UTC' AS $$
DECLARE
  v_wire_format CONSTANT text :=
    '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:00([.]0{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$';
  v_raw          jsonb;
  v_key          text;
  v_text         text;
  v_offset       text;
  v_instant      timestamptz;
  v_start        timestamptz;
  v_page_start   timestamptz;
  v_page_end     timestamptz;
  v_windows      tstzrange[] := '{}';
  v_requested    tstzmultirange;
  v_duration     interval;
  v_check_acl    boolean;
  v_mailboxes    bigint[];
  v_target       bigint;
  v_known        boolean;
  v_zones        text[];
  v_event        record;
  v_busy         tstzmultirange;
  v_spans        tstzrange[];
  v_coverage     tstzmultirange[] := '{}';
  v_joint_busy   tstzmultirange := '{}';
  v_complete     boolean := true;
  v_window       tstzrange;
  v_people       jsonb;
  v_checked      jsonb := '[]';
  v_slots        jsonb := '[]';
  v_candidates   jsonb;
BEGIN
  -- Both settings come from the mailbox read transaction. A delegated mail
  -- grant, a secondary mailbox or only one matching setting is insufficient.
  IF p_mailbox_id IS NULL OR p_mailbox_id <= 0
     OR p_actor_user_id IS NULL OR p_actor_user_id <= 0
     OR current_setting('app.current_mailbox_id', true) IS DISTINCT FROM p_mailbox_id::text
     OR current_setting('app.current_user_id', true) IS DISTINCT FROM p_actor_user_id::text THEN
    RAISE EXCEPTION 'Calendar access denied' USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;
  IF NOT EXISTS (
    SELECT 1
      FROM public.account_scope(p_mailbox_id) AS a
      JOIN public.mailboxes AS m ON m.id = a.mailbox_id AND m.user_id = a.user_id
      JOIN public.users AS u ON u.id = a.user_id
     WHERE a.mailbox_id = p_mailbox_id AND a.user_id = p_actor_user_id
       AND public.rls_mailbox_in_scope(p_mailbox_id)
       AND m.type = 'personal' AND m.is_primary AND m.enabled AND u.enabled
       AND NOT public.is_guest_account(p_actor_user_id)
       AND public.mailbox_lifecycle_access_allowed(p_mailbox_id)
       AND public.check_user_app_entitlement(p_actor_user_id, 'calendar')
  ) THEN
    RAISE EXCEPTION 'Calendar access denied' USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;

  IF p_person_ids IS NULL OR cardinality(p_person_ids) > 32 OR array_ndims(p_person_ids) > 1
     OR p_duration_minutes IS NULL OR p_duration_minutes NOT IN (15, 30, 45, 60, 90)
     OR jsonb_typeof(p_windows) IS DISTINCT FROM 'array'
     OR p_time_zone IS NULL OR length(p_time_zone) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'Invalid availability request' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;
  SELECT array_agg(z.name) INTO v_zones FROM pg_catalog.pg_timezone_names AS z
   WHERE z.name !~ '^(posix/|right/|localtime$|Factory$)';
  IF jsonb_array_length(p_windows) NOT BETWEEN 1 AND 7
     OR EXISTS (
       SELECT 1 FROM unnest(p_person_ids) AS p(id) WHERE id IS NOT NULL
        GROUP BY id HAVING count(*) > 1 OR id <= 0 OR id = p_actor_user_id
     )
     OR (p_time_zone = ANY(v_zones)) IS NOT TRUE THEN
    RAISE EXCEPTION 'Invalid availability request' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;
  v_duration := make_interval(mins => p_duration_minutes);

  -- Parse exact RFC 3339 minute instants before any peer lookup. Apply the
  -- explicit offset ourselves so no local clock or session offset is inferred.
  BEGIN
    FOR v_raw IN SELECT value FROM jsonb_array_elements(p_windows) LOOP
      FOREACH v_key IN ARRAY ARRAY['start','end'] LOOP
        v_text := v_raw->>v_key;
        IF jsonb_typeof(v_raw->v_key) IS DISTINCT FROM 'string'
           OR length(v_text) > 35 OR v_text !~ v_wire_format THEN
          RAISE EXCEPTION 'Invalid availability window' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
        END IF;
        v_instant := left(v_text, 19)::timestamp AT TIME ZONE 'UTC';
        IF right(v_text, 1) <> 'Z' THEN
          v_offset := right(v_text, 6);
          v_instant := v_instant - make_interval(mins =>
            (CASE left(v_offset, 1) WHEN '-' THEN -1 ELSE 1 END)
            * (substring(v_offset, 2, 2)::integer * 60 + right(v_offset, 2)::integer));
        END IF;
        IF extract(year FROM v_instant) NOT BETWEEN 1 AND 9999 THEN
          RAISE EXCEPTION 'Invalid availability window' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
        END IF;
        IF v_key = 'start' THEN v_start := v_instant; END IF;
      END LOOP;
      v_page_start := coalesce(v_page_start, v_start);
      IF v_start < v_page_end OR v_instant <= v_start
         OR v_instant - v_start > interval '26 hours'
         OR v_instant - v_page_start > interval '192 hours' THEN
        RAISE EXCEPTION 'Invalid availability window' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;
      v_page_end := v_instant;
      v_windows := array_append(v_windows, tstzrange(v_start, v_instant, '[)'));
    END LOOP;
  EXCEPTION WHEN datetime_field_overflow OR invalid_datetime_format THEN
    RAISE EXCEPTION 'Invalid availability window' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END;
  SELECT range_agg(w) INTO v_requested FROM unnest(v_windows) AS x(w);

  -- Preserve every ordinal, including gaps. Do not query or distinguish
  -- targets if the caller has no directory entitlement. Self bypasses GAL.
  v_mailboxes := array_fill(NULL::bigint, ARRAY[cardinality(p_person_ids)]);
  IF EXISTS (SELECT 1 FROM unnest(p_person_ids) AS p(id) WHERE id IS NOT NULL)
     AND public.check_user_app_entitlement(p_actor_user_id, 'contacts') THEN
    SELECT coalesce((SELECT enabled FROM public.feature_toggles WHERE key = 'sharing.defaults'), false)
      INTO v_check_acl;
    WITH visible AS MATERIALIZED (
      SELECT d.id FROM public.directory_visible_users(p_mailbox_id) AS d
       WHERE d.id = ANY(p_person_ids)
    ), eligible AS (
      SELECT d.id, min(m.id) AS mailbox_id
        FROM visible AS d
        JOIN public.mailboxes AS m ON m.user_id = d.id AND m.is_primary
        JOIN public.users AS u ON u.id = d.id AND u.enabled
       WHERE m.type = 'personal' AND m.enabled AND NOT m.hidden_from_gal
         AND NOT public.is_guest_account(d.id)
         AND public.mailbox_lifecycle_access_allowed(m.id)
         AND public.check_user_app_entitlement(d.id, 'calendar')
         AND (NOT v_check_acl OR public.calendar_effective_acl(p_actor_user_id, d.id)
              IN ('freebusy', 'read', 'write', 'admin'))
       GROUP BY d.id HAVING count(*) = 1
    )
    SELECT array_agg(e.mailbox_id ORDER BY p.ord) INTO v_mailboxes
      FROM unnest(p_person_ids) WITH ORDINALITY AS p(id, ord)
      LEFT JOIN eligible AS e ON e.id = p.id;
  END IF;
  v_mailboxes := array_prepend(p_mailbox_id, v_mailboxes);

  -- One bounded projection per admitted mailbox for the whole page. Group
  -- exceptions only within that same calendar and UID. Include detached rows
  -- on either side of the page so moving an occurrence never leaves a ghost.
  FOREACH v_target IN ARRAY v_mailboxes LOOP
    v_known := v_target IS NOT NULL AND EXISTS (
      SELECT 1 FROM public.calendars AS c
       WHERE c.mailbox_id = v_target AND c.resource_type = 'personal'
    );
    v_spans := '{}';
    IF v_known THEN
      FOR v_event IN
        WITH scoped AS MATERIALIZED (
          SELECT e.calendar_id, e.uid, nullif(e.timezone, '') AS timezone, e.start_at, e.end_at, e.status, e.transp,
                 nullif(btrim(e.rrule), '') AS rule, e.rdate, e.exdate,
                 e.recurrence_id, e.recurrence_override, e.parent_event_uid
            FROM public.calendars AS c
            JOIN public.calendar_events AS e ON e.calendar_id = c.id
           WHERE c.mailbox_id = v_target AND c.resource_type = 'personal'
             AND e.component_type = 'VEVENT'
             AND (e.rrule IS NOT NULL OR e.rdate IS NOT NULL OR e.exdate IS NOT NULL
                  OR e.recurrence_override IS NOT NULL OR e.recurrence_id IS NOT NULL
                  OR e.parent_event_uid IS NOT NULL
                  OR (e.start_at < v_page_end AND e.end_at > v_page_start)
                  OR e.start_at IS NULL OR e.end_at IS NULL OR e.end_at <= e.start_at)
           LIMIT 4097
        ), series AS (
          SELECT calendar_id, uid,
                 bool_or(recurrence_override IS NULL AND recurrence_id IS NULL
                         AND (rule IS NOT NULL OR cardinality(rdate) > 0)) AS has_master,
                 array_agg(recurrence_override) FILTER (WHERE recurrence_override IS NOT NULL) AS overrides
            FROM scoped GROUP BY calendar_id, uid
        )
        SELECT s.*, f.has_master,
               CASE WHEN s.recurrence_override IS NULL THEN f.overrides END AS overrides,
               count(*) OVER () AS source_count
          FROM scoped AS s JOIN series AS f USING (calendar_id, uid)
      LOOP
        IF v_event.source_count > 4096
           OR (v_event.timezone IS NOT NULL AND (v_event.timezone = ANY(v_zones)) IS NOT TRUE)
           OR (v_event.recurrence_id IS NOT NULL
               AND v_event.recurrence_id IS DISTINCT FROM v_event.recurrence_override)
           OR (v_event.parent_event_uid IS NOT NULL
               AND (v_event.parent_event_uid <> v_event.uid OR v_event.recurrence_override IS NULL))
           OR (v_event.recurrence_override IS NOT NULL AND (
                 v_event.has_master IS NOT TRUE OR NOT isfinite(v_event.recurrence_override)
                 OR v_event.rule IS NOT NULL OR cardinality(v_event.rdate) > 0)) THEN
          v_known := false;
          EXIT;
        END IF;
        IF v_event.status = 'cancelled'
           OR (v_event.transp = 'TRANSPARENT' AND v_event.status <> 'tentative') THEN
          CONTINUE;
        END IF;
        IF v_event.start_at IS NULL OR v_event.end_at IS NULL OR v_event.end_at <= v_event.start_at
           OR NOT isfinite(v_event.start_at) OR NOT isfinite(v_event.end_at)
           OR extract(year FROM v_event.start_at) NOT BETWEEN 1 AND 9999
           OR extract(year FROM v_event.end_at) NOT BETWEEN 1 AND 9999 THEN
          v_known := false;
          EXIT;
        END IF;

        IF v_event.recurrence_override IS NOT NULL OR (
             v_event.rule IS NULL AND coalesce(cardinality(v_event.rdate), 0) = 0
             AND coalesce(cardinality(v_event.exdate), 0) = 0) THEN
          -- Detached meetings are evaluated at their actual instants, once.
          IF v_requested && tstzrange(v_event.start_at, v_event.end_at) THEN
            v_spans := array_append(v_spans, tstzrange(v_event.start_at, v_event.end_at));
          END IF;
        ELSE
          -- RRULE generation belongs to the existing date-level engine. Check
          -- imported values before using it: the legacy parser intentionally
          -- ignores some bad tokens and silently defaults to 366 occurrences.
          DECLARE
            v_rule       text := regexp_replace(upper(v_event.rule), '^RRULE:', '');
            v_fields     jsonb := '{}';
            v_part       text;
            v_token      text;
            v_number     integer;
            v_positions  integer[];
            v_unit       text;
            v_series     tstzrange[];
          BEGIN
            IF cardinality(v_event.rdate) > 4096 OR cardinality(v_event.exdate) > 4096
               OR array_ndims(v_event.rdate) > 1 OR array_ndims(v_event.exdate) > 1
               OR length(v_rule) > 4096 THEN
              v_known := false;
              EXIT;
            END IF;
            IF EXISTS (
              SELECT 1 FROM unnest(v_event.rdate || v_event.exdate) AS d(at_time)
               WHERE at_time IS NULL OR NOT isfinite(at_time)
                  OR extract(year FROM at_time) NOT BETWEEN 1 AND 9999
            ) OR public.validate_rrule(v_rule) IS NOT NULL THEN
              v_known := false;
              EXIT;
            END IF;
            IF v_rule IS NOT NULL THEN
              FOREACH v_part IN ARRAY string_to_array(v_rule, ';') LOOP
                v_key := split_part(v_part, '=', 1);
                v_text := split_part(v_part, '=', 2);
                IF v_part !~ '^[A-Z]+=[A-Z0-9,+-]+$' OR v_fields ? v_key THEN
                  v_known := false;
                  EXIT;
                END IF;
                v_fields := v_fields || jsonb_build_object(v_key, v_text);
                CASE v_key
                  WHEN 'FREQ' THEN
                    v_unit := CASE v_text WHEN 'YEARLY' THEN 'year' WHEN 'MONTHLY' THEN 'month'
                                         WHEN 'WEEKLY' THEN 'week' WHEN 'DAILY' THEN 'day' END;
                    v_known := v_unit IS NOT NULL;
                  WHEN 'INTERVAL', 'COUNT' THEN
                    v_known := v_text ~ '^[0-9]+$' AND v_text::integer > 0
                               AND (v_key <> 'INTERVAL' OR v_text::integer <= 36600);
                  WHEN 'UNTIL' THEN
                    IF v_text ~ '^[0-9]{8}$' THEN
                      PERFORM v_text::date;
                    ELSIF v_text ~ '^[0-9]{8}T([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]Z?$' THEN
                      PERFORM (rtrim(v_text, 'Z') || 'Z')::timestamptz;
                    ELSE
                      v_known := false;
                    END IF;
                  WHEN 'WKST' THEN
                    v_known := v_text IN ('MO','TU','WE','TH','FR','SA','SU');
                  WHEN 'BYDAY', 'BYMONTH', 'BYMONTHDAY', 'BYYEARDAY', 'BYWEEKNO', 'BYSETPOS' THEN
                    FOREACH v_token IN ARRAY string_to_array(v_text, ',') LOOP
                      IF v_key = 'BYDAY' THEN
                        v_known := v_token ~ '^([+-]?([1-9]|[1-4][0-9]|5[0-3]))?(MO|TU|WE|TH|FR|SA|SU)$';
                      ELSIF v_token ~ '^[+-]?[0-9]{1,3}$' THEN
                        v_number := v_token::integer;
                        v_known := CASE v_key
                          WHEN 'BYMONTH' THEN v_number BETWEEN 1 AND 12
                          WHEN 'BYMONTHDAY' THEN abs(v_number) BETWEEN 1 AND 31
                          WHEN 'BYWEEKNO' THEN abs(v_number) BETWEEN 1 AND 53
                          ELSE abs(v_number) BETWEEN 1 AND 366 END;
                        IF v_key = 'BYSETPOS' THEN
                          v_positions := array_append(v_positions, v_number);
                        END IF;
                      ELSE
                        v_known := false;
                      END IF;
                      EXIT WHEN NOT v_known;
                    END LOOP;
                  ELSE
                    v_known := false;
                END CASE;
                EXIT WHEN NOT v_known;
              END LOOP;
              IF NOT v_known OR v_unit IS NULL
                 OR (v_fields ? 'UNTIL' AND v_fields ? 'COUNT')
                 OR (v_fields ? 'BYWEEKNO' AND v_unit <> 'year')
                 OR (v_fields ? 'BYYEARDAY' AND v_unit <> 'year')
                 OR (v_fields ? 'BYMONTHDAY' AND v_unit = 'week')
                 OR ((v_fields->>'BYDAY') ~ '[0-9]' AND
                     (v_unit NOT IN ('month','year') OR v_fields ? 'BYWEEKNO'))
                 OR (v_positions IS NOT NULL AND NOT
                     (v_fields ?| ARRAY['BYDAY','BYMONTHDAY','BYYEARDAY'])) THEN
                v_known := false;
                EXIT;
              END IF;

            END IF;

            -- Position in the event's zone before subtracting exact overrides.
            SELECT array_agg(tstzrange(o.occ_start, o.occ_end, '[)')) INTO v_series
              FROM public.expand_recurrence_tz(v_event.start_at, v_event.end_at, v_rule,
                   v_page_start, v_page_end, v_event.timezone, v_event.rdate,
                   v_event.exdate || v_event.overrides) AS o
             WHERE tstzrange(o.occ_start, o.occ_end, '[)') && v_requested;
            v_spans := v_spans || v_series;
          EXCEPTION WHEN data_exception THEN
            -- Invalid imported date/integer values do not establish absence.
            -- Never swallow a statement failure, cancellation or timeout.
            v_known := false;
            EXIT;
          END;
        END IF;
        IF cardinality(v_spans) > 4096 THEN
          v_known := false;
          EXIT;
        END IF;
      END LOOP;
    END IF;

    v_busy := NULL;
    IF v_known THEN
      SELECT coalesce(range_agg(span), '{}'::tstzmultirange) * v_requested INTO v_busy
        FROM unnest(v_spans) AS r(span);
      IF (SELECT count(*) FROM unnest(v_busy)) > 256 THEN v_busy := NULL; END IF;
    END IF;
    v_coverage := array_append(v_coverage, v_busy);
    IF v_busy IS NULL THEN
      v_complete := false;
    ELSE
      v_joint_busy := v_joint_busy + v_busy;
    END IF;
  END LOOP;

  -- Keep adjacent working windows distinct. Intersect the already merged
  -- spans with each window, including every personal row even on partial data.
  FOREACH v_window IN ARRAY v_windows LOOP
    SELECT jsonb_agg(
      CASE WHEN coverage IS NULL THEN
        jsonb_build_object('index', ord - 1, 'state', 'unknown')
      ELSE
        jsonb_build_object('index', ord - 1, 'state', 'known', 'busy', coalesce((
          SELECT jsonb_agg(jsonb_build_object('start', lower(span), 'end', upper(span))
                           ORDER BY lower(span))
            FROM unnest(coverage * tstzmultirange(v_window)) AS b(span)
        ), '[]'::jsonb))
      END ORDER BY ord)
      INTO v_people
      FROM unnest(v_coverage) WITH ORDINALITY AS person(coverage, ord);
    v_checked := v_checked || jsonb_build_object(
      'start', lower(v_window), 'end', upper(v_window), 'people', v_people);
    IF NOT v_complete THEN CONTINUE; END IF;

    -- Align to the submitted window, not the next free block. Duration is
    -- elapsed time. Only the preference score uses the declared local clock.
    WITH free AS (
      SELECT block FROM unnest(tstzmultirange(v_window) - v_joint_busy) AS f(block)
    ), starts AS (
      SELECT candidate,
             trunc(extract(epoch FROM upper(block) - lower(block)) / 60)::integer AS minutes
        FROM generate_series(lower(v_window), upper(v_window) - v_duration, interval '15 minutes') AS g(candidate)
        JOIN free ON block @> tstzrange(candidate, candidate + v_duration, '[)')
    ), scores AS (
      SELECT candidate, minutes,
             (50 * (1 - abs(extract(hour FROM (candidate + v_duration / 2) AT TIME ZONE p_time_zone) - 10) / 6)
              + CASE WHEN candidate > current_timestamp
                     THEN greatest(0, 50 - extract(epoch FROM candidate - current_timestamp) / 1800)
                     ELSE 0 END
              + 20 * least(minutes::numeric / p_duration_minutes, 1))
             * CASE WHEN extract(dow FROM candidate AT TIME ZONE p_time_zone) IN (0,6)
                    THEN 0.7 ELSE 1 END AS score
        FROM starts
    )
    SELECT coalesce(jsonb_agg(jsonb_build_object(
      'windowIndex', jsonb_array_length(v_checked) - 1,
      'start', candidate, 'end', candidate + v_duration,
      'score', round(score, 1), 'contiguousFreeMinutes', minutes, 'conflictCount', 0
    )), '[]'::jsonb) INTO v_candidates FROM scores;
    v_slots := v_slots || v_candidates;
    EXIT WHEN jsonb_array_length(v_slots) >= 20;
  END LOOP;

  SELECT coalesce(jsonb_agg(slot ORDER BY score DESC, starts_at), '[]'::jsonb)
    INTO v_slots
    FROM (
      SELECT value AS slot, (value->>'score')::numeric AS score,
             (value->>'start')::timestamptz AS starts_at
        FROM jsonb_array_elements(v_slots)
       ORDER BY score DESC, starts_at LIMIT 20
    ) AS ranked;
  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::text, 'durationMinutes', p_duration_minutes,
    'windows', v_checked, 'slots', v_slots);
END;
$$;

SELECT public.apply_worker_ownership(
  'public.calendar_query_availability(bigint,bigint,bigint[],jsonb,integer,text)'::regprocedure);

-- sql/reducers/calendar_freebusy.sql
-- The scoped caller supplies a mailbox, a calendar or both. Detached
-- occurrences use their own times. Only busy and tentative spans block.
CREATE OR REPLACE FUNCTION calendar_busy_intervals(
  p_mailbox_id  BIGINT,
  p_calendar_id BIGINT,
  p_start       TIMESTAMPTZ,
  p_end         TIMESTAMPTZ
) RETURNS JSONB AS $$
  SELECT coalesce(jsonb_agg(jsonb_build_object(
    'start', o.occ_start, 'end', o.occ_end,
    'status', CASE WHEN ce.status = 'tentative' THEN 'tentative' ELSE 'busy' END
  ) ORDER BY o.occ_start, ce.id), '[]'::jsonb)
  FROM public.calendars c
  CROSS JOIN LATERAL public.calendar_event_occurrences(c.id, p_start, p_end) o
  JOIN public.calendar_events ce ON ce.calendar_id = c.id AND ce.id = o.event_id
  WHERE (c.mailbox_id = p_mailbox_id OR (p_mailbox_id IS NULL AND c.id = p_calendar_id))
    AND (p_calendar_id IS NULL OR c.id = p_calendar_id)
    AND (p_calendar_id IS NOT NULL OR c.resource_type IN ('room','equipment')
         OR EXISTS (SELECT 1 FROM public.mailboxes m WHERE m.id = c.mailbox_id AND m.user_id IS NOT NULL))
    AND (ce.transp IS DISTINCT FROM 'TRANSPARENT' OR ce.status = 'tentative');
$$ LANGUAGE sql STABLE SET search_path = pg_catalog, public;

REVOKE ALL ON FUNCTION calendar_busy_intervals(bigint,bigint,timestamptz,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION calendar_busy_intervals(bigint,bigint,timestamptz,timestamptz) TO setjoin_app, setjoin_worker;

-- p_user_ids contains mailbox ids. Preserve input order including denied rows.
CREATE OR REPLACE FUNCTION calendar_free_busy(
  p_mailbox_id BIGINT,
  p_user_ids   BIGINT[],
  p_start      TIMESTAMPTZ,
  p_end        TIMESTAMPTZ
) RETURNS JSONB AS $$
DECLARE
  v_result     JSONB := '[]'::JSONB;
  v_uid        BIGINT;
  v_intervals  JSONB;
  v_gate       BOOLEAN;
  v_viewer_uid BIGINT;
BEGIN
  v_viewer_uid := public.calendar_availability_caller(p_mailbox_id);
  v_gate := coalesce((SELECT enabled FROM public.feature_toggles WHERE key = 'sharing.defaults'), false);

  FOREACH v_uid IN ARRAY p_user_ids LOOP
    v_intervals := NULL;
    IF calendar_availability_visible(v_viewer_uid, v_uid, NULL, v_gate) THEN
      BEGIN
        v_intervals := calendar_busy_intervals(v_uid, NULL, p_start, p_end);
      EXCEPTION WHEN data_exception THEN
        v_intervals := NULL;
      END;
    END IF;
    IF v_intervals IS NULL THEN
      v_result := v_result || jsonb_build_object('state', 'unknown', 'intervals', NULL);
    ELSE
      v_result := v_result || jsonb_build_object(
        'userId', v_uid::text, 'state', 'known', 'intervals', v_intervals);
    END IF;
  END LOOP;

  RETURN v_result;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

SELECT public.apply_worker_ownership('public.calendar_free_busy(bigint,bigint[],timestamptz,timestamptz)'::regprocedure);

-- calendar_check_conflict: return event IDs that overlap a proposed time range.
CREATE OR REPLACE FUNCTION calendar_check_conflict(
  p_mailbox_id        BIGINT,
  p_calendar_id      BIGINT,
  p_start            TIMESTAMPTZ,
  p_end              TIMESTAMPTZ,
  p_exclude_event_id BIGINT DEFAULT NULL,
  p_owner_mailbox_id BIGINT DEFAULT NULL
) RETURNS BIGINT[] AS $$
DECLARE
  v_conflicts BIGINT[];
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Foreign personal calendar IDs cannot be probed through the room API.
  PERFORM 1 FROM public.calendars c WHERE c.id = p_calendar_id
    AND (c.mailbox_id = p_mailbox_id OR c.resource_type IN ('room','equipment'))
    AND (p_owner_mailbox_id IS NULL OR c.mailbox_id = p_owner_mailbox_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
  END IF;
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
  END IF;

  SELECT array_agg(DISTINCT o.event_id ORDER BY o.event_id) INTO v_conflicts
  FROM public.calendar_event_occurrences(p_calendar_id, p_start, p_end) o
  WHERE o.event_id IS DISTINCT FROM p_exclude_event_id;

  RETURN COALESCE(v_conflicts, '{}'::BIGINT[]);
EXCEPTION WHEN invalid_parameter_value OR invalid_datetime_format OR datetime_field_overflow THEN
  -- Unknown availability must not authorize a reservation.
  RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

SELECT public.apply_worker_ownership('public.calendar_check_conflict(bigint,bigint,timestamptz,timestamptz,bigint,bigint)'::regprocedure);

-- calendar_find_free_slots: rank free times ahead of conflicts for the
-- requested mailboxes. The full-day pair preserves a client-clipped window.
CREATE OR REPLACE FUNCTION public.calendar_find_free_slots(
  p_mailbox_id        BIGINT,
  p_user_ids          BIGINT[],
  p_start             TIMESTAMPTZ,
  p_end               TIMESTAMPTZ,
  p_duration_minutes  INT DEFAULT 30,
  p_slot_interval_min INT DEFAULT 15,
  p_working_start     TIME DEFAULT '09:00',
  p_working_end       TIME DEFAULT '17:00',
  p_max_slots         INT DEFAULT 20
) RETURNS JSONB AS $$
DECLARE
  v_free_busy      JSONB;
  v_slot_candidate TIMESTAMPTZ;
  v_slot_end       TIMESTAMPTZ;
  v_free           BOOLEAN;
  v_busy           RECORD;
  v_user_busy      JSONB;
  v_interval       JSONB;
  v_slots          JSONB := '[]'::JSONB;
  v_slot_count     INT := 0;
  v_score          FLOAT;
  v_now            TIMESTAMPTZ := NOW();
  v_full_day       CONSTANT BOOLEAN := p_working_start = TIME '00:00' AND p_working_end = TIME '24:00';
  v_day_start      TIMESTAMPTZ;
  v_day_end        TIMESTAMPTZ;
  v_day            DATE;
  v_block_start    TIMESTAMPTZ;
  v_block_end      TIMESTAMPTZ;
  v_block_min      INT;
  v_free_count     INT := 0;
  v_conflict_count INT;
  v_user_conflict  BOOLEAN;
BEGIN
  IF array_length(p_user_ids, 1) IS NULL OR array_length(p_user_ids, 1) = 0 THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'At least one userId required');
  END IF;
  IF p_duration_minutes < 5 THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Duration must be at least 5 minutes');
  END IF;
  IF p_start >= p_end THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'start must be before end');
  END IF;

  v_free_busy := public.calendar_free_busy(p_mailbox_id, p_user_ids, p_start, p_end);

  IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_free_busy) AS b
             WHERE b->>'state' IS DISTINCT FROM 'known') THEN
    RETURN '[]'::jsonb;
  END IF;

  -- ponytail: v_free_count (not total appended) drives early-exit, so the scan
  -- still stops as soon as p_max_slots FULLY-FREE slots are found — identical
  -- perf/behavior to pre-conflict-ranking code when the org isn't double-booked.
  -- v_slot_count is also capped (10x) as a safety valve against a genuinely
  -- double-booked org forcing a full-range scan of every candidate; raise if a
  -- real deployment needs more than 10x p_max_slots conflict candidates ranked.
  v_slot_candidate := p_start;
  WHILE v_slot_candidate + (p_duration_minutes || ' minutes')::INTERVAL <= p_end
        AND v_free_count < p_max_slots
        AND v_slot_count < p_max_slots * 10 LOOP
    v_slot_end := v_slot_candidate + (p_duration_minutes || ' minutes')::INTERVAL;

    -- #923: a workday clipped in the caller's zone can cross database
    -- midnight. Use the same bounds for admission and the free block.
    IF v_full_day THEN
      v_day_start := p_start;
      v_day_end := p_end;
    ELSE
      v_day := v_slot_candidate::DATE;
      v_day_start := (v_day + p_working_start)::TIMESTAMPTZ;
      v_day_end := (v_day + p_working_end)::TIMESTAMPTZ;
    END IF;

    IF v_slot_candidate >= v_day_start AND v_slot_end <= v_day_end THEN
      v_conflict_count := 0;

      -- Check against every user's busy intervals: count each attendee whose
      -- intervals overlap the candidate (not just EXIT on the first conflict),
      -- so partial-conflict candidates can still be ranked/surfaced.
      FOR v_user_busy IN SELECT * FROM jsonb_array_elements(v_free_busy) LOOP
        v_user_conflict := FALSE;
        FOR v_interval IN SELECT * FROM jsonb_array_elements(v_user_busy->'intervals') LOOP
          IF (v_interval->>'status' != 'free' AND v_interval->>'status' IS NOT NULL) THEN
            IF (v_slot_candidate, v_slot_end) OVERLAPS
               ((v_interval->>'start')::TIMESTAMPTZ, (v_interval->>'end')::TIMESTAMPTZ) THEN
              v_user_conflict := TRUE;
              EXIT;
            END IF;
          END IF;
        END LOOP;
        IF v_user_conflict THEN v_conflict_count := v_conflict_count + 1; END IF;
      END LOOP;
      v_free := (v_conflict_count = 0);

      -- Compute contiguous free block duration around this slot regardless of
      -- free status — same score formula applies to conflict candidates too.
      BEGIN
        -- Contiguous free block around this slot. Alias the unnested interval as
        -- `ivl` (NOT v_interval — a column alias matching the PL/pgSQL variable is
        -- ambiguous). The filtered MIN/MAX reduce across all intervals; LEAST/
        -- GREATEST (scalar) cap to the working day. No OUTER aggregate — nesting
        -- aggregate calls (MIN(LEAST(...MIN...))) is a hard Postgres error.
        SELECT LEAST(
          v_day_end,
          COALESCE(
            MIN((ivl->>'start')::TIMESTAMPTZ) FILTER (
              WHERE (ivl->>'status') != 'free'
                AND (ivl->>'start')::TIMESTAMPTZ > v_slot_candidate
            ),
            v_day_end
          )
        ) INTO v_block_end
        FROM jsonb_array_elements(v_free_busy) AS ub,
             jsonb_array_elements(ub->'intervals') AS vi(ivl);

        SELECT GREATEST(
          v_day_start,
          COALESCE(
            MAX((ivl->>'end')::TIMESTAMPTZ) FILTER (
              WHERE (ivl->>'status') != 'free'
                AND ((ivl->>'end')::TIMESTAMPTZ < v_slot_candidate
                     OR (v_full_day AND (ivl->>'end')::TIMESTAMPTZ = v_slot_candidate))
            ),
            v_day_start
          )
        ) INTO v_block_start
        FROM jsonb_array_elements(v_free_busy) AS ub,
             jsonb_array_elements(ub->'intervals') AS vi(ivl);

        IF v_full_day THEN
          -- A continuous window can span decades. Convert to whole minutes
          -- before narrowing to the legacy integer field.
          v_block_min := LEAST(2147483647, TRUNC(
            (EXTRACT(EPOCH FROM v_block_end) - EXTRACT(EPOCH FROM v_block_start)) / 60
          ))::INT;
        ELSE
          v_block_min := EXTRACT(EPOCH FROM (COALESCE(v_block_end, v_day_end) -
                                             COALESCE(v_block_start, v_day_start)))::INT / 60;
        END IF;

        -- Score: prefer mid-morning (9–11 = highest), proximity to now, contiguous block size
        v_score := 0.0;

        -- Time-of-day preference (peak 10:00 = score 1.0, linear falloff toward edges)
        v_score := v_score +
          (1.0 - ABS(EXTRACT(HOUR FROM v_slot_candidate::TIME + (p_duration_minutes/2 || ' minutes')::INTERVAL) - 10) / 6.0) * 50;

        -- Proximity to now (closer = higher, max 50 points)
        IF v_slot_candidate > v_now THEN
          v_score := v_score + GREATEST(0, 50 - EXTRACT(EPOCH FROM (v_slot_candidate - v_now))::FLOAT / 3600 * 2);
        END IF;

        -- Contiguous block bonus (up to 20 points)
        v_score := v_score + LEAST(v_block_min::FLOAT / p_duration_minutes, 1.0) * 20;

        -- Skip weekend penalty
        IF EXTRACT(DOW FROM v_slot_candidate) IN (0, 6) THEN
          v_score := v_score * 0.7;
        END IF;

        -- Conflict penalty: keeps fully-free slots (conflictCount=0) sorting
        -- ahead of partial-conflict ones on score alone, but the final
        -- ORDER BY (below) sorts by conflictCount first regardless.
        v_score := v_score - v_conflict_count * 25;

        v_slots := v_slots || jsonb_build_object(
          'start', v_slot_candidate,
          'end', v_slot_end,
          'score', ROUND(v_score::NUMERIC, 1),
          'contiguousFreeMinutes', v_block_min,
          'conflictCount', v_conflict_count
        );
        v_slot_count := v_slot_count + 1;
        IF v_free THEN v_free_count := v_free_count + 1; END IF;
      END;
    END IF;

    v_slot_candidate := v_slot_candidate + (p_slot_interval_min || ' minutes')::INTERVAL;
  END LOOP;

  -- Sort by fewest conflicts first, then score descending; return top slots.
  -- Backward-compatible: when ≥p_max_slots fully-free slots exist, every
  -- returned slot has conflictCount=0 and this is byte-identical to the old
  -- score-only ordering. LIMIT is applied BEFORE the aggregate (v_slots can
  -- now hold up to 10x p_max_slots conflict candidates — see the WHILE guard
  -- above — so limiting after jsonb_agg, as the pre-existing code did, would
  -- no longer be a no-op and would silently return an oversized array).
  RETURN (
    SELECT COALESCE(jsonb_agg(sub.v), '[]'::JSONB)
    FROM (
      SELECT v FROM jsonb_array_elements(v_slots) AS v
      ORDER BY (v->>'conflictCount')::INT ASC, (v->>'score')::FLOAT DESC
      LIMIT p_max_slots
    ) sub
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.calendar_find_free_slots(bigint,bigint[],timestamptz,timestamptz,integer,integer,time,time,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_find_free_slots(bigint,bigint[],timestamptz,timestamptz,integer,integer,time,time,integer) TO setjoin_app, setjoin_worker;

-- calendar_book_resource: book a room/equipment calendar for an event.
CREATE OR REPLACE FUNCTION calendar_book_resource(
  p_mailbox_id            BIGINT,
  p_resource_calendar_id BIGINT,
  p_event_id             BIGINT,
  p_booked_by            BIGINT,
  p_owner_mailbox_id     BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_cal          RECORD;
  v_event        RECORD;
  v_event_cal_id BIGINT;
  v_event_mbox   BIGINT;
  v_booking_id   BIGINT;
  v_conflicts    BIGINT[];
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NOT public.rls_mailbox_in_scope(p_mailbox_id)
       OR (
         p_booked_by IS NOT NULL
         AND p_booked_by IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
       ) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT * INTO v_cal FROM public.calendars WHERE id = p_resource_calendar_id
    AND (p_owner_mailbox_id IS NULL OR mailbox_id = p_owner_mailbox_id);
  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'Resource calendar not found');
  END IF;

  -- The resource calendar is org-shared (never owned by the booker), so authorization is
  -- governed by booking_policy (below), not per-calendar ownership. Here we only validate
  -- the caller is a real mailbox: p_mailbox_id is the booker's primary mailbox id from
  -- parseAccountID — NOT a users.id; an `m.user_id = p_mailbox_id` predicate would be a
  -- type-confusion bug that rejected EVERY real room booking (room mailbox user_id IS NULL).
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
  END IF;

  IF v_cal.resource_type NOT IN ('room','equipment') THEN
    RETURN jsonb_build_object('type', 'forbidden', 'description', 'Cannot book a personal calendar as a resource');
  END IF;

  SELECT ce.calendar_id, c.mailbox_id INTO v_event_cal_id, v_event_mbox
  FROM public.calendar_events ce
  JOIN public.calendars c ON c.id = ce.calendar_id
  WHERE ce.id = p_event_id
    AND c.mailbox_id = p_mailbox_id
    AND (p_owner_mailbox_id IS NULL OR c.mailbox_id = p_owner_mailbox_id);

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'Event not found');
  END IF;

  -- Canonical lock order: all distinct mailboxes (sorted) -> both calendars (sorted) -> event.
  PERFORM 1 FROM public.mailboxes
  WHERE id IN (p_mailbox_id, v_cal.mailbox_id, v_event_mbox)
  ORDER BY id FOR KEY SHARE;

  PERFORM 1 FROM public.calendars
  WHERE id IN (p_resource_calendar_id, v_event_cal_id)
  ORDER BY id FOR NO KEY UPDATE;

  -- Re-check resource calendar, caller mailbox, and event under lock (TOCTOU safe).
  SELECT * INTO v_cal FROM public.calendars WHERE id = p_resource_calendar_id
    AND (p_owner_mailbox_id IS NULL OR mailbox_id = p_owner_mailbox_id);
  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'Resource calendar not found');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM public.mailboxes WHERE id = p_mailbox_id) THEN
    RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
  END IF;

  IF v_cal.resource_type NOT IN ('room','equipment') THEN
    RETURN jsonb_build_object('type', 'forbidden', 'description', 'Cannot book a personal calendar as a resource');
  END IF;

  SELECT ce.* INTO v_event
  FROM public.calendar_events ce
  JOIN public.calendars c ON c.id = ce.calendar_id AND c.mailbox_id = p_mailbox_id
  WHERE ce.id = p_event_id AND ce.calendar_id = v_event_cal_id
  FOR SHARE OF ce;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'Event not found');
  END IF;

  IF NOT public.calendar_valid_timezone(v_event.timezone) THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid event time zone');
  END IF;
  v_conflicts := calendar_check_conflict(
    p_mailbox_id, p_resource_calendar_id, v_event.start_at, v_event.end_at, NULL
  );

  IF v_conflicts IS NULL THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Resource availability is unknown');
  END IF;
  IF v_cal.booking_policy = 'decline-conflict' AND array_length(v_conflicts, 1) > 0 THEN
    RETURN jsonb_build_object(
      'type', 'conflict',
      'description', 'Resource has conflicting bookings',
      'conflictingEventIds', v_conflicts
    );
  END IF;

  INSERT INTO public.calendar_events (
    calendar_id, uid, title, description, location,
    start_at, end_at, all_day, timezone, status,
    is_meeting, organizer_email, organizer_name,
    etag, jmap_state
  ) VALUES (
    p_resource_calendar_id,
    v_event.uid || coalesce('-' || to_char(v_event.recurrence_override AT TIME ZONE 'UTC',
      'YYYYMMDD"T"HH24MISS"Z"'), '') || '-resource-' || p_resource_calendar_id,
    v_event.title,
    'Booked by user ' || p_booked_by,
    v_event.location,
    v_event.start_at,
    v_event.end_at,
    v_event.all_day,
    COALESCE(nullif(v_event.timezone, ''), 'UTC'),
    CASE WHEN v_cal.booking_policy = 'manual' THEN 'tentative' ELSE 'confirmed' END,
    TRUE,
    (SELECT email FROM public.users WHERE id = p_booked_by),
    (SELECT display_name FROM public.users WHERE id = p_booked_by),
    generate_etag(),
    1
  ) RETURNING id INTO v_booking_id;

  INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
  VALUES (
    p_event_id,
    'calendar-' || p_resource_calendar_id || '@resources',
    v_cal.name,
    'resource',
    CASE WHEN v_cal.booking_policy = 'manual' THEN 'tentative' ELSE 'accepted' END,
    FALSE
  );

  PERFORM app_notify(
    'calendar:' || v_cal.mailbox_id,
    json_build_object(
      'event', 'resource_booked',
      'calendar_id', p_resource_calendar_id,
      'event_id', v_booking_id,
      'status', CASE WHEN v_cal.booking_policy = 'manual' THEN 'tentative' ELSE 'confirmed' END
    )::text
  );

  RETURN jsonb_build_object(
    'bookingId', v_booking_id::TEXT,
    'status', CASE WHEN v_cal.booking_policy = 'manual' THEN 'tentative' ELSE 'confirmed' END,
    'conflicts', COALESCE(to_jsonb(v_conflicts), '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

SELECT public.apply_worker_ownership('public.calendar_book_resource(bigint,bigint,bigint,bigint,bigint)'::regprocedure);

-- jmap_calendar_resource_list: bookable room/equipment calendars for the RoomFinder UI.
-- Returns calendars whose resource_type is 'room' or 'equipment' (personal calendars are
-- excluded), projecting id, name, resourceType, capacity, bookingPolicy. Org-wide
-- discovery is intentional — rooms are shared resources anyone may invite — so the list
-- is not narrowed to a single mailbox, but it never exposes a personal calendar's events.
CREATE OR REPLACE FUNCTION jmap_calendar_resource_list(
  p_mailbox_id BIGINT
) RETURNS JSONB AS $$
DECLARE
  v_result JSONB := '[]'::JSONB;
  v_row    RECORD;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- p_mailbox_id is required for R1 auth-context propagation (the caller must be a real
  -- account); rooms themselves are org-shared, so the projection lists all of them.
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('accountId', p_mailbox_id::TEXT, 'list', '[]'::JSONB);
  END IF;

  FOR v_row IN
    SELECT c.id, c.name, c.resource_type, c.capacity, c.booking_policy, mb.email
    FROM public.calendars c
    JOIN public.mailboxes mb ON mb.id = c.mailbox_id
    WHERE c.resource_type IN ('room', 'equipment')
    ORDER BY c.name
  LOOP
    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'name', v_row.name,
      'email', v_row.email,
      'resourceType', v_row.resource_type,
      'capacity', v_row.capacity,
      'bookingPolicy', v_row.booking_policy
    );
  END LOOP;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'list', v_result
  );
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

SELECT public.apply_worker_ownership('public.jmap_calendar_resource_list(bigint)'::regprocedure);

-- sql/reducers/calendar_freebusy_multi.sql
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
    v_viewer_uid := public.calendar_availability_caller(p_mailbox_id);
    v_gate := coalesce((SELECT enabled FROM public.feature_toggles WHERE key = 'sharing.defaults'), false);
    FOREACH v_cal_id IN ARRAY p_cal_ids LOOP
        SELECT c.mailbox_id, c.resource_type, coalesce(u.email, m.email, c.name || '@resources') AS email
          INTO v_cal FROM public.calendars c
          JOIN public.mailboxes m ON m.id = c.mailbox_id
          LEFT JOIN public.users u ON u.id = m.user_id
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
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

SELECT public.apply_worker_ownership('public.calendar_free_busy_multi(bigint,bigint[],timestamptz,timestamptz)'::regprocedure);

-- sql/reducers/calendar_sharing.sql
-- calendar_sharing.sql — ACL-aware shared-calendar reads + share grant/revoke/list.
--
-- SECURITY MODEL (A3). The same-mailbox guard in the Go gateway's parseAccountID is
-- NEVER relaxed: a viewer cannot pass another user's accountId. Instead these reducers
-- take the *viewer* (the authenticated user's users.id, from user.UserID) and an *owner*
-- target, and return only calendars/events the viewer holds a calendar_acls grant on.
-- A 'freebusy' grant strips everything but the time block (title→'Busy', no location /
-- description). R1/R3 ownership lives in the same WHERE via the EXISTS(calendar_acls)
-- gate keyed on the viewer's users.id.

-- jmap_calendar_get_shared: calendars belonging to p_owner_email that p_viewer_id has a
-- calendar_acls grant on. myRights reflects the granted level.
-- DEFAULTS LAYER (sharing.defaults, D11): when the toggle is ON, the owner's
-- PRIMARY calendar (D6) is also listed at the calendar_effective_acl level when
-- the viewer holds no explicit row on it (the resolver folds in the org/OU/
-- group/user defaults ladder). Toggle OFF ⇒ v_default_cal stays NULL and the
-- LEFT JOIN + predicate below degrade to the original inner join — byte-identical.
CREATE OR REPLACE FUNCTION jmap_calendar_get_shared(
  p_viewer_id   BIGINT,
  p_owner_email TEXT
) RETURNS JSONB AS $$
DECLARE
  v_owner_mbox    BIGINT;
  v_owner_uid     BIGINT;
  v_result        JSONB := '[]'::JSONB;
  v_row           RECORD;
  v_default_cal   BIGINT;
  v_default_level TEXT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_viewer_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Resolve the owner by ANY of their addresses (primary ∪ alias ∪ UPN) through
  -- the one address-aware seam (ADR-004) — not by users.email only, which missed
  -- an owner addressed by a sister-domain alias or their UPN.
  SELECT user_id, primary_mailbox INTO v_owner_uid, v_owner_mbox
  FROM resolve_identity(p_owner_email);

  IF v_owner_mbox IS NULL THEN
    RETURN jsonb_build_object(
      'accountId', p_viewer_id::TEXT, 'ownerEmail', p_owner_email, 'list', '[]'::JSONB);
  END IF;

  -- Defaults layer (ON only): the visibility decision routes through
  -- calendar_effective_acl; only freebusy/read can come from the ladder.
  IF v_owner_uid IS NOT NULL
     AND COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'sharing.defaults'), FALSE) THEN
    v_default_level := calendar_effective_acl(p_viewer_id, v_owner_uid);
    IF v_default_level IN ('freebusy', 'read') THEN
      SELECT c.id INTO v_default_cal FROM public.calendars c
       WHERE c.mailbox_id = v_owner_mbox
       ORDER BY c.is_default DESC, c.id LIMIT 1;
      -- an explicit row on the primary calendar is already emitted by the join
      IF v_default_cal IS NOT NULL AND EXISTS (
           SELECT 1 FROM public.calendar_acls
            WHERE calendar_id = v_default_cal AND user_id = p_viewer_id) THEN
        v_default_cal := NULL;
      END IF;
    END IF;
  END IF;

  FOR v_row IN
    SELECT c.*, COALESCE(a.permission, v_default_level) AS grant_level
    FROM public.calendars c
    LEFT JOIN public.calendar_acls a ON a.calendar_id = c.id AND a.user_id = p_viewer_id
    WHERE c.mailbox_id = v_owner_mbox
      AND (a.user_id IS NOT NULL OR c.id = v_default_cal)
    ORDER BY c.name
  LOOP
    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'name', v_row.name,
      'description', v_row.description,
      'color', v_row.color,
      'timeZone', v_row.timezone,
      'isShared', TRUE,
      'isReadOnly', TRUE,
      'ownerEmail', p_owner_email,
      'myRights', jsonb_build_object(
        'mayReadItems', TRUE,
        'mayReadFreeBusy', TRUE,
        'mayReadDetails', v_row.grant_level <> 'freebusy',
        'mayAddItems', FALSE,
        'mayRemoveItems', FALSE,
        'mayRSVP', FALSE,
        'mayDelete', FALSE
      ),
      'shareLevel', v_row.grant_level
    );
  END LOOP;

  RETURN jsonb_build_object(
    'accountId', p_viewer_id::TEXT,
    'ownerEmail', p_owner_email,
    'list', v_result
  );
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

SELECT public.apply_worker_ownership('public.jmap_calendar_get_shared(bigint,text)'::regprocedure);

-- jmap_calendar_event_get_shared: events on p_owner_email's calendars the viewer holds a
-- grant on, within [p_after, p_before]. A 'freebusy' grant — OR a PRIVATE/CONFIDENTIAL
-- event (classification <> 'PUBLIC') — redacts title/location/description to a 'Busy'
-- block; a 'read'+ grant returns full details only for PUBLIC events.
-- DEFAULTS LAYER (sharing.defaults, D11): mirrors jmap_calendar_get_shared —
-- when ON, events on the owner's PRIMARY calendar (D6) are visible at the
-- calendar_effective_acl level for a viewer with no explicit row there, with
-- the SAME redaction contract (a freebusy-level default, or any non-PUBLIC
-- event, shows only a 'Busy' block). Toggle OFF ⇒ byte-identical explicit join.
CREATE OR REPLACE FUNCTION jmap_calendar_event_get_shared(
  p_viewer_id   BIGINT,
  p_owner_email TEXT,
  p_after       TIMESTAMPTZ DEFAULT NULL,
  p_before      TIMESTAMPTZ DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_owner_mbox    BIGINT;
  v_owner_uid     BIGINT;
  v_result        JSONB := '[]'::JSONB;
  v_row           RECORD;
  v_fb_only       BOOLEAN;
  v_default_cal   BIGINT;
  v_default_level TEXT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_viewer_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Owner resolved address-aware (primary ∪ alias ∪ UPN), one seam (ADR-004).
  SELECT user_id, primary_mailbox INTO v_owner_uid, v_owner_mbox
  FROM resolve_identity(p_owner_email);

  IF v_owner_mbox IS NULL THEN
    RETURN jsonb_build_object(
      'accountId', p_viewer_id::TEXT, 'ownerEmail', p_owner_email, 'list', '[]'::JSONB);
  END IF;

  -- Defaults layer (ON only): the visibility decision routes through
  -- calendar_effective_acl (explicit ▸ defaults ladder ▸ none).
  IF v_owner_uid IS NOT NULL
     AND COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'sharing.defaults'), FALSE) THEN
    v_default_level := calendar_effective_acl(p_viewer_id, v_owner_uid);
    IF v_default_level IN ('freebusy', 'read') THEN
      SELECT c.id INTO v_default_cal FROM public.calendars c
       WHERE c.mailbox_id = v_owner_mbox
       ORDER BY c.is_default DESC, c.id LIMIT 1;
      IF v_default_cal IS NOT NULL AND EXISTS (
           SELECT 1 FROM public.calendar_acls
            WHERE calendar_id = v_default_cal AND user_id = p_viewer_id) THEN
        v_default_cal := NULL;
      END IF;
    END IF;
  END IF;

  FOR v_row IN
    WITH visible AS MATERIALIZED (
      SELECT c.id, coalesce(a.permission, v_default_level) AS grant_level
        FROM public.calendars c
        LEFT JOIN public.calendar_acls a ON a.calendar_id = c.id AND a.user_id = p_viewer_id
       WHERE c.mailbox_id = v_owner_mbox
         AND (a.permission IN ('freebusy','read','write','admin') OR c.id = v_default_cal)
    )
    SELECT ce.*, occurrence.starts_at, occurrence.ends_at, c.grant_level
      FROM visible c
      CROSS JOIN LATERAL (
        -- Unbounded reads retain the stored master/override representation.
        SELECT e.id, e.start_at, e.end_at FROM public.calendar_events e
         WHERE e.calendar_id = c.id AND (p_after IS NULL OR p_before IS NULL)
           AND (p_after IS NULL OR e.end_at > p_after)
           AND (p_before IS NULL OR e.start_at < p_before)
        UNION ALL
        SELECT o.event_id, o.occ_start, o.occ_end
          FROM public.calendar_event_occurrences(c.id, p_after, p_before) o
         WHERE p_after IS NOT NULL AND p_before IS NOT NULL
      ) AS occurrence(event_id, starts_at, ends_at)
      JOIN public.calendar_events ce ON ce.calendar_id = c.id AND ce.id = occurrence.event_id
     WHERE ce.status <> 'cancelled'
    ORDER BY occurrence.starts_at, ce.id
  LOOP
    IF NOT public.calendar_valid_timezone(v_row.timezone) THEN
      RAISE EXCEPTION 'Invalid calendar time zone' USING ERRCODE = '22023';
    END IF;
    -- SECURITY (redaction contract): a non-owner shared-calendar viewer sees
    -- only a 'Busy' block for (a) a freebusy grant OR (b) a PRIVATE/CONFIDENTIAL
    -- event, REGARDLESS of grant level — a `read`+ viewer must NOT see a private
    -- event's title/location/description/rrule. This is the ONLY non-owner event
    -- detail path; ANY new non-owner read path MUST redact the same way.
    v_fb_only := (v_row.grant_level = 'freebusy')
              OR (v_row.classification <> 'PUBLIC');
    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'calendarId', v_row.calendar_id::TEXT,
      'isReadOnly', v_fb_only OR v_row.grant_level NOT IN ('write','admin'),
      'start', v_row.starts_at,
      'end', v_row.ends_at,
      'isAllDay', v_row.all_day,
      'timeZone', v_row.timezone,
      'status', v_row.status,
      -- Redaction gate: freebusy grants expose only the time block.
      'title', CASE WHEN v_fb_only THEN 'Busy' ELSE v_row.title END,
      'location', CASE WHEN v_fb_only THEN NULL ELSE v_row.location END,
      'description', CASE WHEN v_fb_only THEN NULL ELSE v_row.description END,
      'recurrenceRule', CASE WHEN v_fb_only THEN NULL ELSE v_row.rrule END
    );
  END LOOP;

  RETURN jsonb_build_object(
    'accountId', p_viewer_id::TEXT,
    'ownerEmail', p_owner_email,
    'list', v_result
  );
EXCEPTION WHEN invalid_parameter_value OR invalid_datetime_format OR datetime_field_overflow THEN
  RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid shared calendar timing');
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

SELECT public.apply_worker_ownership('public.jmap_calendar_event_get_shared(bigint,text,timestamptz,timestamptz)'::regprocedure);

-- jmap_calendar_share_get: list the grants on a calendar the account owns.
CREATE OR REPLACE FUNCTION jmap_calendar_share_get(
  p_mailbox_id  BIGINT,
  p_calendar_id BIGINT
) RETURNS JSONB AS $$
DECLARE
  v_result JSONB := '[]'::JSONB;
  v_row    RECORD;
BEGIN
  IF NOT public.rls_caller_is_privileged()
     AND NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
    RAISE EXCEPTION 'Calendar not found in this account'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","calendar_id":"' || p_calendar_id || '"}';
  END IF;

  -- Ownership: the calendar must belong to the account's mailbox.
  IF NOT EXISTS (
    SELECT 1 FROM public.calendars WHERE id = p_calendar_id AND mailbox_id = p_mailbox_id
  ) THEN
    RAISE EXCEPTION 'Calendar not found in this account'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","calendar_id":"' || p_calendar_id || '"}';
  END IF;

  FOR v_row IN
    SELECT a.permission, u.email, u.display_name
    FROM public.calendar_acls a
    JOIN public.users u ON u.id = a.user_id
    WHERE a.calendar_id = p_calendar_id
    ORDER BY u.email
  LOOP
    v_result := v_result || jsonb_build_object(
      'userEmail', v_row.email,
      'name', v_row.display_name,
      'level', v_row.permission
    );
  END LOOP;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'calendarId', p_calendar_id::TEXT,
    'list', v_result
  );
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

SELECT public.apply_worker_ownership('public.jmap_calendar_share_get(bigint,bigint)'::regprocedure);

-- jmap_calendar_share_set: grant/revoke calendar_acls rows. Only the calendar owner (the
-- account whose mailbox owns it) or a viewer holding an 'admin' grant may change shares.
--   p_grants  = [{userEmail, level}]   level ∈ {freebusy,read,write,admin}
--   p_revokes = [{userEmail}]
CREATE OR REPLACE FUNCTION jmap_calendar_share_set(
  p_mailbox_id  BIGINT,
  p_calendar_id BIGINT,
  p_grants      JSONB DEFAULT '[]'::JSONB,
  p_revokes     JSONB DEFAULT '[]'::JSONB
) RETURNS JSONB AS $$
DECLARE
  v_owner_mbox  BIGINT;
  v_owner_uid   BIGINT;
  v_caller_uid  BIGINT;
  v_is_owner    BOOLEAN := FALSE;
  v_is_admin    BOOLEAN := FALSE;
  v_changes     JSONB;
  v_target_uid  BIGINT;
  v_target_uids BIGINT[];
  v_level       TEXT;
  v_prev_level  TEXT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Not authorized to manage shares on this calendar'
        USING ERRCODE = 'BZ001',
              HINT = '{"type":"forbidden","calendar_id":"' || p_calendar_id || '"}';
    END IF;
  END IF;

  SELECT mailbox_id INTO v_owner_mbox FROM public.calendars WHERE id = p_calendar_id;
  IF v_owner_mbox IS NULL THEN
    RAISE EXCEPTION 'Calendar not found'
      USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
  END IF;

  -- Canonical lock order: users (ORDER BY id) -> mailboxes (ORDER BY id) -> calendars.
  -- Resolve aliases once for both locking and mutation. Last valid grant
  -- wins for each user, then an explicit revoke takes precedence.
  SELECT array_agg(DISTINCT ri.user_id ORDER BY ri.user_id),
         jsonb_object_agg(ri.user_id::text, req.level ORDER BY req.revoking, req.ord)
    INTO v_target_uids, v_changes
  FROM (
    SELECT g->>'userEmail' AS email, g->>'level' AS level, false AS revoking, ord
      FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_grants) = 'array' THEN p_grants ELSE '[]'::JSONB END)
           WITH ORDINALITY AS grants(g, ord)
     WHERE g->>'level' IN ('freebusy', 'read', 'write', 'admin')
    UNION ALL
    SELECT r->>'userEmail', NULL::text, true, ord
      FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_revokes) = 'array' THEN p_revokes ELSE '[]'::JSONB END)
           WITH ORDINALITY AS revokes(r, ord)
  ) req
  CROSS JOIN LATERAL public.resolve_identity(req.email) ri
  WHERE ri.user_id IS NOT NULL;

  IF v_target_uids IS NOT NULL THEN
    PERFORM 1 FROM public.users WHERE id = ANY(v_target_uids) ORDER BY id FOR KEY SHARE;
  END IF;

  PERFORM 1 FROM public.mailboxes WHERE id IN (p_mailbox_id, v_owner_mbox) ORDER BY id FOR KEY SHARE;

  SELECT mailbox_id INTO v_owner_mbox FROM public.calendars WHERE id = p_calendar_id FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found'
      USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
  END IF;

  -- Owner = the account's mailbox owns the calendar. Re-checked under lock.
  v_is_owner := (v_owner_mbox = p_mailbox_id);

  -- Admin grantee: the caller's user holds an 'admin' grant on this calendar.
  -- Resolve the user behind the caller's mailbox via the one resolver seam
  -- (ADR-003), not a hand-join of `mailboxes`. NULL (shared mailbox) → no admin
  -- grant, identical to the prior hand-join.
  SELECT user_id INTO v_owner_uid FROM public.mailboxes WHERE id = v_owner_mbox;
  SELECT user_id INTO v_caller_uid FROM account_scope(p_mailbox_id);
  IF v_caller_uid IS NOT NULL THEN
    v_is_admin := EXISTS (
      SELECT 1 FROM public.calendar_acls
      WHERE calendar_id = p_calendar_id AND user_id = v_caller_uid AND permission = 'admin'
    );
  END IF;

  IF (v_is_owner OR v_is_admin) IS NOT TRUE THEN
    RAISE EXCEPTION 'Not authorized to manage shares on this calendar'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","calendar_id":"' || p_calendar_id || '"}';
  END IF;

  -- emit_scope_revoked checks live admin authority. Process the caller
  -- last across BOTH input arrays, including a grant followed by a revoke.
  FOR v_target_uid, v_level IN
    SELECT key::bigint, value FROM jsonb_each_text(v_changes)
     ORDER BY (key::bigint = v_caller_uid), key::bigint
  LOOP
    SELECT permission INTO v_prev_level
      FROM public.calendar_acls
     WHERE calendar_id = p_calendar_id AND user_id = v_target_uid;
    IF v_prev_level IS NOT NULL AND v_target_uid IS DISTINCT FROM v_owner_uid
       AND (v_level IS NULL OR
            array_position(ARRAY['freebusy','read','write','admin'], v_level)
            < array_position(ARRAY['freebusy','read','write','admin'], v_prev_level)) THEN
      PERFORM public.emit_scope_revoked(
        v_target_uid, 'mailbox', v_owner_mbox, 'calendar_share_revoked', NULL
      );
    END IF;
    IF v_level IS NULL THEN
      DELETE FROM public.calendar_acls WHERE calendar_id = p_calendar_id AND user_id = v_target_uid;
    ELSE
      INSERT INTO public.calendar_acls (calendar_id, user_id, permission)
      VALUES (p_calendar_id, v_target_uid, v_level)
      ON CONFLICT (calendar_id, user_id) DO UPDATE SET permission = EXCLUDED.permission;
    END IF;
  END LOOP;

  -- Reflect whether any grant remains on is_shared (the business UPDATE); the
  -- jmap_state bump + push route through the calendar seam (no event) below.
  UPDATE public.calendars
  SET is_shared = EXISTS (SELECT 1 FROM public.calendar_acls WHERE calendar_id = p_calendar_id),
      updated_at = now()
  WHERE id = p_calendar_id AND mailbox_id = v_owner_mbox;

  -- Bump calendars.jmap_state (scoped to the owner mailbox) + push
  -- {event:'calendar_shared', calendar_id} on calendar:{owner_mailbox_id}.
  PERFORM notify_calendar_state(v_owner_mbox, NULL, p_calendar_id, 'calendar_shared');

  RETURN jsonb_build_object(
    'ok', TRUE,
    'calendarId', p_calendar_id::TEXT,
    'newState', (SELECT jmap_state FROM public.calendars WHERE id = p_calendar_id)::TEXT
  );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

SELECT public.apply_worker_ownership('public.jmap_calendar_share_set(bigint,bigint,jsonb,jsonb)'::regprocedure);

-- sql/reducers/jmap_calendar.sql
CREATE OR REPLACE FUNCTION jmap_calendar_event_set_create_with_replace(
  p_mailbox_id  BIGINT,
  p_actor_id    BIGINT,
  p_actor_email TEXT,
  p_creates     JSONB,
  p_replace_map JSONB
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY INVOKER
AS $$
DECLARE
  v_key             TEXT;
  v_obj             JSONB;
  v_calendar_id     BIGINT;
  v_event_id        BIGINT;
  v_uid             TEXT;
  v_created         JSONB := '{}'::JSONB;
  v_notCreated      JSONB := '{}'::JSONB;
  v_old_state       BIGINT;
  v_new_state       BIGINT;
  v_attendee        JSONB;
  v_delegated_from  TEXT;
  v_delegator_mbox  BIGINT;
  v_delegator_user  BIGINT;
  v_delegator_name  TEXT;
  v_rrule_err       TEXT;
  v_has_replace_map BOOLEAN := FALSE;
  v_replace_cal_id  BIGINT;
  v_replace_by_uid  JSONB := '{}'::JSONB;
  v_consumed_uids   JSONB := '{}'::JSONB;
  v_guc_actor_txt   TEXT;
  v_guc_mailbox_txt TEXT;
  v_map_uid         TEXT;
  v_map_ids         JSONB;
  v_orig_ids        BIGINT[];
  v_in_delete_phase BOOLEAN;
  v_did_replace     BOOLEAN;
BEGIN
  IF p_replace_map IS NOT NULL AND p_replace_map <> '{}'::JSONB THEN
    IF jsonb_typeof(p_replace_map) <> 'object' THEN
      RAISE EXCEPTION 'Invalid replacement plan'
        USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
    END IF;

    v_guc_actor_txt := NULLIF(current_setting('app.current_user_id', TRUE), '');
    v_guc_mailbox_txt := NULLIF(current_setting('app.current_mailbox_id', TRUE), '');
    IF v_guc_actor_txt IS NULL
       OR v_guc_mailbox_txt IS NULL
       OR v_guc_actor_txt !~ '^[0-9]{1,18}$'
       OR v_guc_mailbox_txt !~ '^[0-9]{1,18}$'
       OR p_actor_id IS DISTINCT FROM v_guc_actor_txt::BIGINT
       OR p_mailbox_id IS DISTINCT FROM v_guc_mailbox_txt::BIGINT THEN
      RAISE EXCEPTION 'Replacement requires matching authenticated actor and mailbox scope'
        USING ERRCODE = 'BZ113', HINT = '{"type":"forbidden"}';
    END IF;

    PERFORM 1 FROM mailboxes
    WHERE id = p_mailbox_id
      AND user_id = p_actor_id
      AND type = 'personal';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Replacement requires verified personal mailbox ownership'
        USING ERRCODE = 'BZ113', HINT = '{"type":"forbidden"}';
    END IF;

    IF (SELECT count(*) FROM jsonb_object_keys(p_replace_map)) <> 2
       OR NOT (p_replace_map ? 'calendarId')
       OR NOT (p_replace_map ? 'byUid')
       OR jsonb_typeof(p_replace_map->'calendarId') NOT IN ('number', 'string')
       OR (p_replace_map->>'calendarId') !~ '^[0-9]{1,18}$'
       OR (p_replace_map->>'calendarId')::BIGINT <= 0
       OR jsonb_typeof(p_replace_map->'byUid') <> 'object' THEN
      RAISE EXCEPTION 'Invalid replacement plan structure'
        USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
    END IF;

    v_replace_cal_id := (p_replace_map->>'calendarId')::BIGINT;
    v_replace_by_uid := p_replace_map->'byUid';

    PERFORM 1 FROM calendars
    WHERE id = v_replace_cal_id
      AND mailbox_id = p_mailbox_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar not found or not owned'
        USING ERRCODE = 'BZ113',
              HINT = jsonb_build_object('type', 'notFound', 'calendar_id', v_replace_cal_id)::TEXT;
    END IF;

    FOR v_map_uid, v_map_ids IN SELECT * FROM jsonb_each(v_replace_by_uid)
    LOOP
      IF v_map_uid = ''
         OR jsonb_typeof(v_map_ids) <> 'array'
         OR jsonb_array_length(v_map_ids) = 0
         OR EXISTS (
           SELECT 1 FROM jsonb_array_elements(v_map_ids) AS e(val)
           WHERE jsonb_typeof(e.val) NOT IN ('number', 'string')
              OR (e.val #>> '{}') !~ '^[0-9]{1,18}$'
              OR (e.val #>> '{}')::BIGINT <= 0
         ) THEN
        RAISE EXCEPTION 'Invalid replacement ID group'
          USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
      END IF;
    END LOOP;

    v_has_replace_map := TRUE;
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  PERFORM 1 FROM calendars
  WHERE mailbox_id = p_mailbox_id
    AND (
      (v_has_replace_map AND id = v_replace_cal_id)
      OR id IN (
        SELECT CASE WHEN (e.obj->>'calendarId') ~ '^[0-9]{1,18}$'
          THEN (e.obj->>'calendarId')::BIGINT END
        FROM jsonb_each(COALESCE(p_creates, '{}'::JSONB)) e(k, obj)
      )
      OR (
        is_default = TRUE
        AND EXISTS (
          SELECT 1 FROM jsonb_each(COALESCE(p_creates, '{}'::JSONB)) e(k, obj)
          WHERE NULLIF(e.obj->>'calendarId', '') IS NULL
        )
      )
    )
  ORDER BY id FOR NO KEY UPDATE;
  v_old_state := entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    v_in_delete_phase := FALSE;
    v_did_replace := FALSE;
    BEGIN
      v_calendar_id := COALESCE((v_obj->>'calendarId')::BIGINT,
        (SELECT id FROM calendars WHERE mailbox_id = p_mailbox_id AND is_default = TRUE LIMIT 1));

      IF v_calendar_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'No default calendar'));
        CONTINUE;
      END IF;

      -- Verify calendar belongs to this account and lock before inserting event
      PERFORM 1 FROM calendars WHERE id = v_calendar_id AND mailbox_id = p_mailbox_id FOR NO KEY UPDATE;
      IF NOT FOUND THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Calendar not found'));
        CONTINUE;
      END IF;

      -- Check calendar delegation when delegatedFrom is set
      v_delegated_from := v_obj->>'delegatedFrom';
      IF v_delegated_from IS NOT NULL AND v_delegated_from != '' THEN
        -- Resolve the delegator by ANY of their addresses (primary ∪ alias ∪ UPN)
        -- through the one address-aware seam (ADR-004) — a delegator addressed by
        -- an alias or UPN previously failed as "Delegator not found". The resolved
        -- person also supplies organizer_name below (no second email-only lookup).
        SELECT ri.primary_mailbox, ri.user_id INTO v_delegator_mbox, v_delegator_user
        FROM resolve_identity(v_delegated_from) ri;

        IF v_delegator_mbox IS NULL THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'invalidArguments', 'description', 'Delegator not found'));
          CONTINUE;
        END IF;

        SELECT display_name INTO v_delegator_name FROM users WHERE id = v_delegator_user;

        -- Verify actor has send_as or full_access delegation on delegator's mailbox
        IF NOT EXISTS (
          SELECT 1 FROM mailbox_delegates
          WHERE mailbox_id = v_delegator_mbox
            AND user_id = p_actor_id
            AND permission IN ('send_as', 'full_access')
        ) THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'forbidden', 'description', 'Not authorized to send on behalf of ' || v_delegated_from));
          CONTINUE;
        END IF;
      END IF;

      -- Reject unsupported RRULE frequencies / sub-day / Easter parts at create time.
      v_rrule_err := validate_rrule(v_obj->>'recurrenceRule');
      IF v_rrule_err IS NOT NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err));
        CONTINUE;
      END IF;

      IF NOT public.calendar_valid_timezone(v_obj->>'timeZone') THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone'));
        CONTINUE;
      END IF;

      v_uid := COALESCE(v_obj->>'uid', gen_random_uuid()::TEXT);

      IF v_has_replace_map
         AND v_calendar_id = v_replace_cal_id
         AND (v_replace_by_uid ? v_uid)
         AND NOT (v_consumed_uids ? v_uid) THEN
        v_orig_ids := ARRAY(
          SELECT (e.val #>> '{}')::BIGINT
          FROM jsonb_array_elements(v_replace_by_uid->v_uid) AS e(val)
        );
        v_in_delete_phase := TRUE;
        DELETE FROM calendar_events ce
        USING calendars c
        WHERE ce.calendar_id = c.id
          AND c.id = v_replace_cal_id
          AND c.mailbox_id = p_mailbox_id
          AND ce.uid = v_uid
          AND ce.id = ANY(v_orig_ids);
        v_in_delete_phase := FALSE;
        v_did_replace := TRUE;
      END IF;

      INSERT INTO calendar_events (
        calendar_id, uid, title, description, location, color,
        start_at, end_at, all_day, timezone, status, transp, classification,
        valarm, rrule, organizer_email, organizer_name, sequence, etag, jmap_state
      ) VALUES (
        v_calendar_id,
        v_uid,
        COALESCE(v_obj->>'title', 'Untitled'),
        v_obj->>'description',
        v_obj->>'location',
        v_obj->>'color',
        COALESCE((v_obj->>'start')::TIMESTAMPTZ, now()),
        COALESCE((v_obj->>'end')::TIMESTAMPTZ, now() + interval '1 hour'),
        COALESCE((v_obj->>'isAllDay')::BOOL, FALSE),
        COALESCE(NULLIF(v_obj->>'timeZone', ''), 'UTC'),
        COALESCE(v_obj->>'status', 'confirmed'),
        -- freeBusyStatus: 'free' → TRANSPARENT; anything else (incl. absent) → OPAQUE/busy.
        CASE WHEN v_obj->>'freeBusyStatus' = 'free' THEN 'TRANSPARENT' ELSE 'OPAQUE' END,
        -- privacy (RFC 8984) → iCal CLASS: private→PRIVATE, secret→CONFIDENTIAL, else PUBLIC.
        CASE v_obj->>'privacy' WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END,
        -- valarm (RFC 8984 alerts): the client sends an array of {trigger:<ISO>, action}
        -- with ABSOLUTE trigger instants; scan_due_reminders() enqueues each element whose
        -- trigger has passed. Stored verbatim as jsonb (NULL when absent).
        v_obj->'valarm',
        v_obj->>'recurrenceRule',
        CASE WHEN v_delegated_from IS NOT NULL AND v_delegated_from != '' THEN v_delegated_from
             ELSE NULLIF(v_obj->'organizer'->>'email', '') END,
        -- organizer_name from the address-aware-resolved delegator (set above),
        -- not a second users.email-only lookup that would miss an alias/UPN.
        CASE WHEN v_delegated_from IS NOT NULL AND v_delegated_from != '' THEN v_delegator_name
             ELSE NULLIF(v_obj->'organizer'->>'name', '') END,
        COALESCE((v_obj->>'sequence')::INT, 0),
        generate_etag(),
        -- Per-row jmap_state must be monotonic within the mailbox: a literal 1 does
        -- not advance MAX(calendar_events.jmap_state) once the mailbox holds events
        -- past state 1 (event_query/itip read that MAX), so a state-polling reader
        -- would miss the create. Stamp MAX+1 (mirrors the jmap_task create fix).
        (SELECT COALESCE(MAX(ce2.jmap_state), 0) + 1
           FROM calendar_events ce2
           JOIN calendars c2 ON c2.id = ce2.calendar_id
          WHERE c2.mailbox_id = p_mailbox_id)
      )
      RETURNING id INTO v_event_id;

      -- Insert attendees if provided
      IF jsonb_typeof(v_obj->'attendees') = 'array' THEN
        FOR v_attendee IN SELECT * FROM jsonb_array_elements(v_obj->'attendees')
        LOOP
          INSERT INTO event_attendees (event_id, email, name, role, status, rsvp)
          VALUES (
            v_event_id,
            v_attendee->>'email',
            v_attendee->>'name',
            COALESCE(v_attendee->>'role', 'required'),
            COALESCE(v_attendee->>'participationStatus', 'needs-action'),
            COALESCE((v_attendee->>'expectReply')::BOOL, TRUE)
          );
        END LOOP;
      END IF;

      -- Bump calendars.jmap_state + push on 'calendar:{mailbox_id}' through the
      -- calendar seam (the JMAP path owns the calendar, so p_mailbox_id is the
      -- owner mailbox here).
      PERFORM notify_calendar_state(p_mailbox_id, v_event_id, v_calendar_id, 'event_created');

      IF v_did_replace THEN
        v_consumed_uids := v_consumed_uids || jsonb_build_object(v_uid, TRUE);
      END IF;

      v_created := v_created || jsonb_build_object(v_key, v_event_id::TEXT);
    EXCEPTION
      WHEN deadlock_detected OR query_canceled OR transaction_rollback THEN
        RAISE;
      WHEN OTHERS THEN
        IF v_in_delete_phase THEN
          RAISE;
        END IF;
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'creation failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$;

REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_create_with_replace(bigint, bigint, text, jsonb, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_create_with_replace(bigint, bigint, text, jsonb, jsonb) TO setjoin_app, setjoin_worker;

-- sql/reducers/jmap_calendar.sql
CREATE OR REPLACE FUNCTION jmap_calendar_event_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_old_state   BIGINT;
  v_new_state   BIGINT;
  v_event_cal_id BIGINT;
  v_rrule_err   TEXT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  PERFORM 1 FROM calendars
  WHERE mailbox_id = p_mailbox_id
    AND id IN (
      SELECT DISTINCT ce.calendar_id
      FROM calendar_events ce
      WHERE ce.id IN (
        SELECT CASE WHEN k ~ '^[0-9]{1,18}$' THEN k::BIGINT END
        FROM jsonb_object_keys(COALESCE(p_updates, '{}'::JSONB)) AS k
      )
    )
  ORDER BY id FOR NO KEY UPDATE;
  v_old_state := entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      IF v_patch ? 'recurrenceRule' THEN
        v_rrule_err := validate_rrule(v_patch->>'recurrenceRule');
        IF v_rrule_err IS NOT NULL THEN
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err));
          CONTINUE;
        END IF;
      END IF;

      IF v_patch ? 'timeZone' AND NOT public.calendar_valid_timezone(v_patch->>'timeZone') THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone'));
        CONTINUE;
      END IF;

      SELECT ce.calendar_id INTO v_event_cal_id
      FROM calendar_events ce
      JOIN calendars c ON c.id = ce.calendar_id
      WHERE ce.id = v_id AND c.mailbox_id = p_mailbox_id;

      IF v_event_cal_id IS NOT NULL THEN
        PERFORM 1 FROM calendars WHERE id = v_event_cal_id AND mailbox_id = p_mailbox_id FOR NO KEY UPDATE;
        IF FOUND THEN
          UPDATE calendar_events ce SET
            title = COALESCE(v_patch->>'title', ce.title),
            description = COALESCE(v_patch->>'description', ce.description),
            location = COALESCE(v_patch->>'location', ce.location),
            color = COALESCE(v_patch->>'color', ce.color),
            start_at = COALESCE((v_patch->>'start')::TIMESTAMPTZ, ce.start_at),
            end_at = COALESCE((v_patch->>'end')::TIMESTAMPTZ, ce.end_at),
            all_day = COALESCE((v_patch->>'isAllDay')::BOOL, ce.all_day),
            timezone = CASE WHEN v_patch->>'timeZone' = '' THEN 'UTC'
                            ELSE COALESCE(v_patch->>'timeZone', ce.timezone) END,
            status = COALESCE(v_patch->>'status', ce.status),
            -- freeBusyStatus patch-present guard: only touch transp when the key is
            -- present (an unrelated update keeps the existing value). 'tentative' is
            -- driven by status, not transp, so it maps to OPAQUE here.
            transp = CASE WHEN v_patch ? 'freeBusyStatus'
              THEN (CASE WHEN v_patch->>'freeBusyStatus' = 'free' THEN 'TRANSPARENT' ELSE 'OPAQUE' END)
              ELSE ce.transp END,
            -- privacy patch-present guard: only touch classification when the key is present.
            classification = CASE WHEN v_patch ? 'privacy'
              THEN (CASE v_patch->>'privacy' WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END)
              ELSE ce.classification END,
            -- valarm patch-present guard: the client recomputes the absolute trigger on every
            -- edit (a start-time change must move the reminder), so an event edit always resends
            -- valarm; an unrelated patch (no 'valarm' key) keeps the existing reminder.
            valarm = CASE WHEN v_patch ? 'valarm' THEN v_patch->'valarm' ELSE ce.valarm END,
            -- Meet B1 Task 16 calendar hook: the ONLY client-reachable write to
            -- is_meeting/meeting_url is a {"isMeeting":false} patch, clearing
            -- both — design #15's "unchecking the toggle clears the event's
            -- is_meeting/meeting_url only; the meeting row survives (no delete
            -- route exists)". The client never sends isMeeting:true — that flag
            -- is set exclusively by meeting_create.sql's own stamp, never by
            -- this generic patch route, so a client can't spoof is_meeting=true
            -- for an event with no backing meeting.
            is_meeting = CASE WHEN v_patch ? 'isMeeting' AND NOT (v_patch->>'isMeeting')::bool
              THEN false ELSE ce.is_meeting END,
            meeting_url = CASE WHEN v_patch ? 'isMeeting' AND NOT (v_patch->>'isMeeting')::bool
              THEN NULL ELSE ce.meeting_url END,
            organizer_email = CASE WHEN v_patch ? 'organizer'
              THEN NULLIF(v_patch->'organizer'->>'email', '') ELSE ce.organizer_email END,
            organizer_name = CASE WHEN v_patch ? 'organizer'
              THEN NULLIF(v_patch->'organizer'->>'name', '') ELSE ce.organizer_name END,
            sequence = COALESCE((v_patch->>'sequence')::INT, ce.sequence),
            updated_at = now(),
            jmap_state = ce.jmap_state + 1,
            etag = generate_etag()
          WHERE ce.id = v_id AND ce.calendar_id = v_event_cal_id;

          IF FOUND THEN
            PERFORM notify_calendar_state(p_mailbox_id, v_id, v_event_cal_id, 'event_updated');
          END IF;
        END IF;
      END IF;

      v_updated := v_updated || to_jsonb(v_id);
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_update(bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_update(bigint,jsonb) TO setjoin_app, setjoin_worker;

-- sql/reducers/calendar_recurrence.sql
-- calendar_recurrence.sql — occurrence/following/series edit of a recurring event.

-- jmap_calendar_event_set_occurrence: edit OR delete one occurrence, this-and-following,
-- or the whole series of a recurring (master) event, using the existing exception model
-- (recurrence_override + exdate on the master). Atomic; bumps the calendar jmap_state
-- and pushes on calendar:{mailbox_id}.
--
--   p_scope = 'this'      → upsert (ON CONFLICT against the pre-existing
--                           calendar_events_calendar_id_uid_recurrence_key unique
--                           constraint) an override event for p_recurrence_id, append
--                           the occurrence to the master exdate. Master unchanged
--                           otherwise. p_patch = {"excluded":true} deletes the
--                           occurrence instead: exdate still gains the slot, but no
--                           override row is created/kept.
--   p_scope = 'following' → UNTIL-split the master at (p_recurrence_id - 1s) and create a
--                           new master starting at p_recurrence_id carrying the patch.
--                           {"excluded":true} truncates the master's rrule the same way
--                           but creates no tail master, and drops any detached
--                           occurrences/exdates at or after the cut (they no longer
--                           belong to any recurrence).
--   p_scope = 'series'    → patch the master row in place. {"excluded":true} destroys
--                           the whole series (master + all override siblings) — the
--                           same orphan-free cleanup jmap_calendar_event_set_destroy
--                           performs for a direct destroy of a recurring master.
--
-- Shared edits require a live explicit grant on this calendar and a verified
-- primary actor. Only inbound workers can supply organizer sequence numbers.
DROP FUNCTION IF EXISTS jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb);
CREATE OR REPLACE FUNCTION jmap_calendar_event_set_occurrence(
  p_mailbox_id     BIGINT,
  p_master_id      BIGINT,
  p_recurrence_id  TIMESTAMPTZ,
  p_scope          TEXT,
  p_patch          JSONB DEFAULT '{}'::JSONB,
  p_actor_user_id  BIGINT DEFAULT NULL,
  p_explicit_sequence INT DEFAULT NULL,
  p_suppress_invite BOOLEAN DEFAULT FALSE
) RETURNS JSONB SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_master      public.calendar_events%ROWTYPE;
  v_override    public.calendar_events%ROWTYPE;
  v_before      public.calendar_events%ROWTYPE;
  v_next        public.calendar_events%ROWTYPE;
  v_owner_mbox  bigint;
  v_actor       bigint := nullif(current_setting('app.current_user_id', true), '')::bigint;
  v_sent_by     text;
  v_next_seq    integer;
  v_cancelled   boolean;
  v_cancel_seq  integer;
  v_calendar_id BIGINT;
  v_new_id      BIGINT;
  v_new_rrule   TEXT;
  v_new_state   BIGINT;
  v_excluded    BOOLEAN;
  v_event_name  TEXT := 'event_updated';
  v_new_uid     TEXT;
  v_attendees   JSONB;
  v_invite_payload JSONB;
  v_rrule_err   TEXT;
BEGIN
  IF p_mailbox_id IS NULL OR p_scope IS NULL OR p_recurrence_id IS NULL OR p_scope NOT IN ('this', 'following', 'series') THEN
    RETURN jsonb_build_object('type', 'invalidArguments',
      'description', 'scope must be this, following, or series');
  END IF;

  IF NOT public.rls_caller_is_privileged() AND
     (public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE
      OR p_explicit_sequence IS NOT NULL OR p_suppress_invite IS DISTINCT FROM false
      OR (p_actor_user_id IS NOT NULL AND p_actor_user_id IS DISTINCT FROM v_actor)) THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  IF p_explicit_sequence IS NOT NULL AND
     (p_explicit_sequence NOT BETWEEN 0 AND 2147483646 OR p_suppress_invite IS NOT TRUE
      OR p_scope <> 'this') THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid occurrence sequence');
  END IF;
  v_actor := coalesce(p_actor_user_id, v_actor);
  SELECT c.id, c.mailbox_id INTO v_calendar_id, v_owner_mbox
    FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id
   WHERE ce.id = p_master_id AND ce.recurrence_override IS NULL
     AND (c.mailbox_id = p_mailbox_id OR (p_scope = 'this' AND ce.classification = 'PUBLIC'
       AND EXISTS (SELECT 1 FROM public.calendar_acls a WHERE a.calendar_id = c.id
                    AND a.user_id = v_actor AND a.permission IN ('write','admin'))));

  PERFORM 1 FROM public.mailboxes WHERE id IN (p_mailbox_id, v_owner_mbox) ORDER BY id FOR KEY SHARE;
  PERFORM 1 FROM public.calendars WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Recurring master event not found in this account'
      USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
  END IF;
  IF v_owner_mbox <> p_mailbox_id THEN
    SELECT m.email INTO v_sent_by
      FROM public.mailboxes m JOIN public.calendar_acls a ON a.user_id = m.user_id
     WHERE m.id = p_mailbox_id AND m.is_primary AND m.enabled AND m.user_id = v_actor
       AND a.calendar_id = v_calendar_id AND a.permission IN ('write','admin')
     FOR SHARE OF a;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
  END IF;

  SELECT ce.* INTO v_master
  FROM public.calendar_events ce
  WHERE ce.id = p_master_id
    AND ce.calendar_id = v_calendar_id
    AND ce.recurrence_override IS NULL
    AND (v_owner_mbox = p_mailbox_id OR ce.classification = 'PUBLIC')
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Recurring master event not found in this account'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","master_id":"' || p_master_id || '"}';
  END IF;

  PERFORM 1 FROM public.calendar_events
  WHERE calendar_id = v_calendar_id
    AND uid = v_master.uid
    AND id <> p_master_id
  ORDER BY id FOR UPDATE;

  v_excluded := COALESCE((p_patch->>'excluded')::BOOLEAN, FALSE);

  IF NOT public.calendar_valid_timezone(v_master.timezone)
     OR NOT public.calendar_valid_timezone(p_patch->>'timeZone') THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone');
  END IF;
  IF p_patch->>'timeZone' = '' THEN
    p_patch := p_patch || '{"timeZone":"UTC"}'::jsonb;
  END IF;

  -- BZ123: reject a recurrence id that is not a real occurrence of this series —
  -- a typo or a timezone-shifted instant from the client would otherwise silently
  -- create/exclude a phantom slot. Valid when it's an RDATE, an EXDATE already
  -- recorded, an existing detached override, or a real expand_recurrence slot.
  IF NOT (
    p_recurrence_id = ANY(coalesce(v_master.rdate, '{}'))
    OR p_recurrence_id = ANY(coalesce(v_master.exdate, '{}'))
    OR EXISTS (SELECT 1 FROM public.calendar_events WHERE calendar_id = v_calendar_id
               AND uid = v_master.uid AND recurrence_override = p_recurrence_id)
    OR (v_master.rrule IS NOT NULL AND EXISTS (
      SELECT 1 FROM expand_recurrence_tz(v_master.start_at, v_master.end_at, v_master.rrule,
        p_recurrence_id, p_recurrence_id + interval '1 second', v_master.timezone)
       WHERE occ_start = p_recurrence_id))
  ) THEN
    RAISE EXCEPTION 'recurrenceId % is not an occurrence of event %', p_recurrence_id, p_master_id
      USING ERRCODE = 'BZ123',
            HINT = '{"type":"invalidArguments"}';
  END IF;

  IF p_scope = 'this' THEN
    SELECT * INTO v_override FROM public.calendar_events
     WHERE calendar_id = v_calendar_id AND uid = v_master.uid AND recurrence_override = p_recurrence_id;
    IF v_sent_by IS NOT NULL AND v_override.classification <> 'PUBLIC' THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
    v_cancelled := v_override.id IS NULL AND p_recurrence_id = ANY(coalesce(v_master.exdate, '{}'));
    -- A cancellation belongs to this instant, never to the series. The
    -- master lock protects both the EXDATE and the matching audit entry.
    IF v_cancelled THEN
      SELECT max((a.details->>'sequence')::integer) INTO v_cancel_seq
        FROM public.mailbox_audit_log a
       WHERE a.mailbox_id = v_owner_mbox AND a.action = 'calendar_occurrence_cancelled'
         AND a.details @> jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id,
                                             'originalEpoch', extract(epoch FROM p_recurrence_id));
      -- Imported EXDATE or expired evidence cannot authorize resurrection.
      IF p_explicit_sequence IS NOT NULL AND v_cancel_seq IS NULL AND NOT v_excluded THEN
        RETURN jsonb_build_object('ignored', true, 'reason', 'cancelled_occurrence');
      END IF;
    END IF;
    v_next_seq := greatest(v_master.sequence, v_override.sequence, v_cancel_seq);
    IF p_explicit_sequence IS NOT NULL AND
       (p_explicit_sequence < v_next_seq OR (NOT v_excluded AND
        (p_explicit_sequence <= v_override.sequence OR p_explicit_sequence <= v_cancel_seq))) THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'stale_sequence');
    END IF;

    IF v_override.id IS NULL THEN
      v_before := v_master;
      v_before.start_at := p_recurrence_id;
      v_before.end_at := p_recurrence_id + (v_master.end_at - v_master.start_at);
    ELSE
      v_before := v_override;
    END IF;
    v_next := v_before;
    IF NOT v_excluded THEN
      v_next.title := coalesce(p_patch->>'title', v_before.title);
      v_next.description := coalesce(p_patch->>'description', v_before.description);
      v_next.location := coalesce(p_patch->>'location', v_before.location);
      v_next.start_at := coalesce((p_patch->>'start')::timestamptz, v_before.start_at);
      v_next.end_at := coalesce((p_patch->>'end')::timestamptz, v_before.end_at);
      v_next.all_day := coalesce((p_patch->>'isAllDay')::boolean, v_before.all_day);
      v_next.timezone := coalesce(p_patch->>'timeZone', v_before.timezone);
      v_next.status := coalesce(p_patch->>'status', v_before.status);
      v_next.color := coalesce(p_patch->>'color', v_before.color);
      IF p_patch ? 'privacy' THEN
        v_next.classification := CASE p_patch->>'privacy'
          WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END;
      END IF;
      IF p_patch ? 'valarm' THEN v_next.valarm := p_patch->'valarm'; END IF;
    END IF;
    IF v_sent_by IS NOT NULL AND (v_next.classification <> 'PUBLIC'
        OR upper(p_patch->>'classification') IN ('PRIVATE','CONFIDENTIAL')) THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
    IF v_next.timezone = '' THEN v_next.timezone := 'UTC'; END IF;
    IF NOT public.calendar_valid_timezone(v_next.timezone)
       OR (v_next.end_at > v_next.start_at) IS NOT TRUE THEN
      RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid occurrence timing');
    END IF;
    -- Compare the complete prospective row before changing any metadata.
    IF (v_excluded AND v_cancelled AND (p_explicit_sequence IS NULL OR p_explicit_sequence <= v_cancel_seq))
       OR (NOT v_excluded AND NOT v_cancelled AND p_explicit_sequence IS NULL
           AND v_before IS NOT DISTINCT FROM v_next) THEN
      RETURN jsonb_build_object('ok', true, 'scope', p_scope, 'eventId', v_before.id::text,
        'newState', (SELECT jmap_state::text FROM public.calendars
                      WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox), 'invitePayload', NULL);
    END IF;

    IF p_explicit_sequence IS NULL AND v_next_seq >= 2147483647 THEN
      RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Sequence exhausted');
    END IF;
    v_next_seq := coalesce(p_explicit_sequence, v_next_seq + 1);
    UPDATE public.calendar_events
    SET exdate = (
          SELECT array_agg(DISTINCT d)
          FROM unnest(COALESCE(exdate, ARRAY[]::TIMESTAMPTZ[]) || ARRAY[p_recurrence_id]) AS d
        ),
        updated_at = now(),
        etag = generate_etag()
    WHERE id = p_master_id AND calendar_id = v_calendar_id;

    IF v_excluded THEN
      -- Delete: remove the override row too if this occurrence was already
      -- detached by a prior edit (re-delete of a detached occurrence).
      DELETE FROM public.calendar_events
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override = p_recurrence_id;
      INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
      VALUES (v_owner_mbox, v_actor, 'calendar_occurrence_cancelled', jsonb_build_object(
        'calendarId', v_calendar_id, 'masterId', p_master_id,
        'originalEpoch', extract(epoch FROM p_recurrence_id), 'sequence', v_next_seq));
      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      -- Upsert the override event: a copy of the master at the occurrence instant,
      -- sharing the master uid, with recurrence_override set and the patch applied.
      -- ON CONFLICT targets the pre-existing
      -- calendar_events_calendar_id_uid_recurrence_key unique constraint — a repeat
      -- edit of the same occurrence updates the row instead of raising a
      -- unique_violation (the crash this used to be).
      INSERT INTO public.calendar_events (
        calendar_id, uid, component_type, title, description, location, url,
        start_at, end_at, all_day, timezone, status, transp,
        is_meeting, meeting_url, organizer_email, organizer_name,
        color, classification, valarm,
        recurrence_override, parent_event_uid, etag, jmap_state, sequence
      ) VALUES (
        v_calendar_id, v_master.uid, v_master.component_type,
        v_next.title, v_next.description, v_next.location, v_master.url,
        v_next.start_at, v_next.end_at, v_next.all_day, v_next.timezone, v_next.status,
        v_master.transp, v_master.is_meeting, v_master.meeting_url,
        v_master.organizer_email, v_master.organizer_name,
        v_next.color, v_next.classification, v_next.valarm,
        p_recurrence_id, v_master.uid, generate_etag(), 1, v_next_seq
      )
      ON CONFLICT (calendar_id, uid, recurrence_override) DO UPDATE SET
        title          = EXCLUDED.title,
        description    = EXCLUDED.description,
        location       = EXCLUDED.location,
        start_at       = EXCLUDED.start_at,
        end_at         = EXCLUDED.end_at,
        all_day        = EXCLUDED.all_day,
        timezone       = EXCLUDED.timezone,
        status         = EXCLUDED.status,
        color          = EXCLUDED.color,
        classification = EXCLUDED.classification,
        valarm         = EXCLUDED.valarm,
        updated_at     = now(),
        etag           = generate_etag(),
        sequence       = EXCLUDED.sequence,
        jmap_state     = calendar_events.jmap_state + 1
      RETURNING id INTO v_new_id;

      -- Copy attendees onto the override row (once — ON CONFLICT DO NOTHING
      -- against event_attendees_event_email_uniq means a second 'this' edit of
      -- the same occurrence does not clobber an attendee's RSVP already recorded
      -- against the override).
      INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
      SELECT v_new_id, ea.email, ea.name, ea.role, ea.status, ea.rsvp
      FROM public.event_attendees ea WHERE ea.event_id = p_master_id
      ON CONFLICT DO NOTHING;
    END IF;

  ELSIF p_scope = 'following' THEN
    -- UNTIL-split the master one second before the chosen occurrence. Strip any
    -- existing UNTIL/COUNT first — appending onto a master that was already split
    -- (or created with COUNT=) would otherwise yield an invalid RRULE carrying
    -- both COUNT and UNTIL.
    v_new_rrule := regexp_replace(v_master.rrule, ';?(UNTIL|COUNT)=[^;]*', '', 'g');
    v_new_rrule := trim(both ';' from v_new_rrule) || ';UNTIL=' ||
      to_char((p_recurrence_id - INTERVAL '1 second') AT TIME ZONE 'UTC', 'YYYYMMDD"T"HH24MISS"Z"');

    UPDATE public.calendar_events
    SET rrule = v_new_rrule,
        updated_at = now(),
        etag = generate_etag()
    WHERE id = p_master_id AND calendar_id = v_calendar_id;

    IF v_excluded THEN
      -- Delete-following: truncate the rrule (above) and drop everything at/after
      -- the cut — a detached occurrence or exdate past the cut no longer belongs
      -- to any recurrence, so there is nothing to re-parent onto (contrast the
      -- non-excluded split, which creates a tail master to carry them).
      DELETE FROM public.calendar_events
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override >= p_recurrence_id;

      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(exdate) d WHERE d < p_recurrence_id)
      WHERE id = p_master_id AND calendar_id = v_calendar_id;

      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      -- New (tail) master from the split point with the original recurrence rule +
      -- patch. Strip any stale UNTIL/COUNT the OLD master's rrule already carried
      -- (e.g. a previous split) rather than copying it verbatim onto the tail —
      -- ponytail: COUNT-remainder recomputation is deliberately not attempted
      -- (Open Decision 9); the tail master runs unbounded (no COUNT/UNTIL) until a
      -- later edit sets one explicitly.
      v_new_uid := gen_random_uuid()::TEXT;

      INSERT INTO public.calendar_events (
        calendar_id, uid, component_type, title, description, location, url,
        start_at, end_at, all_day, timezone, status, transp,
        is_meeting, meeting_url, organizer_email, organizer_name,
        rrule, recurrence_override, etag, jmap_state
      ) VALUES (
        v_calendar_id,
        v_new_uid,
        v_master.component_type,
        COALESCE(p_patch->>'title', v_master.title),
        COALESCE(p_patch->>'description', v_master.description),
        COALESCE(p_patch->>'location', v_master.location),
        v_master.url,
        COALESCE((p_patch->>'start')::TIMESTAMPTZ, p_recurrence_id),
        COALESCE((p_patch->>'end')::TIMESTAMPTZ,
                 p_recurrence_id + (v_master.end_at - v_master.start_at)),
        COALESCE((p_patch->>'isAllDay')::BOOL, v_master.all_day),
        COALESCE(p_patch->>'timeZone', v_master.timezone),
        COALESCE(p_patch->>'status', v_master.status),
        v_master.transp,
        v_master.is_meeting,
        v_master.meeting_url,
        v_master.organizer_email,
        v_master.organizer_name,
        trim(both ';' from regexp_replace(v_master.rrule, ';?(UNTIL|COUNT)=[^;]*', '', 'g')),
        NULL,
        generate_etag(),
        1
      ) RETURNING id INTO v_new_id;

      -- Re-parent tail overrides (>= cut) onto the new master's series — they no
      -- longer belong to the old (now UNTIL-truncated) master's recurrence.
      UPDATE public.calendar_events
      SET uid = v_new_uid, parent_event_uid = v_new_uid, updated_at = now(), etag = generate_etag()
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override >= p_recurrence_id;

      -- Move tail exdates: trim on the old master, install on the new.
      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(exdate) d WHERE d < p_recurrence_id)
      WHERE id = p_master_id AND calendar_id = v_calendar_id;

      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(COALESCE(v_master.exdate, ARRAY[]::TIMESTAMPTZ[])) d
                    WHERE d >= p_recurrence_id)
      WHERE id = v_new_id AND calendar_id = v_calendar_id;
    END IF;

  ELSE  -- 'series'
    IF v_excluded THEN
      -- Delete the whole series: master + every detached override sibling
      -- (the same orphan-free cleanup jmap_calendar_event_set_destroy performs).
      DELETE FROM public.calendar_events WHERE calendar_id = v_calendar_id AND uid = v_master.uid;
      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      IF p_patch ? 'recurrenceRule' THEN
        v_rrule_err := validate_rrule(p_patch->>'recurrenceRule');
        IF v_rrule_err IS NOT NULL THEN
          RETURN jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err);
        END IF;
      END IF;

      UPDATE public.calendar_events ce SET
        title       = COALESCE(p_patch->>'title', ce.title),
        description = COALESCE(p_patch->>'description', ce.description),
        location    = COALESCE(p_patch->>'location', ce.location),
        start_at    = COALESCE((p_patch->>'start')::TIMESTAMPTZ, ce.start_at),
        end_at      = COALESCE((p_patch->>'end')::TIMESTAMPTZ, ce.end_at),
        all_day     = COALESCE((p_patch->>'isAllDay')::BOOL, ce.all_day),
        timezone    = COALESCE(p_patch->>'timeZone', ce.timezone),
        status      = COALESCE(p_patch->>'status', ce.status),
        rrule       = COALESCE(p_patch->>'recurrenceRule', ce.rrule),
        updated_at  = now(),
        etag        = generate_etag()
      WHERE ce.id = p_master_id AND ce.calendar_id = v_calendar_id;
      v_new_id := p_master_id;
    END IF;
  END IF;

  -- Normal JMAP creation may store a roster without is_meeting or organizer.
  IF p_scope = 'this' AND NOT p_suppress_invite THEN
    IF v_master.organizer_email IS NULL THEN
      SELECT email, display_name INTO v_master.organizer_email, v_master.organizer_name
      FROM public.mailboxes WHERE id = v_owner_mbox;
    END IF;
    SELECT jsonb_agg(jsonb_build_object(
      'email', ea.email, 'name', ea.name, 'role', ea.role,
      'participationStatus', ea.status, 'expectReply', ea.rsvp
    )) INTO v_attendees
    FROM public.event_attendees ea
    WHERE ea.event_id = v_master.id AND ea.role != 'resource'
      AND lower(ea.email) <> lower(v_master.organizer_email);

    IF v_attendees IS NOT NULL AND jsonb_array_length(v_attendees) > 0 THEN
      v_invite_payload := jsonb_build_object(
        'eventId', v_new_id::TEXT,
        'calendarId', v_calendar_id::text,
        'sentBy', v_sent_by,
        'uid', v_master.uid,
        'organizerEmail', v_master.organizer_email,
        'organizerName', v_master.organizer_name,
        'title', v_next.title,
        'description', v_next.description,
        'location', v_next.location,
        'start', v_next.start_at,
        'end', v_next.end_at,
        'allDay', v_next.all_day,
        'timezone', v_next.timezone,
        'status', CASE WHEN v_excluded THEN 'cancelled' ELSE v_next.status END,
        'sequence', v_next_seq,
        'rrule', NULL,
        'attendees', v_attendees,
        'recurrenceId', to_char(p_recurrence_id AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
        'method', CASE WHEN v_excluded THEN 'CANCEL' ELSE 'REQUEST' END
      );
    END IF;
  END IF;

  IF v_sent_by IS NOT NULL AND NOT v_excluded THEN
    INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
    VALUES (v_owner_mbox, v_actor, 'calendar_shared_occurrence',
      jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id,
        'recurrenceId', p_recurrence_id, 'excluded', v_excluded, 'sequence', v_next_seq));
  END IF;
  v_new_state := notify_calendar_state(v_owner_mbox, v_new_id, v_calendar_id, v_event_name);

  RETURN jsonb_build_object(
    'ok', TRUE,
    'eventId', v_new_id::TEXT,
    'scope', p_scope,
    'newState', v_new_state::TEXT,
    'invitePayload', v_invite_payload
  );
END;
$$ LANGUAGE plpgsql;

SELECT public.apply_worker_ownership(
  'public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)'::regprocedure);

-- The JMAP seam requires the actor in positional slot two. CalDAV and the
-- worker retain their mailbox-first, master-second calling convention.
CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_occurrence_as_actor(
  p_mailbox_id bigint, p_actor_user_id bigint, p_master_id bigint,
  p_recurrence_id timestamptz, p_scope text, p_patch jsonb
) RETURNS jsonb LANGUAGE sql VOLATILE SET search_path = pg_catalog, public AS $$
  SELECT public.jmap_calendar_event_set_occurrence(
    p_mailbox_id, p_master_id, p_recurrence_id, p_scope, p_patch,
    p_actor_user_id => p_actor_user_id);
$$;

REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_occurrence_as_actor(bigint,bigint,bigint,timestamptz,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_occurrence_as_actor(bigint,bigint,bigint,timestamptz,text,jsonb) TO setjoin_app, setjoin_worker;

-- sql/reducers/calendar_itip.sql
-- jmap_calendar_event_rsvp: update attendee participation status.
--
-- p_on_behalf_of (optional): the users.id of a delegate responding on the calendar
-- owner's behalf. When set, the delegate must hold a mailbox_delegates grant
-- (full_access or manage_calendar) on the owner's primary mailbox, else the call is
-- forbidden and no attendee row is flipped. Lock the event, its calendar and any
-- authorizing grant through both writes. NULL uses the caller's own account.
CREATE OR REPLACE FUNCTION jmap_calendar_event_rsvp(
  p_mailbox_id     BIGINT,
  p_event_id       BIGINT,
  p_attendee_email TEXT,
  p_status         TEXT,
  p_on_behalf_of   BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_calendar_id BIGINT;
  v_new_state   BIGINT;
BEGIN
  IF p_status NOT IN ('accepted', 'tentative', 'declined') THEN
    RETURN jsonb_build_object('type', 'invalidArguments',
      'description', 'status must be accepted, tentative, or declined');
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  SELECT c.id INTO v_calendar_id
  FROM calendars c
  JOIN calendar_events ce ON ce.calendar_id = c.id
  WHERE ce.id = p_event_id AND c.mailbox_id = p_mailbox_id
  FOR SHARE OF c;

  IF FOUND THEN
    PERFORM 1 FROM calendar_events
    WHERE id = p_event_id AND calendar_id = v_calendar_id
    FOR NO KEY UPDATE;
  END IF;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound',
      'description', 'Event not found in this account');
  END IF;

  -- Delegate respond: verify the actor holds a calendar-respond delegation on the
  -- owner mailbox before flipping the owner's attendee row on their behalf.
  IF p_on_behalf_of IS NOT NULL THEN
    PERFORM 1 FROM mailbox_delegates
    WHERE mailbox_id = p_mailbox_id
      AND user_id = p_on_behalf_of
      AND permission IN ('full_access', 'manage_calendar')
    FOR SHARE;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('type', 'forbidden',
        'description', 'Not authorized to respond on behalf of this mailbox');
    END IF;
  END IF;

  UPDATE event_attendees SET status = p_status
  WHERE event_id = p_event_id AND lower(email) = lower(p_attendee_email);

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound',
      'description', 'Attendee not found for this event');
  END IF;

  UPDATE calendar_events SET
    jmap_state = jmap_state + 1,
    updated_at = now(),
    etag = generate_etag()
  WHERE id = p_event_id AND calendar_id = v_calendar_id;

  PERFORM app_notify(
    'calendar:' || p_mailbox_id,
    json_build_object(
      'event', 'rsvp',
      'event_id', p_event_id,
      'attendee', p_attendee_email,
      'status', p_status
    )::text
  );

  -- A4: the CalendarEvent /changes token is the monotonic entity_state counter
  -- (the UPDATE above fired trg_journal_calendar_event → journaled 'updated' at a
  -- fresh bump), not MAX(calendar_events.jmap_state).
  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', to_jsonb(p_event_id)
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION jmap_calendar_event_rsvp(bigint,bigint,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION jmap_calendar_event_rsvp(bigint,bigint,text,text,bigint) TO setjoin_app, setjoin_worker;

-- sql/reducers/calendar_itip.sql
-- calendar_process_itip_reply: process an incoming iTIP REPLY.
-- Called by the gateway when an iMIP email with METHOD:REPLY is received.
DROP FUNCTION IF EXISTS calendar_process_itip_reply(text,text,text,text,integer,bigint);
CREATE OR REPLACE FUNCTION calendar_process_itip_reply(
  p_uid             TEXT,
  p_attendee_email  TEXT,
  p_attendee_name   TEXT,
  p_status          TEXT,
  p_sequence        INT DEFAULT 0,
  p_mailbox_id      BIGINT DEFAULT NULL,
  p_recurrence_id   TIMESTAMPTZ DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_sequence    integer;
  v_exdate      timestamptz[];
  v_event_id    BIGINT;
  v_calendar_id BIGINT;
  v_account_id  BIGINT;
BEGIN
  IF p_mailbox_id IS NOT NULL THEN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
    -- p_mailbox_id (when a JMAP caller ever supplies it) is a mailbox id, so scope by
    -- mb.id, consistent with the c.mailbox_id = p_mailbox_id filter used just below.
    PERFORM 1 FROM calendar_events ce
    JOIN calendars c ON c.id = ce.calendar_id
    JOIN mailboxes mb ON mb.id = c.mailbox_id
    WHERE ce.uid = p_uid AND mb.id = p_mailbox_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Event not found' USING ERRCODE = 'BZ001';
    END IF;
  END IF;

  SELECT ce.id, c.id, c.mailbox_id INTO v_event_id, v_calendar_id, v_account_id
  FROM calendars c
  JOIN calendar_events ce ON ce.calendar_id = c.id
  WHERE ce.uid = p_uid
    AND ce.recurrence_override IS NULL
    AND (ce.is_meeting OR EXISTS (
      SELECT 1 FROM event_attendees ea WHERE ea.event_id = ce.id
        AND lower(ea.email) = lower(p_attendee_email)))
    AND (p_mailbox_id IS NULL OR c.mailbox_id = p_mailbox_id)
  ORDER BY
    CASE
      WHEN p_mailbox_id IS NULL AND EXISTS (
        SELECT 1 FROM resolve_identity(p_attendee_email) ri
        WHERE ri.primary_mailbox = c.mailbox_id
      ) THEN 0
      ELSE 1
    END,
    ce.id ASC
  LIMIT 1;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'No matching event for UID');
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = v_account_id FOR KEY SHARE;
  PERFORM 1 FROM calendars WHERE id = v_calendar_id AND mailbox_id = v_account_id FOR SHARE;

  IF FOUND THEN
    SELECT sequence, exdate INTO v_sequence, v_exdate FROM calendar_events
    WHERE id = v_event_id AND calendar_id = v_calendar_id AND uid = p_uid
      AND recurrence_override IS NULL
    FOR NO KEY UPDATE;
  END IF;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'No matching event for UID');
  END IF;

  -- For legacy unscoped callers, verify the attendee email
  -- belongs to a local user whose primary mailbox owns this calendar event.
  -- Address-aware (ADR-004): resolve the attendee by ANY of their addresses
  -- (primary ∪ alias ∪ UPN) through the one seam, so an attendee who replied from
  -- an alias or whose UPN differs from their SMTP address is still authorized —
  -- the bug class that previously refused a legitimate REPLY as "not authorized".
  IF p_mailbox_id IS NULL THEN
    IF NOT EXISTS (
      SELECT 1 FROM resolve_identity(p_attendee_email) ri
      WHERE ri.primary_mailbox = v_account_id
    ) THEN
      RETURN jsonb_build_object('type', 'forbidden',
        'description', 'Attendee is not authorized to modify this event');
    END IF;
  END IF;

  IF p_recurrence_id IS NOT NULL THEN
    -- Both edits and cancellations add EXDATE. A surviving exact override
    -- takes precedence. Never apply an occurrence reply to the entire series.
    SELECT id, sequence INTO v_event_id, v_sequence FROM calendar_events
     WHERE calendar_id = v_calendar_id AND uid = p_uid
       AND recurrence_override = p_recurrence_id AND status <> 'cancelled'
     FOR NO KEY UPDATE;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('ignored', true, 'reason',
        CASE WHEN p_recurrence_id = ANY(coalesce(v_exdate, '{}')) THEN 'cancelled_occurrence'
             ELSE 'unknown_occurrence' END);
    END IF;
  END IF;
  IF coalesce(p_sequence, 0) < v_sequence THEN
    RETURN jsonb_build_object('ignored', true, 'reason', 'stale_sequence');
  END IF;

  IF p_status IN ('accepted', 'tentative', 'declined') THEN
    UPDATE event_attendees SET
      status = p_status,
      name = COALESCE(p_attendee_name, name)
    WHERE event_id = v_event_id AND lower(email) = lower(p_attendee_email);

    IF NOT FOUND THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'unknown_attendee');
    END IF;

    UPDATE calendar_events SET
      jmap_state = jmap_state + 1,
      updated_at = now(),
      etag = generate_etag()
    WHERE id = v_event_id AND calendar_id = v_calendar_id;

    PERFORM app_notify(
      'calendar:' || v_account_id,
      json_build_object(
        'event', 'itip_reply',
        'event_id', v_event_id,
        'attendee', p_attendee_email,
        'status', p_status
      )::text
    );
  END IF;

  RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'processed', TRUE);
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION calendar_process_itip_reply(text,text,text,text,integer,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION calendar_process_itip_reply(text,text,text,text,integer,bigint,timestamptz)
  TO setjoin_app, setjoin_worker;

-- calendar_process_itip_cancel: process an incoming iTIP CANCEL.
-- Drop the pre-organizer-scope 2-arg signature AND the pre-tenant-binding 3-arg
-- signature so no unscoped overload survives an incremental reload (a survivor
-- would let a 3-arg call reach the UNRESTRICTED sweep instead of failing).
DROP FUNCTION IF EXISTS calendar_process_itip_cancel(TEXT, BIGINT);
DROP FUNCTION IF EXISTS calendar_process_itip_cancel(TEXT, BIGINT, TEXT);
--
-- p_organizer_email (iMIP/SMTP path only): the verified organizer of the cancelled
-- meeting (SMTP verifies the organizer or authorized SENT-BY before calling). It
-- BOUNDS the blast radius: only copies whose organizer_email matches are cancelled,
-- so a cross-tenant UID collision (RFC-5545 UIDs are *meant* to be globally unique,
-- but nothing enforces it across tenants) cannot let one org's CANCEL nuke an
-- unrelated event that happens to share the UID. Required on the iMIP path.
--
-- p_signer_domain (iMIP/SMTP path only, round 4 tenant binding — Astra HOLD,
-- D-MAILSERVER-INTERNAL-CALDAV-004): the DNS domain of the transport evidence that
-- authenticated the sender (the transport derives it from the verified DKIM
-- alignment / S/MIME signer email / SPF'd envelope). organizer_email matching alone
-- still sweeps EVERY tenant whose copies share the uid+organizer, so trust earned
-- under one tenant's S/MIME anchor pool could cancel another tenant's copies. The
-- sweep below therefore joins through the calendar owner mailbox and cancels only
-- copies whose owner domain == p_signer_domain. Required on the iMIP path (BZ002).
DROP FUNCTION IF EXISTS public.calendar_process_itip_cancel(text,bigint,text,text);
CREATE OR REPLACE FUNCTION calendar_process_itip_cancel(
  p_uid             TEXT,
  p_mailbox_id      BIGINT DEFAULT NULL,
  p_organizer_email TEXT DEFAULT NULL,
  p_signer_domain   TEXT DEFAULT NULL,
  p_sequence        integer DEFAULT 0
) RETURNS JSONB AS $$
DECLARE
  v_event_id     BIGINT;
  v_calendar_id  BIGINT;
  v_account_id   BIGINT;
  v_mailbox_ids  BIGINT[];
  v_calendar_ids BIGINT[];
  v_event_ids    BIGINT[];
  v_rec          RECORD;
  v_count        INT := 0;
BEGIN
  IF p_mailbox_id IS NOT NULL THEN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

    -- JMAP caller: p_mailbox_id is a mailbox id; cancel ONLY the caller's own copy.
    SELECT ce.id, ce.calendar_id, c.mailbox_id INTO v_event_id, v_calendar_id, v_account_id
    FROM calendar_events ce
    JOIN calendars c ON c.id = ce.calendar_id
    WHERE ce.uid = p_uid AND c.mailbox_id = p_mailbox_id
    LIMIT 1;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Event not found' USING ERRCODE = 'BZ001';
    END IF;

    PERFORM 1 FROM calendars WHERE id = v_calendar_id AND mailbox_id = p_mailbox_id FOR SHARE;
    IF FOUND THEN
      PERFORM 1 FROM calendar_events WHERE id = v_event_id AND calendar_id = v_calendar_id FOR NO KEY UPDATE;
    END IF;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Event not found' USING ERRCODE = 'BZ001';
    END IF;

    UPDATE calendar_events SET
      status = 'cancelled', jmap_state = jmap_state + 1, updated_at = now(), etag = generate_etag()
    WHERE id = v_event_id AND calendar_id = v_calendar_id;

    PERFORM app_notify('calendar:' || v_account_id,
      json_build_object('event', 'itip_cancel', 'event_id', v_event_id)::text);

    RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'cancelled', TRUE);
  END IF;

  -- iMIP (SMTP) path: the organizer cancelled the meeting (organizer authority is
  -- verified by the transport and worker before this is invoked). EVERY local copy of this UID
  -- that shares the SAME organizer_email — the organizer's and each attendee's —
  -- belongs to the cancelled meeting. Cancel them ALL and push per mailbox. The old
  -- `LIMIT 1` without ORDER BY cancelled an arbitrary storage-order copy, leaving the
  -- others active (e.g. cancelled for the organizer but not the invitees).
  --
  -- Scope by organizer_email: a UID is only globally unique by RFC convention, not by
  -- DB constraint across tenants, so an unrelated event in another org that collides
  -- on UID must NOT be cancelled. Legitimate attendee copies all carry the meeting's
  -- organizer_email, so the real blast radius is unchanged; a colliding event with a
  -- different organizer is left untouched. The organizer is mandatory here.
  --
  -- Round 4 additionally bounds the sweep by the SIGNER's tenant domain: only copies
  -- whose calendar owner mailbox belongs to p_signer_domain are cancellable, so a
  -- signer trusted via one tenant's evidence (S/MIME anchors / DKIM key / SPF) can
  -- never cancel another tenant's copies, whatever uid+organizer pair they carry.
  IF p_organizer_email IS NULL THEN
    RAISE EXCEPTION 'iMIP CANCEL requires the verified organizer email'
      USING ERRCODE = 'BZ002',
            HINT = jsonb_build_object('type', 'invalidArguments', 'uid', p_uid)::TEXT;
  END IF;

  -- Tenant binding (round 4): the signer's trust domain bounds the sweep.
  -- Without it, evidence authenticated under one tenant's trust pool (its
  -- S/MIME anchors, its DKIM key) authorizes cancelling copies owned by every
  -- other tenant that happens to share the uid+organizer pair.
  IF p_signer_domain IS NULL THEN
    RAISE EXCEPTION 'iMIP CANCEL requires the authenticated signer domain'
      USING ERRCODE = 'BZ002',
            HINT = jsonb_build_object('type', 'invalidArguments', 'uid', p_uid)::TEXT;
  END IF;

  IF p_sequence IS NULL OR p_sequence NOT BETWEEN 0 AND 2147483646 THEN
    RETURN jsonb_build_object('ignored', true, 'reason', 'invalid_sequence');
  END IF;
  SELECT array_agg(DISTINCT c.mailbox_id ORDER BY c.mailbox_id),
         array_agg(DISTINCT c.id ORDER BY c.id),
         array_agg(ce.id ORDER BY ce.id)
    INTO v_mailbox_ids, v_calendar_ids, v_event_ids
  FROM calendar_events ce
  JOIN calendars c ON c.id = ce.calendar_id
  JOIN mailboxes mb ON mb.id = c.mailbox_id
  JOIN domains d ON d.id = mb.domain_id
  WHERE ce.uid = p_uid
    AND lower(ce.organizer_email) = lower(p_organizer_email)
    AND lower(d.name) = lower(p_signer_domain)
    AND ce.status <> 'cancelled';

  IF v_event_ids IS NULL THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'No matching event for UID');
  END IF;

  -- No source event lock precedes the sweep. Acquire each set once in
  -- ascending order and take write locks directly for the affected events.
  PERFORM 1 FROM public.mailboxes WHERE id = ANY(v_mailbox_ids) ORDER BY id FOR KEY SHARE;
  PERFORM 1 FROM public.calendars WHERE id = ANY(v_calendar_ids) AND mailbox_id = ANY(v_mailbox_ids)
    ORDER BY id FOR NO KEY UPDATE;
  PERFORM 1 FROM public.calendar_events WHERE id = ANY(v_event_ids) AND calendar_id = ANY(v_calendar_ids)
    ORDER BY id FOR NO KEY UPDATE;

  FOR v_rec IN
    UPDATE calendar_events ce SET
      status = 'cancelled', sequence = p_sequence, jmap_state = ce.jmap_state + 1, updated_at = now(), etag = generate_etag()
    FROM calendars c
    JOIN mailboxes mb ON mb.id = c.mailbox_id
    JOIN domains d ON d.id = mb.domain_id
    WHERE c.id = ce.calendar_id
      AND ce.id = ANY(v_event_ids)
      AND c.id = ANY(v_calendar_ids) AND c.mailbox_id = ANY(v_mailbox_ids)
      AND ce.uid = p_uid
      AND lower(ce.organizer_email) = lower(p_organizer_email)
      AND lower(d.name) = lower(p_signer_domain)
      AND ce.status <> 'cancelled'
      AND ce.sequence <= p_sequence
      AND NOT EXISTS (
        SELECT 1 FROM public.calendar_events sibling
         WHERE sibling.calendar_id = ce.calendar_id AND sibling.uid = ce.uid
           AND sibling.status <> 'cancelled' AND sibling.sequence > p_sequence
      )
    RETURNING ce.id AS event_id, c.mailbox_id AS mailbox_id
  LOOP
    v_count := v_count + 1;
    v_event_id := v_rec.event_id;
    PERFORM app_notify('calendar:' || v_rec.mailbox_id,
      json_build_object('event', 'itip_cancel', 'event_id', v_rec.event_id)::text);
  END LOOP;

  IF v_count = 0 THEN
    RETURN jsonb_build_object('ignored', true, 'reason', 'stale_sequence');
  END IF;

  RETURN jsonb_build_object('eventId', v_event_id::TEXT, 'cancelled', TRUE, 'count', v_count);
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.calendar_process_itip_cancel(text,bigint,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_process_itip_cancel(text,bigint,text,text,integer) TO setjoin_app, setjoin_worker;

-- sql/reducers/rust_smtp_imip_sender_authorized.sql
-- Retire the helper that could not distinguish an instance from a series.
DROP FUNCTION IF EXISTS public.rust_smtp_imip_sender_authorized(text,text,text);
CREATE OR REPLACE FUNCTION public.rust_smtp_imip_sender_authorized(
  p_uid text, p_organizer text, p_sender text, p_occurrence_only boolean,
  p_recipient_mailbox_id bigint DEFAULT NULL
) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor bigint;
  v_actor_mailbox bigint;
  v_owner bigint;
  v_calendar bigint;
BEGIN
  IF p_occurrence_only IS NULL OR coalesce(p_uid, '') = '' OR coalesce(p_sender, '') = '' OR coalesce(p_organizer, '') = '' THEN
    RETURN false;
  END IF;
  IF lower(p_sender) = lower(p_organizer) THEN RETURN true; END IF;

  SELECT ri.user_id, m.id INTO v_actor, v_actor_mailbox FROM public.resolve_identity(p_sender) ri
    JOIN public.mailboxes m ON m.id = ri.primary_mailbox AND m.user_id = ri.user_id
   WHERE m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
     AND NOT public.is_guest_account(ri.user_id)
     AND public.check_user_app_entitlement(ri.user_id, 'calendar');
  IF NOT FOUND THEN RETURN false; END IF;
  SELECT ri.primary_mailbox INTO v_owner FROM public.resolve_identity(p_organizer) ri
    JOIN public.mailboxes m ON m.id = ri.primary_mailbox AND m.user_id = ri.user_id
   WHERE m.enabled AND public.mailbox_lifecycle_access_allowed(m.id);
  IF NOT FOUND THEN RETURN false; END IF;

  -- Whole-series authority is mailbox-wide. Never take source calendar
  -- or event locks ahead of the domain sweep's ordered mailbox locks.
  IF p_occurrence_only THEN
    PERFORM 1 FROM public.mailboxes m
     WHERE m.id IN (v_actor_mailbox, v_owner, p_recipient_mailbox_id)
     ORDER BY m.id FOR SHARE;

    SELECT min(c.id) INTO v_calendar FROM public.calendars c
      JOIN public.calendar_events e ON e.calendar_id = c.id
     WHERE c.mailbox_id = v_owner AND e.uid = p_uid AND e.recurrence_override IS NULL
     HAVING count(*) = 1;
    IF NOT FOUND THEN RETURN false; END IF;

    -- Lock both sides of a forwarded instance in the same order. A first
    -- invitation can create a standalone event in the recipient's default.
    PERFORM 1 FROM public.calendars c
     WHERE (c.id = v_calendar AND c.mailbox_id = v_owner)
        OR (c.mailbox_id = p_recipient_mailbox_id AND (c.is_default OR EXISTS (
          SELECT 1 FROM public.calendar_events e WHERE e.calendar_id = c.id AND e.uid = p_uid)))
     ORDER BY c.id FOR NO KEY UPDATE;

    -- The organizer may also be the recipient. Take the final lock mode
    -- immediately rather than upgrading a shared event lock in the writer.
    PERFORM 1 FROM public.calendars c JOIN public.calendar_events e ON e.calendar_id = c.id
     WHERE c.mailbox_id = v_owner AND c.id = v_calendar AND c.resource_type = 'personal'
       AND e.uid = p_uid AND e.recurrence_override IS NULL AND e.classification = 'PUBLIC'
       AND (e.organizer_email IS NULL OR lower(e.organizer_email) = lower(p_organizer))
     FOR UPDATE OF e;
    IF NOT FOUND THEN RETURN false; END IF;
    PERFORM 1 FROM public.calendar_acls a
     WHERE a.calendar_id = v_calendar AND a.user_id = v_actor AND a.permission IN ('write','admin')
     FOR SHARE;
    IF FOUND THEN RETURN true; END IF;
  END IF;

  PERFORM 1 FROM public.mailbox_delegates d
   WHERE d.mailbox_id = v_owner AND d.user_id = v_actor AND d.permission IN ('manage_calendar','full_access')
   FOR SHARE;
  RETURN FOUND;
END;
$$;

ALTER FUNCTION public.rust_smtp_imip_sender_authorized(text,text,text,boolean,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.rust_smtp_imip_sender_authorized(text,text,text,boolean,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.rust_smtp_imip_sender_authorized(text,text,text,boolean,bigint) TO setjoin_worker;

-- sql/reducers/rust_smtp_imip.sql
-- Cross-tenant SMTP iMIP; no request-owned user/mailbox IDs. Gate commits the
-- rate charge before the later import, matching Go's separate statements.
-- #544 (owner-approved security fix 2026-11-05): the attendee must be the owner of
-- the mailbox the delivered envelope recipient resolves to (alias, direct mailbox
-- address or catch-all, as deliver() resolves it). The body's attendee list is
-- sender-controlled and must not pick another tenant's calendar.
DROP FUNCTION IF EXISTS rust_smtp_imip_request_gate(jsonb);
CREATE OR REPLACE FUNCTION rust_smtp_imip_request_gate(p_attendees jsonb, p_recipient text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_attendee jsonb; v_user bigint; v_mailbox bigint; v_email text; v_owner bigint; v_rcpt_mailbox bigint;
BEGIN
 IF coalesce(p_recipient,'')='' THEN RETURN NULL; END IF;
 SELECT mb.id INTO v_rcpt_mailbox FROM public.mailboxes mb JOIN public.aliases a ON a.mailbox_id=mb.id
  WHERE lower(a.email)=lower(p_recipient) AND mailbox_lifecycle_delivery_mode(mb.id)<>'rejecting' LIMIT 1;
 IF v_rcpt_mailbox IS NULL THEN
  SELECT id INTO v_rcpt_mailbox FROM public.mailboxes
   WHERE lower(email)=lower(p_recipient) AND mailbox_lifecycle_delivery_mode(id)<>'rejecting' LIMIT 1;
 END IF;
 IF v_rcpt_mailbox IS NULL THEN
  SELECT mb.id INTO v_rcpt_mailbox FROM public.mailboxes mb JOIN public.domains d ON d.catch_all_mailbox_id=mb.id
   WHERE lower(d.name)=lower(split_part(p_recipient,'@',2)) AND mailbox_lifecycle_delivery_mode(mb.id)<>'rejecting' LIMIT 1;
 END IF;
 IF v_rcpt_mailbox IS NULL THEN RETURN NULL; END IF;
 SELECT user_id INTO v_owner FROM public.mailboxes WHERE id=v_rcpt_mailbox;
 IF v_owner IS NULL THEN RETURN NULL; END IF;
 FOR v_attendee IN SELECT value FROM jsonb_array_elements(p_attendees) LOOP
  v_email:=v_attendee->>'email';
  IF coalesce(v_email,'')<>'' THEN
   SELECT ri.user_id INTO v_user FROM public.resolve_identity(v_email) ri
    WHERE ri.user_id=v_owner LIMIT 1;
   EXIT WHEN v_user IS NOT NULL;
  END IF;
 END LOOP;
 IF v_user IS NULL THEN RETURN NULL; END IF;
 IF NOT rate_limit_check('itip:recipient:'||v_user,20,60) THEN RETURN NULL; END IF;
 SELECT id INTO v_mailbox FROM public.mailboxes WHERE user_id=v_user AND is_primary=TRUE LIMIT 1;
 IF v_mailbox IS NULL THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('user',v_user,'mailbox',v_mailbox,'email',v_email,
   'domain',(SELECT lower(d.name) FROM public.mailboxes m JOIN public.domains d ON d.id=m.domain_id
             WHERE m.id=v_mailbox AND m.user_id=v_user));
END $$;
CREATE OR REPLACE FUNCTION rust_smtp_imip_request_apply(p_context jsonb,p_event jsonb,p_recurrence timestamptz)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
 v_user bigint;
 v_mailbox bigint;
 v_master bigint;
 v_incoming_seq integer;
 v_sender text := p_context->>'authenticatedSender';
 v_cal_id bigint;
 v_event_id bigint;
 v_old_state bigint;
 v_new_state bigint;
 v_rrule_err text;
 v_org_email text;
 v_org_name text;
 v_exdates timestamptz[];
 v_is_meeting boolean;
 v_attendee jsonb;
 v_att_email text;
 v_att_role text;
 v_att_status text;
BEGIN
 IF NOT public.calendar_valid_timezone(p_event->>'timeZone')
    OR coalesce(p_event->>'sequence', '0') !~ '^[0-9]{1,10}$' THEN RETURN NULL; END IF;
 IF coalesce((p_event->>'sequence')::bigint, 0) >= 2147483647 THEN RETURN NULL; END IF;
 v_incoming_seq := coalesce((p_event->>'sequence')::integer, 0);
 -- The verified address arrives separately from the parsed calendar body.
 IF p_recurrence IS NOT NULL OR v_incoming_seq > 0 OR v_sender IS NOT NULL THEN
   IF NOT public.rust_smtp_imip_sender_authorized(
      p_event->>'uid', p_event->>'organizerEmail', v_sender,
      p_recurrence IS NOT NULL, (p_context->>'mailbox')::bigint)
   THEN RETURN NULL; END IF;
 END IF;
 SELECT m.id,u.id INTO v_mailbox,v_user FROM public.mailboxes m JOIN public.users u ON u.id=m.user_id
 WHERE m.id=(p_context->>'mailbox')::bigint AND u.id=(p_context->>'user')::bigint
 AND EXISTS (SELECT 1 FROM public.resolve_identity(p_context->>'email') ri
             WHERE ri.user_id=u.id AND ri.primary_mailbox=m.id)
 AND m.is_primary=TRUE AND u.enabled AND m.enabled
 AND EXISTS (SELECT 1 FROM public.domains d WHERE d.id=m.domain_id AND lower(d.name)=p_context->>'domain')
 ORDER BY m.id FOR SHARE OF m;
 IF v_mailbox IS NULL THEN RETURN NULL; END IF;
 IF p_recurrence IS NOT NULL AND EXISTS (
    SELECT 1 FROM public.calendar_events e JOIN public.calendars c ON c.id = e.calendar_id
     WHERE c.mailbox_id = v_mailbox AND e.uid = p_event->>'uid'
 ) THEN
  SELECT ce.id, c.id INTO v_master, v_cal_id FROM public.calendar_events ce JOIN public.calendars c ON c.id=ce.calendar_id
   WHERE ce.uid=p_event->>'uid' AND c.mailbox_id=v_mailbox AND ce.recurrence_override IS NULL
     AND lower(ce.organizer_email)=lower(p_event->>'organizerEmail') AND ce.status <> 'cancelled'
   ORDER BY c.is_default DESC, ce.id LIMIT 1 FOR NO KEY UPDATE OF c;
  IF NOT FOUND THEN RETURN NULL; END IF;
  PERFORM 1 FROM public.calendar_events
   WHERE id=v_master AND calendar_id=v_cal_id AND uid=p_event->>'uid' AND recurrence_override IS NULL
     AND lower(organizer_email)=lower(p_event->>'organizerEmail') AND status <> 'cancelled'
   FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN jmap_calendar_event_set_occurrence(v_mailbox,v_master,p_recurrence,'this',
    (p_event-'uid'-'timeZone'-'recurrenceRule'-'organizerEmail'-'organizerName'-'attendees'-'exdates')
    || jsonb_build_object('timeZone',coalesce(nullif(p_event->>'timeZone',''),'UTC'))
    || jsonb_build_object('description',coalesce(p_event->>'description',''),'location',coalesce(p_event->>'location','')),
    p_explicit_sequence => v_incoming_seq, p_suppress_invite => true);
 END IF;
 IF EXISTS(SELECT 1 FROM public.calendar_events ce JOIN public.calendars c ON c.id=ce.calendar_id
  WHERE ce.uid=p_event->>'uid' AND c.mailbox_id=v_mailbox) THEN RETURN NULL; END IF;

 -- Canonical lock order: mailbox (SHARE above) -> default calendar (NO KEY UPDATE).
 SELECT id INTO v_cal_id FROM public.calendars
  WHERE mailbox_id=v_mailbox AND is_default=TRUE
  ORDER BY id LIMIT 1 FOR NO KEY UPDATE;
 v_old_state := entity_state(v_mailbox, 'CalendarEvent');
 IF v_cal_id IS NULL THEN
  RETURN jsonb_build_object(
   'accountId', v_mailbox::TEXT,
   'oldState', v_old_state::TEXT,
   'newState', v_old_state::TEXT,
   'created', '{}'::jsonb,
   'notCreated', jsonb_build_object('k1', jsonb_build_object('type','invalidArguments','description','No default calendar'))
  );
 END IF;

 -- Recheck after acquiring the creation lock. A first, authenticated
 -- RECURRENCE-ID invitation with no series is one standalone meeting.
 IF EXISTS (SELECT 1 FROM public.calendar_events e JOIN public.calendars c ON c.id=e.calendar_id
             WHERE c.mailbox_id=v_mailbox AND e.uid=p_event->>'uid') THEN RETURN NULL; END IF;
 IF p_recurrence IS NOT NULL THEN
   p_event := p_event - 'recurrenceRule' - 'exdates';
 END IF;
 v_rrule_err := validate_rrule(p_event->>'recurrenceRule');
 IF v_rrule_err IS NOT NULL THEN
  RETURN jsonb_build_object(
   'accountId', v_mailbox::TEXT,
   'oldState', v_old_state::TEXT,
   'newState', v_old_state::TEXT,
   'created', '{}'::jsonb,
   'notCreated', jsonb_build_object('k1', jsonb_build_object('type','invalidArguments','description',v_rrule_err))
  );
 END IF;

 -- #325: preserve organizer, attendees, is_meeting, and EXDATE from iMIP REQUEST.
 v_org_email := NULLIF(btrim(p_event->>'organizerEmail'), '');
 v_org_name := NULLIF(btrim(p_event->>'organizerName'), '');
 IF jsonb_typeof(p_event->'exdates') = 'array' AND jsonb_array_length(p_event->'exdates') > 0 THEN
  SELECT array_agg(elem::timestamptz) INTO v_exdates
   FROM jsonb_array_elements_text(p_event->'exdates') AS elem;
 END IF;
 v_is_meeting := (v_org_email IS NOT NULL)
  OR (jsonb_typeof(p_event->'attendees') = 'array' AND jsonb_array_length(p_event->'attendees') > 0);

 INSERT INTO public.calendar_events (
  calendar_id, uid, title, description, location,
  start_at, end_at, all_day, timezone, status, transp, classification,
  rrule, exdate, is_meeting, organizer_email, organizer_name, sequence, etag, jmap_state
 ) VALUES (
  v_cal_id,
  coalesce(p_event->>'uid', gen_random_uuid()::TEXT),
  coalesce(p_event->>'title', 'Untitled'),
  p_event->>'description',
  p_event->>'location',
  coalesce((p_event->>'start')::TIMESTAMPTZ, now()),
  coalesce((p_event->>'end')::TIMESTAMPTZ, now() + interval '1 hour'),
  coalesce((p_event->>'isAllDay')::BOOL, FALSE),
  -- A UTC wire value has no TZID. Persist a valid zone for new imports.
  coalesce(nullif(p_event->>'timeZone', ''), 'UTC'),
  coalesce(p_event->>'status', 'tentative'),
  'OPAQUE',
  'PUBLIC',
  p_event->>'recurrenceRule',
  v_exdates,
  v_is_meeting,
  v_org_email,
  v_org_name,
  v_incoming_seq,
  generate_etag(),
  (SELECT coalesce(MAX(ce2.jmap_state), 0) + 1
     FROM public.calendar_events ce2
     JOIN public.calendars c2 ON c2.id = ce2.calendar_id
    WHERE c2.mailbox_id = v_mailbox)
 ) RETURNING id INTO v_event_id;

 IF jsonb_typeof(p_event->'attendees') = 'array' THEN
  FOR v_attendee IN SELECT * FROM jsonb_array_elements(p_event->'attendees')
  LOOP
   v_att_email := NULLIF(btrim(v_attendee->>'email'), '');
   IF v_att_email IS NULL THEN CONTINUE; END IF;
   v_att_role := CASE lower(coalesce(v_attendee->>'role', ''))
    WHEN 'organizer' THEN 'organizer'
    WHEN 'optional' THEN 'optional'
    WHEN 'resource' THEN 'resource'
    ELSE 'required'
   END;
   v_att_status := CASE lower(coalesce(v_attendee->>'participationStatus', ''))
    WHEN 'accepted' THEN 'accepted'
    WHEN 'declined' THEN 'declined'
    WHEN 'tentative' THEN 'tentative'
    ELSE 'needs-action'
   END;
   INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
   VALUES (
    v_event_id,
    v_att_email,
    coalesce(v_attendee->>'name', ''),
    v_att_role,
    v_att_status,
    coalesce((v_attendee->>'expectReply')::BOOL, TRUE)
   ) ON CONFLICT (event_id, lower(email)) DO NOTHING;
  END LOOP;
 END IF;

 PERFORM notify_calendar_state(v_mailbox, v_event_id, v_cal_id, 'event_created');
 v_new_state := entity_state(v_mailbox, 'CalendarEvent');

 RETURN jsonb_build_object(
  'accountId', v_mailbox::TEXT,
  'oldState', v_old_state::TEXT,
  'newState', v_new_state::TEXT,
  'created', jsonb_build_object('k1', v_event_id::TEXT),
  'notCreated', '{}'::jsonb
 );
END $$;
ALTER FUNCTION rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz) TO setjoin_worker;

ALTER FUNCTION rust_smtp_imip_request_gate(jsonb,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_request_gate(jsonb,text) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_request_gate(jsonb,text) TO setjoin_worker;

-- The transport wrapper below verifies organizer or authorized SENT-BY. Re-prove the target under
-- that same organizer and recipient mailbox, locking it through the mutation.
CREATE OR REPLACE FUNCTION rust_smtp_imip_cancel_occurrence(p_uid text,p_mailbox_id bigint,p_organizer text,p_recurrence timestamptz,p_sequence integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_master bigint; v_cal_id bigint;
BEGIN
 PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id FOR KEY SHARE;
 SELECT ce.id, ce.calendar_id INTO v_master, v_cal_id
  FROM public.calendar_events ce JOIN public.calendars c ON c.id=ce.calendar_id
  WHERE ce.uid=p_uid AND c.mailbox_id=p_mailbox_id AND ce.recurrence_override IS NULL
  AND lower(ce.organizer_email)=lower(p_organizer) LIMIT 1;
 IF v_master IS NULL THEN RETURN NULL; END IF;
 PERFORM 1 FROM public.calendars WHERE id=v_cal_id AND mailbox_id=p_mailbox_id FOR NO KEY UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM 1 FROM public.calendar_events
  WHERE id=v_master AND calendar_id=v_cal_id AND uid=p_uid
    AND recurrence_override IS NULL AND lower(organizer_email)=lower(p_organizer)
  FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN jmap_calendar_event_set_occurrence(p_mailbox_id,v_master,p_recurrence,'this','{"excluded":true}'::jsonb,
   p_explicit_sequence => coalesce(p_sequence, 0), p_suppress_invite => true);
END $$;
ALTER FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer) TO setjoin_worker;

-- Older transports omitted SEQUENCE (RFC default zero).
CREATE OR REPLACE FUNCTION rust_smtp_imip_cancel_occurrence(p_uid text,p_mailbox_id bigint,p_organizer text,p_recurrence timestamptz)
RETURNS jsonb LANGUAGE sql VOLATILE AS $$
 SELECT public.rust_smtp_imip_cancel_occurrence(p_uid,p_mailbox_id,p_organizer,p_recurrence,0);
$$;
ALTER FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz) TO setjoin_worker;

-- sql/reducers/rust_smtp_imip_cancel.sql
-- One worker transaction for the transport assertion, live sender grant and
-- cancellation. A verified tenant domain is required for both forms.
CREATE OR REPLACE FUNCTION public.rust_smtp_imip_cancel(
  p_uid text, p_organizer text, p_sender text, p_sequence integer,
  p_signer_domain text, p_mailbox_id bigint, p_recurrence timestamptz
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF p_sequence IS NULL OR p_sequence NOT BETWEEN 0 AND 2147483646
     OR coalesce(p_signer_domain, '') = ''
     OR (p_recurrence IS NOT NULL AND p_mailbox_id IS NULL)
     OR NOT public.rust_smtp_imip_sender_authorized(
       p_uid, p_organizer, p_sender, p_recurrence IS NOT NULL, p_mailbox_id) THEN
    RETURN NULL;
  END IF;
  IF p_recurrence IS NULL THEN
    RETURN public.calendar_process_itip_cancel(p_uid, NULL, p_organizer, p_signer_domain, p_sequence);
  END IF;
  PERFORM 1 FROM public.mailboxes m JOIN public.domains d ON d.id = m.domain_id
   WHERE m.id = p_mailbox_id AND lower(d.name) = lower(p_signer_domain)
   ORDER BY m.id FOR SHARE OF m;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN public.rust_smtp_imip_cancel_occurrence(p_uid, p_mailbox_id, p_organizer, p_recurrence, p_sequence);
END;
$$;

ALTER FUNCTION public.rust_smtp_imip_cancel(text,text,text,integer,text,bigint,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.rust_smtp_imip_cancel(text,text,text,integer,text,bigint,timestamptz) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.rust_smtp_imip_cancel(text,text,text,integer,text,bigint,timestamptz) TO setjoin_worker;

-- sql/reducers/calendar_enqueue_imip.sql
-- JMAP only. The request actor is bound again in the detached transaction.
-- Lock the live grant until the queue insert commits. A booking page never
-- calls this function and retains its own message and queue identity.
CREATE OR REPLACE FUNCTION public.calendar_enqueue_imip(
  p_actor_user_id bigint, p_uid text, p_from text, p_recipients text[],
  p_raw_ref text, p_context jsonb
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_calendar_id bigint := (p_context->>'calendarId')::bigint;
  v_event_id bigint := (p_context->>'eventId')::bigint;
  v_method text := p_context->>'method';
  v_sequence integer := coalesce((p_context->>'sequence')::integer, 0);
  v_recurrence timestamptz := (p_context->>'recurrenceId')::timestamptz;
  v_dedup_key text;
  v_actor_mbox bigint;
BEGIN
  IF p_actor_user_id IS NULL OR p_actor_user_id IS DISTINCT FROM
       nullif(current_setting('app.current_user_id', true), '')::bigint
     OR v_method IS NULL OR v_method NOT IN ('REQUEST','CANCEL','COUNTER')
     OR coalesce(cardinality(p_recipients), 0) = 0
     OR p_raw_ref IS NULL OR p_raw_ref !~ '^imip/[0-9a-f]{64}[.]eml$' THEN
    RAISE EXCEPTION 'Invalid invitation scope' USING ERRCODE = '42501';
  END IF;
  SELECT m.id INTO v_actor_mbox FROM public.mailboxes m
   WHERE m.user_id = p_actor_user_id AND m.is_primary AND m.enabled FOR KEY SHARE;
  IF NOT FOUND OR NOT EXISTS (
    SELECT 1 FROM public.resolve_identity(p_from) ri WHERE ri.user_id = p_actor_user_id
       OR EXISTS (SELECT 1 FROM public.mailbox_delegates d
                   WHERE d.mailbox_id = ri.primary_mailbox AND d.user_id = p_actor_user_id
                     AND d.permission IN ('send_as','full_access'))
  ) THEN
    RAISE EXCEPTION 'Sender no longer authorized' USING ERRCODE = '42501';
  END IF;

  IF p_context->>'sentBy' IS NOT NULL THEN
    PERFORM 1 FROM public.calendar_acls a
      JOIN public.calendars c ON c.id = a.calendar_id
      JOIN public.calendar_events e ON e.calendar_id = c.id
      JOIN public.mailboxes m ON m.id = c.mailbox_id
     WHERE a.user_id = p_actor_user_id AND a.permission IN ('write','admin')
       AND c.id = v_calendar_id AND e.id = v_event_id AND e.uid = p_uid
       AND e.classification = 'PUBLIC'
       AND lower(p_context->>'sentBy') = lower(p_from)
       AND EXISTS (SELECT 1 FROM public.resolve_identity(p_from) ri
                    WHERE ri.user_id = p_actor_user_id AND ri.primary_mailbox = v_actor_mbox)
       AND lower(coalesce(e.organizer_email, m.email)) = lower(p_context->>'organizerEmail')
       AND EXISTS (SELECT 1 FROM public.resolve_identity(p_context->>'organizerEmail') ri
                    WHERE ri.primary_mailbox = m.id)
       AND ((v_method = 'REQUEST' AND e.sequence = v_sequence AND e.recurrence_override = v_recurrence)
         OR (v_method = 'CANCEL' AND e.recurrence_override IS NULL
             AND v_sequence = (
               SELECT max((log.details->>'sequence')::integer) FROM public.mailbox_audit_log log
                WHERE log.mailbox_id = m.id AND log.action = 'calendar_occurrence_cancelled'
                  AND log.details @> jsonb_build_object('calendarId', c.id, 'masterId', e.id,
                                                        'originalEpoch', extract(epoch FROM v_recurrence)))
             AND v_recurrence = ANY(e.exdate) AND NOT EXISTS (
               SELECT 1 FROM public.calendar_events o WHERE o.calendar_id = c.id
                 AND o.uid = e.uid AND o.recurrence_override = v_recurrence)))
       AND NOT EXISTS (
         SELECT 1 FROM unnest(p_recipients) r(email) WHERE NOT EXISTS (
           SELECT 1 FROM public.event_attendees ea WHERE ea.event_id = e.id
             AND lower(ea.email) = lower(r.email) AND ea.role <> 'resource'))
     FOR SHARE OF a, e;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar grant or occurrence changed' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- One revision per event, method and original instant. COUNTER proposals
  -- may change times without advancing the organizer's sequence.
  v_dedup_key := 'imip:' || encode(sha256(convert_to(jsonb_build_array(
    lower(p_from), p_uid, v_calendar_id, v_event_id, v_method, v_sequence,
    extract(epoch FROM v_recurrence), p_context->'proposal'
  )::text, 'UTF8')), 'hex');
  -- Bound the unindexed dedup_key probe by outbound_queue_mailbox_idx.
  -- Queue attribution comes from the authenticated actor, including SENT-BY.
  PERFORM pg_advisory_xact_lock(hashtextextended(v_dedup_key, 0));
  IF NOT EXISTS (SELECT 1 FROM public.outbound_queue
                  WHERE mailbox_id = v_actor_mbox AND dedup_key = v_dedup_key) THEN
    INSERT INTO public.outbound_queue(mailbox_id, message_id, from_addr, rcpt_addrs, raw_ref, status, dedup_key)
    VALUES (v_actor_mbox, p_uid, p_from, p_recipients, p_raw_ref, 'pending', v_dedup_key);
    RETURN true;
  END IF;
  RETURN false;
END;
$$;

SELECT public.apply_worker_ownership(
  'public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb)'::regprocedure);

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

DO $post$
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE')
     OR pg_catalog.to_regprocedure('public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb)') IS NOT NULL
     OR pg_catalog.to_regprocedure('public.rust_smtp_imip_sender_authorized(text,text,text)') IS NOT NULL
     OR pg_catalog.to_regprocedure('public.calendar_process_itip_reply(text,text,text,text,integer,bigint)') IS NOT NULL
     OR pg_catalog.to_regprocedure('public.calendar_process_itip_cancel(text,bigint,text,text)') IS NOT NULL THEN
    RAISE EXCEPTION 'V019 worker CREATE or retired overload remains';
  END IF;

  IF EXISTS (
    SELECT 1 FROM (VALUES
      ('public.calendar_effective_acl(bigint,bigint)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.calendar_query_availability(bigint,bigint,bigint[],jsonb,integer,text)'::regprocedure, ARRAY['search_path=pg_catalog, public','TimeZone=UTC']),
      ('public.calendar_free_busy(bigint,bigint[],timestamptz,timestamptz)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.calendar_check_conflict(bigint,bigint,timestamptz,timestamptz,bigint,bigint)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.calendar_book_resource(bigint,bigint,bigint,bigint,bigint)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.jmap_calendar_resource_list(bigint)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.calendar_free_busy_multi(bigint,bigint[],timestamptz,timestamptz)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.jmap_calendar_get_shared(bigint,text)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.jmap_calendar_event_get_shared(bigint,text,timestamptz,timestamptz)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.jmap_calendar_share_get(bigint,bigint)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.jmap_calendar_share_set(bigint,bigint,jsonb,jsonb)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)'::regprocedure, ARRAY['search_path=pg_catalog, public, pg_temp']),
      ('public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb)'::regprocedure, ARRAY['search_path=pg_catalog, public'])
    ) AS expected(fn, settings)
    LEFT JOIN pg_catalog.pg_proc p ON p.oid = expected.fn
    WHERE p.oid IS NULL OR NOT p.prosecdef OR p.proowner <> 'setjoin_worker'::regrole
       OR p.proconfig IS NULL OR cardinality(p.proconfig) <> cardinality(expected.settings)
       OR ARRAY(SELECT lower(v) FROM unnest(p.proconfig) AS x(v) ORDER BY 1)
          IS DISTINCT FROM ARRAY(SELECT lower(v) FROM unnest(expected.settings) AS x(v) ORDER BY 1)
       OR NOT pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
       OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f',p.proowner))) a
                   WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
  ) THEN
    RAISE EXCEPTION 'V019 calendar definer ownership, settings or execution privileges invalid';
  END IF;

  IF EXISTS (
    SELECT 1 FROM unnest(ARRAY[
      'public.calendar_availability_caller(bigint)'::regprocedure,
      'public.calendar_availability_visible(bigint,bigint,bigint,boolean)'::regprocedure,
      'public.rust_smtp_imip_sender_authorized(text,text,text,boolean,bigint)'::regprocedure,
      'public.rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz)'::regprocedure,
      'public.rust_smtp_imip_request_gate(jsonb,text)'::regprocedure,
      'public.rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer)'::regprocedure,
      'public.rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz)'::regprocedure,
      'public.rust_smtp_imip_cancel(text,text,text,integer,text,bigint,timestamptz)'::regprocedure
    ]) AS expected(fn)
    LEFT JOIN pg_catalog.pg_proc p ON p.oid = expected.fn
    WHERE p.oid IS NULL OR pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
       OR NOT pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')
       OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f',p.proowner))) a
                   WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
  ) THEN
    RAISE EXCEPTION 'V019 worker-only calendar execution privileges invalid';
  END IF;
END;
$post$;

INSERT INTO public.schema_migrations (version) VALUES (19);

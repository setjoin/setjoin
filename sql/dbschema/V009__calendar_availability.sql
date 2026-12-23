-- #923. Apply with the direct owner through the migration runner's transaction.
-- No event data or scheduling preferences are changed.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
    v_oid oid := pg_catalog.to_regprocedure('public.calendar_query_availability(bigint,bigint,bigint[],jsonb,integer,text)');
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V009 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
        RAISE EXCEPTION 'V009 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V009 requires the owned standard V008 prefix';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc
               WHERE proname = 'calendar_query_availability' AND oid IS DISTINCT FROM v_oid) THEN
        RAISE EXCEPTION 'V009 unexpected overload or shadow routine';
    END IF;
    IF current_user <> 'setjoin_owner' THEN
        -- Bootstrap applies the numbered catalog before the canonical reducer replay.
        IF v_oid IS NOT NULL OR pg_catalog.row_security_active('public.users'::regclass)
           OR EXISTS (SELECT 1 FROM public.users) THEN
            RAISE EXCEPTION 'V009 empty bootstrap required';
        END IF;
        RETURN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                   WHERE oid = v_owner AND rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreatedb))
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V009 isolated migration owner required';
    END IF;
    IF NOT pg_catalog.pg_has_role(v_owner, 'setjoin_worker', 'MEMBER')
       OR pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE') THEN
        RAISE EXCEPTION 'V009 expected isolated worker and owner membership';
    END IF;
    -- A reducer replay can already have installed the reviewed reader.
    IF v_oid IS NULL THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_language l ON p.prolang = l.oid
        WHERE p.oid = v_oid AND p.proowner = 'setjoin_worker'::regrole
          AND p.prokind = 'f' AND p.prorettype = 'jsonb'::regtype
          AND l.lanname = 'plpgsql' AND NOT p.proretset AND NOT p.proleakproof
          AND p.provariadic = 0 AND p.prosupport = 0
          AND p.prosecdef AND p.provolatile = 's' AND p.pronargdefaults = 0
          AND pg_catalog.cardinality(p.proconfig) = 2
          AND 'search_path=pg_catalog,public' = ANY (
                SELECT replace(setting, ' ', '') FROM pg_catalog.unnest(p.proconfig) AS s(setting))
          AND 'timezone=utc' = ANY (
                SELECT lower(setting) FROM pg_catalog.unnest(p.proconfig) AS s(setting))
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex')
               IN ('662eba8f5516ce4ceb2cb72096a384bb21da38167b8baafe0806611716990874')
          AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                          WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                            AND d.objid = p.oid AND d.deptype IN ('e','x'))
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
               WHERE a.grantee NOT IN (v_owner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole)
                  OR a.grantor <> p.proowner OR a.is_grantable)
    ) THEN
        RAISE EXCEPTION 'V009 incompatible calendar routine';
    END IF;
END;
$preflight$;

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
  IF jsonb_array_length(p_windows) NOT BETWEEN 1 AND 7
     OR EXISTS (
       SELECT 1 FROM unnest(p_person_ids) AS p(id) WHERE id IS NOT NULL
        GROUP BY id HAVING count(*) > 1 OR id <= 0 OR id = p_actor_user_id
     )
     OR p_time_zone ~ '^(posix/|right/|localtime$|Factory$)'
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_timezone_names AS z WHERE z.name = p_time_zone) THEN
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
          SELECT e.calendar_id, e.uid, e.start_at, e.end_at, e.status, e.transp,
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
            v_shift      interval := interval '0';
            v_anchor     timestamptz := v_event.start_at;
            v_through    timestamptz := v_page_end;
            v_until      timestamptz;
            v_days       integer;
            v_length     interval := v_event.end_at - v_event.start_at;
            v_starts     timestamptz[] := ARRAY[v_event.start_at];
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
                      v_until := v_text::date::timestamptz;
                    ELSIF v_text ~ '^[0-9]{8}T([01][0-9]|2[0-3])[0-5][0-9][0-5][0-9]Z?$' THEN
                      v_until := (rtrim(v_text, 'Z') || 'Z')::timestamptz;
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

              v_through := least(v_page_end, v_until + interval '1 microsecond');
              v_starts := '{}';
              IF v_through > v_anchor THEN
                IF v_positions IS NOT NULL THEN
                  -- Positions refer to each full frequency period, never the
                  -- page as a whole. Apply COUNT and UNTIL after positioning.
                  IF v_unit = 'week' THEN
                    v_shift := make_interval(days =>
                      public.day_of_week_num(coalesce(v_fields->>'WKST', 'MO')) - 1);
                  END IF;
                  v_anchor := date_trunc(v_unit, v_anchor - v_shift) + v_shift
                              + (v_anchor - date_trunc('day', v_anchor));
                  v_through := date_trunc(v_unit, v_through - interval '1 microsecond' - v_shift)
                               + v_shift + ('1 ' || v_unit)::interval;
                  SELECT string_agg(k || '=' || val, ';' ORDER BY k) INTO v_rule
                    FROM jsonb_each_text(v_fields) AS f(k, val)
                   WHERE k NOT IN ('BYSETPOS','COUNT','UNTIL');
                END IF;
                -- There is at most one generated occurrence per UTC date.
                -- A limit one beyond that bound cannot truncate this page.
                v_days := (v_through - interval '1 microsecond')::date - v_anchor::date + 1;
                IF v_days > 36600 OR extract(year FROM v_anchor) < 1 THEN
                  v_known := false;
                  EXIT;
                END IF;
                IF v_positions IS NULL THEN
                  SELECT array_agg(occ_start) INTO v_starts
                    FROM public.expand_recurrence(v_anchor, v_anchor + v_length, v_rule,
                         v_page_start, v_through, NULL, NULL, v_days + 1);
                ELSE
                  WITH numbered AS (
                    SELECT occ_start,
                           row_number() OVER (PARTITION BY date_trunc(v_unit, occ_start - v_shift)
                                              ORDER BY occ_start) AS forward_pos,
                           row_number() OVER (PARTITION BY date_trunc(v_unit, occ_start - v_shift)
                                              ORDER BY occ_start DESC) AS reverse_pos
                      FROM public.expand_recurrence(v_anchor, v_anchor + v_length, v_rule,
                           v_anchor, v_through, NULL, NULL, v_days + 1)
                  ), picked AS (
                    SELECT occ_start FROM numbered
                     WHERE occ_start >= v_event.start_at AND occ_start < v_page_end
                       AND (v_until IS NULL OR occ_start <= v_until)
                       AND (forward_pos = ANY(v_positions) OR -reverse_pos = ANY(v_positions))
                     ORDER BY occ_start LIMIT (v_fields->>'COUNT')::integer
                  )
                  SELECT array_agg(occ_start) INTO v_starts FROM picked
                   WHERE occ_start + v_length > v_page_start;
                END IF;
              END IF;
            END IF;

            -- RDATE adds explicit starts independently of rule COUNT. Remove
            -- exact excluded or overridden starts before clipping intervals.
            WITH starts AS (
              SELECT unnest(v_starts || v_event.rdate)
              EXCEPT
              SELECT unnest(v_event.exdate || v_event.overrides)
            ), spans AS (
              SELECT tstzrange(t, t + v_length, '[)') AS span FROM starts AS s(t)
            )
            SELECT array_agg(span) INTO v_series FROM spans WHERE span && v_requested;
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

REVOKE ALL ON FUNCTION public.calendar_query_availability(bigint,bigint,bigint[],jsonb,integer,text) FROM PUBLIC;
GRANT CREATE ON SCHEMA public TO setjoin_worker;
ALTER FUNCTION public.calendar_query_availability(bigint,bigint,bigint[],jsonb,integer,text) OWNER TO setjoin_worker;
REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
GRANT EXECUTE ON FUNCTION public.calendar_query_availability(bigint,bigint,bigint[],jsonb,integer,text) TO setjoin_app, setjoin_owner, setjoin_worker;
INSERT INTO public.schema_migrations (version) VALUES (9);

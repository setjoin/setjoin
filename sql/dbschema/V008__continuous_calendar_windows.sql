-- #923. Apply with the direct owner through the migration runner's transaction.
-- No event data or scheduling preferences are changed.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
    v_oid oid := pg_catalog.to_regprocedure('public.calendar_find_free_slots(bigint,bigint[],timestamptz,timestamptz,integer,integer,time,time,integer)');
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V008 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
        RAISE EXCEPTION 'V008 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V008 requires the owned standard V007 prefix';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc
               WHERE proname = 'calendar_find_free_slots' AND oid IS DISTINCT FROM v_oid) THEN
        RAISE EXCEPTION 'V008 unexpected overload or shadow routine';
    END IF;
    IF current_user <> 'setjoin_owner' THEN
        -- Bootstrap applies the numbered catalog before the canonical reducer replay.
        IF v_oid IS NOT NULL OR pg_catalog.row_security_active('public.users'::regclass)
           OR EXISTS (SELECT 1 FROM public.users) THEN
            RAISE EXCEPTION 'V008 empty bootstrap required';
        END IF;
        RETURN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                   WHERE oid = v_owner AND rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreatedb))
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V008 isolated migration owner required';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_language l ON p.prolang = l.oid
        WHERE p.oid = v_oid AND p.proowner = v_owner
          AND p.prokind = 'f' AND p.prorettype = 'jsonb'::regtype
          AND l.lanname = 'plpgsql' AND NOT p.proretset AND NOT p.proleakproof
          AND p.provariadic = 0 AND p.prosupport = 0
          AND NOT p.prosecdef AND p.provolatile = 'v' AND p.pronargdefaults = 5 AND p.proconfig IS NULL
          AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex')
               IN ('e07816220107113c42a02eb3b359777264cdb184a763e0d8bd4f31aca957db14', '2074e785f88244d6da4abe8b39426cee4347d4e66ac2221b45ad01ccb3225c3e')
          AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                          WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                            AND d.objid = p.oid AND d.deptype IN ('e','x'))
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
               WHERE a.grantee NOT IN (v_owner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole)
                  OR a.grantor <> p.proowner OR a.is_grantable)
    ) THEN
        RAISE EXCEPTION 'V008 incompatible calendar routine';
    END IF;
END;
$preflight$;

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

  v_free_busy := calendar_free_busy(p_mailbox_id, p_user_ids, p_start, p_end);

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
INSERT INTO public.schema_migrations (version) VALUES (8);

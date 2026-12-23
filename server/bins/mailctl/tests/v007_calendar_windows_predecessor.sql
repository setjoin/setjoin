-- #923. Historical fixture from 5f7ad9abc253 for disposable owner-upgrade tests.
-- Restore V007's slot logic only for that prefix. V008 already has the current body.
SET LOCAL search_path = pg_catalog, public;
SET LOCAL lock_timeout = '2s';
DO $fixture$
BEGIN
    IF current_database() !~ '^(gofree_[a-zA-Z0-9_]+|[a-zA-Z0-9_]+_test)$'
       OR current_user <> session_user
       OR current_user IN ('setjoin_app', 'setjoin_worker', 'setjoin_owner')
       OR row_security_active('public.users'::regclass)
       OR EXISTS (SELECT FROM public.users)
       OR NOT EXISTS (SELECT FROM pg_database WHERE datname = current_database()
                      AND datdba = 'setjoin_owner'::regrole)
       OR (SELECT COALESCE(array_agg(version ORDER BY version), ARRAY[]::integer[]) FROM public.schema_migrations)
             NOT IN (ARRAY[1,2,3,4,5,6,7], ARRAY[1,2,3,4,5,6,7,8]) THEN
        RAISE EXCEPTION 'expected the empty disposable V007 or V008 predecessor';
    END IF;
END;
$fixture$;

DROP FUNCTION public.calendar_query_availability(bigint,bigint,bigint[],jsonb,integer,text);

DO $historical$
BEGIN
    IF (SELECT max(version) FROM public.schema_migrations) = 7 THEN
        EXECUTE $predecessor$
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

    -- Only consider slots within working hours on each day
    v_day := v_slot_candidate::DATE;
    v_day_start := (v_day + p_working_start)::TIMESTAMPTZ;
    v_day_end := (v_day + p_working_end)::TIMESTAMPTZ;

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
                AND (ivl->>'end')::TIMESTAMPTZ < v_slot_candidate
            ),
            v_day_start
          )
        ) INTO v_block_start
        FROM jsonb_array_elements(v_free_busy) AS ub,
             jsonb_array_elements(ub->'intervals') AS vi(ivl);

        v_block_min := EXTRACT(EPOCH FROM (COALESCE(v_block_end, v_day_end) -
                                           COALESCE(v_block_start, v_day_start)))::INT / 60;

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
$predecessor$;
    END IF;
END;
$historical$;

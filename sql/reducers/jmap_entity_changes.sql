-- jmap_entity_changes: real per-(mailbox,datatype) JMAP /changes delta from the
-- shared journal. Like jmap_email_changes, page complete state groups before
-- collapsing each entity. Satellite reducers use entity_state() as their token.
CREATE OR REPLACE FUNCTION jmap_entity_changes(
  p_mailbox_id  BIGINT,
  p_datatype    TEXT,
  p_since_state TEXT,
  p_max_changes INT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_current   BIGINT := entity_state(p_mailbox_id, p_datatype);  -- R1: auth-derived mailbox
  v_since     BIGINT := p_since_state::BIGINT;
  v_oldest    BIGINT;
  v_new_state BIGINT;
  v_next_seq  BIGINT;
  v_created   BIGINT[] := '{}';
  v_updated   BIGINT[] := '{}';
  v_destroyed BIGINT[] := '{}';
  v_has_more        BOOLEAN  := FALSE;
  v_tombstone_floor TIMESTAMPTZ;
  v_cursor_at       TIMESTAMPTZ;
  r RECORD;
BEGIN
  IF v_since > v_current THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Pruned: sinceState predates the oldest retained journal row for this datatype.
  -- Guard v_since>0: sinceState=0 always means "full history from start", never pruned.
  SELECT MIN(state_seq) INTO v_oldest
    FROM jmap_changes_journal
   WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype;  -- R1
  IF v_since > 0 AND (v_oldest IS NULL OR v_since < v_oldest - 1) THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Resync sentinel anywhere in (sinceState, currentState] → coarse path → BZ011.
  IF EXISTS (
    SELECT 1 FROM jmap_changes_journal
     WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype
       AND state_seq > v_since AND op = 'resync'  -- R1
  ) THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Wave 2.6 (#553): if revocation tombstones have been pruned past this cursor
  -- (or no journal entry <= v_since remains to bound cursor age — fail-closed),
  -- force a mandatory full scope-membership reconcile via BZ011.
  v_tombstone_floor := public.sync_tombstone_floor_at();
  IF v_since > 0 AND v_tombstone_floor > '-infinity'::timestamptz THEN
    SELECT MAX(created_at)
      INTO v_cursor_at
      FROM jmap_changes_journal
     WHERE mailbox_id = p_mailbox_id
       AND datatype = p_datatype
       AND state_seq <= v_since;  -- R1
    IF v_cursor_at IS NULL OR v_cursor_at < v_tombstone_floor THEN
      RAISE EXCEPTION 'Cannot calculate changes'
        USING ERRCODE = 'BZ011',
              HINT = '{"type":"cannotCalculateChanges","reason":"tombstoneFloorExceeded"}';
    END IF;
  END IF;

  v_new_state := v_current;

  -- Count each ID at first appearance. Equal ranks keep a state group atomic,
  -- even when it exceeds the soft cap. Repeated IDs cost no extra slots.
  IF p_max_changes > 0 THEN
    WITH first_seen AS (
      SELECT MIN(state_seq) AS seq
        FROM jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype
         AND state_seq > v_since AND state_seq <= v_current
       GROUP BY entity_id
    ), ranked AS (
      SELECT seq, rank() OVER (ORDER BY seq) AS first_position FROM first_seen
    )
    SELECT MIN(seq) INTO v_next_seq FROM ranked WHERE first_position > p_max_changes;

    IF v_next_seq IS NOT NULL THEN
      SELECT MAX(state_seq) INTO v_new_state
        FROM jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype
         AND state_seq > v_since AND state_seq < v_next_seq;
      v_has_more := TRUE;
    END IF;
  END IF;

  -- An update or destruction on a later page must not hide an earlier creation.
  FOR r IN
    WITH per_id AS (
      SELECT entity_id,
             (array_agg(op ORDER BY state_seq DESC))[1] AS latest_op,
             bool_or(op = 'created')   AS had_created,
             MAX(state_seq)            AS max_seq
        FROM jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype
         AND state_seq > v_since AND state_seq <= v_new_state AND op <> 'resync'  -- R1
       GROUP BY entity_id
    )
    SELECT entity_id, latest_op, had_created, max_seq
      FROM per_id
     ORDER BY max_seq, entity_id
  LOOP
    -- RFC 8620 §5.2: created+destroyed since oldState → noop (omit from all lists).
    IF r.had_created AND r.latest_op = 'destroyed' THEN
      CONTINUE;
    END IF;

    IF r.latest_op = 'destroyed' THEN
      v_destroyed := v_destroyed || r.entity_id;
    ELSIF r.had_created THEN
      v_created   := v_created   || r.entity_id;
    ELSE
      v_updated   := v_updated   || r.entity_id;
    END IF;
  END LOOP;

  RETURN jsonb_build_object(
    'accountId',     p_mailbox_id::TEXT,
    'oldState',      p_since_state,
    'newState',      v_new_state::TEXT,
    'hasMoreChanges', v_has_more,
    'created',   v_created::TEXT[],
    'updated',   v_updated::TEXT[],
    'destroyed', v_destroyed::TEXT[]
  );
END;
$$ LANGUAGE plpgsql STABLE;

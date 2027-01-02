--
-- meeting_participant_event.sql: Meet B1 Task 6 — the webhook-fact ingest
-- (C0 spike §2 finding 2: webhooks are facts, NEVER authorization). Called
-- only by the verified LiveKit webhook receiver. Worker cleanup has its
-- own conditional reducer. There is no caller identity and this must
-- never raise: a raise 500s a retried webhook, and LiveKit will just retry
-- the same 500 forever.
--
-- SECURITY DEFINER + worker-owned (V134 / native-RLS W4 wave — the
-- meeting_lobby.sql create/poll precedent verbatim): the webhook surface has
-- NO caller GUC, so no invoker-rights policy can ever admit its writes under
-- the flipped setjoin_app posture. Safe as DEFINER because the reducer
-- self-scopes by the server-resolved room_name (never a caller identity)
-- and only projects loss-tolerant SFU facts. Pinned search_path per
-- ARCH-018 (the classic DEFINER escalation foot-gun).
--
-- Loss-tolerant + idempotent throughout: an unknown room, an unknown
-- identity, or an already-applied transition is a silent no-op, not an
-- error — retried/out-of-order webhook delivery is the expected case here,
-- not a fault. Emits notify_meet_state ONLY on a real state transition
-- (idempotent replays stay silent, matching every other meet reducer's
-- push contract).
CREATE OR REPLACE FUNCTION meeting_participant_event(
    p_room_name uuid, p_event text, p_identity text DEFAULT NULL,
    p_at timestamptz DEFAULT now()
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_meeting_id  bigint;
    v_state       text;
    v_breakout_id bigint;
BEGIN
    -- Resolve only the meeting key before the lock. Re-read the binding
    -- and state afterwards, including the parent of a child-room event.
    SELECT id INTO v_meeting_id FROM meetings WHERE room_name = p_room_name;
    IF NOT FOUND THEN
        SELECT meeting_id, id INTO v_meeting_id, v_breakout_id
          FROM meeting_breakouts WHERE room_name = p_room_name;
        IF NOT FOUND THEN
            RETURN;
        END IF;
    END IF;
    PERFORM public.meeting_activity_lock(v_meeting_id);
    SELECT m.state INTO v_state FROM meetings m
     WHERE m.id = v_meeting_id
       AND ((v_breakout_id IS NULL AND m.room_name = p_room_name)
         OR EXISTS (SELECT 1 FROM meeting_breakouts b
                     WHERE b.id = v_breakout_id AND b.meeting_id = m.id
                       AND b.room_name = p_room_name));
    IF NOT FOUND THEN
        RETURN;
    END IF;

    IF p_event = 'participant_joined' THEN
        -- banned_at IS NULL guards against un-kicking a banned participant:
        -- a retried/out-of-order participant_joined (LiveKit retries
        -- webhooks; delivery is unordered and not guaranteed) must never
        -- restore authorization a reducer already revoked (spike §2 finding
        -- 2 — webhooks are facts, never authorization; meeting_member_role
        -- derives role from left_at IS NULL, so clearing it un-kicks the
        -- caller on the control plane). v_state <> 'ended' guards against
        -- resurrecting a ghost participant into a meeting that already
        -- concluded.
        UPDATE meeting_participants
           SET joined_at = COALESCE(joined_at, p_at), left_at = NULL
         WHERE meeting_id = v_meeting_id AND identity = p_identity
           AND banned_at IS NULL AND v_state <> 'ended';
        -- unknown identity, a banned identity, or an ended meeting: silent
        -- no-op; the reconcile sweep self-heals unknown-identity races.

    ELSIF p_event = 'participant_left' THEN
        -- B3 (§4.1, do not "simplify" this back): left_at stamps ONLY when
        -- the leave comes from the room the participant is currently
        -- ASSIGNED to (assignment is reducer truth, updated before the
        -- eviction fires). A leave from any other room is expected move
        -- churn → silent no-op. Both webhook orderings of a move are
        -- pgTAP-pinned (meet_breakouts.pg).
        UPDATE meeting_participants p
           SET left_at = COALESCE(p.left_at, p_at)
         WHERE p.meeting_id = v_meeting_id AND p.identity = p_identity
           AND ((v_breakout_id IS NULL AND p.breakout_id IS NULL)
             OR p.breakout_id = v_breakout_id);

    ELSIF p_event = 'room_started' THEN
        -- a child room going live never flips meeting state.
        UPDATE meetings SET state = 'live'
         WHERE id = v_meeting_id AND state = 'scheduled' AND v_breakout_id IS NULL;
        IF FOUND THEN
            PERFORM notify_meet_state(v_meeting_id, 'meeting_state', jsonb_build_object('state', 'live'));
        END IF;
        -- an already-live or already-ended meeting: no-op (never re-flips
        -- ended back to live).

    ELSIF p_event = 'room_finished' AND v_breakout_id IS NOT NULL THEN
        -- D12 accept-as-close: a child room_finished while its row is still
        -- 'open' is a breakout-close FACT for THAT one row (idempotent,
        -- never a meeting end) — the SFU never self-finishes an open
        -- breakout in practice (D12's pinned generous 86400/86400 params),
        -- but a lost/late webhook or a stray SFU housekeeping finish must
        -- still be absorbed honestly instead of leaving the row stuck open.
        UPDATE meeting_breakouts SET state = 'closed', closed_at = p_at
         WHERE id = v_breakout_id AND meeting_id = v_meeting_id AND state = 'open';
        IF FOUND THEN
            UPDATE meeting_participants SET breakout_id = NULL
             WHERE breakout_id = v_breakout_id AND meeting_id = v_meeting_id;
            PERFORM notify_meet_state(v_meeting_id, 'breakout_closed',
                                       jsonb_build_object('breakoutId', v_breakout_id));
        END IF;
        -- an already-closed child row: silent no-op (idempotent replay).

    ELSIF p_event = 'room_finished' AND v_state <> 'ended' THEN
        PERFORM public.meeting_end_transition(v_meeting_id, NULL, COALESCE(p_at, statement_timestamp()));
    END IF;
    -- an unrecognized p_event (B2's egress_* events, or anything else the
    -- SFU ever adds): silent no-op — Go only forwards the event names it
    -- knows, but a webhook body is untrusted input; never raise on it.
    -- egress_* events ride meeting_recording_event, not this reducer.
END;
$$;
SELECT apply_worker_ownership('meeting_participant_event(uuid,text,text,timestamptz)'::regprocedure);

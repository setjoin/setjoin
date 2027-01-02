-- group_moderation_approval_decide: inbound group-moderation consumer wrapper (T8).
-- Delegates to approval_decide (SoD + approver-authorization + audit + notify), then:
--   approved → replay the stored arguments with the held group ID. Delivery
--              expands the group to members exactly as a live inbound would, reusing the
--              PERSISTED verdict verbatim (NO S/MIME / DMARC / spam re-verify — the
--              verdict columns are read straight out of deliver_params). The held row is
--              dropped only after at least one member receives the message. Otherwise
--              BZ333 rolls back the decision and the approval remains retryable.
--   denied   → drop the held row (the post never reaches the members).
-- SECURITY INVOKER (no privilege elevation). Returns the final lifecycle status
-- ('applied' | 'denied'). Errors propagate from approval_decide (BZ106 SoD /
-- BZ107 not-the-approver / BZ108 not-found-or-not-pending).
CREATE OR REPLACE FUNCTION group_moderation_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text,
  p_signed_exp bigint
) RETURNS text SET search_path = pg_catalog, public, pg_temp
SET app.smtp_moderation_replay = 'true' AS $$
DECLARE
  v_status text;
  v_p      jsonb;
  v_group  bigint;
  v_envelope jsonb;
  v_result jsonb;
BEGIN
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment, p_signed_exp);

  -- Consume the hold exactly once. A missing or duplicate hold cannot be
  -- reported as a successful release. Delivery failure restores the hold.
  DELETE FROM public.held_inbound_messages h
   WHERE h.approval_request_id = p_request_id
     AND EXISTS (SELECT 1 FROM public.approval_requests r
                  WHERE r.id = h.approval_request_id AND r.consumer_type = 'mail.group_moderation'
                    AND r.status = v_status AND r.decided_by_user_id = p_actor)
  RETURNING h.deliver_params, h.group_id, h.envelope INTO v_p, v_group, v_envelope;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'held group message not found' USING ERRCODE = 'BZ108';
  END IF;
  IF v_status = 'approved' THEN
    -- Replay only the recorded envelope, never From or Sender. An older
    -- hold without an envelope still releases without a vacation response.
    IF v_group IS NOT NULL THEN
      v_result := public.deliver_internal_v3(v_p,
        COALESCE(v_envelope->>'rcpt_to',v_p->>'p_rcpt_addr'),v_group,v_envelope->>'mail_from');
    END IF;
    IF v_result->>'outcome' IS DISTINCT FROM 'expanded' OR NOT EXISTS (
      SELECT 1 FROM jsonb_array_elements(v_result->'leaves') leaf
       WHERE leaf->>'outcome'='delivered' AND leaf->>'message_id' IS NOT NULL
    ) THEN
      RAISE EXCEPTION 'no group member received the held message'
        USING ERRCODE = 'BZ333', HINT = '{"type":"group_delivery_failed"}';
    END IF;
    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'mail.group_moderation'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
    END IF;

    PERFORM audit_write(
      p_actor, 'approval_applied', 'approval_request', p_request_id,
      NULL, jsonb_build_object('consumer_type', 'mail.group_moderation'),
      NULL, p_comment, 'core'
    );

    RETURN 'applied';
  END IF;

  RETURN v_status;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER;

CREATE OR REPLACE FUNCTION group_moderation_approval_decide(
  p_request_id bigint, p_actor bigint, p_decision text, p_comment text
) RETURNS text LANGUAGE plpgsql VOLATILE
SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp
SET app.smtp_moderation_replay = 'true' AS $$
BEGIN
  RETURN public.group_moderation_approval_decide(p_request_id, p_actor, p_decision, p_comment, NULL::bigint);
END;
$$;

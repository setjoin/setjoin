-- mailserver/sql/reducers/drive_share_approval_decide.sql
-- drive.share consumer decide wrapper. SECURITY DEFINER, owned by
-- setjoin_worker (BYPASSRLS) via the V115-genre DO block footer (AUTOPLAN
-- batch-2 #1, BLOCKER — the exact drive_folder_member_grant posture): the
-- approver is usually not a member of the space being shared, so the member
-- INSERT below fails drive_space_members_write's WITH CHECK (manager-of-THIS-
-- space OR self) under an un-escalated run. Bind the caller before the
-- space lookup. approval_decide checks SoD and approver authority (BZ106/107/108).
-- Apply = upsert the member row from the payload {space_id, grantee, role}.
-- audit: EXEMPT ACL mutation on owned Drive objects; carries drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_share_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text,
  p_signed_exp bigint
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_status text;
  v_req    record;
  v_space_id bigint;
  v_grantee bigint;
  v_acl_mode text;
  v_bump record;
BEGIN
  IF NOT public.rls_caller_is_privileged()
     AND (p_actor IS NULL OR NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_actor) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  -- approval_decide takes the global audit lock. Reserve the reviewed
  -- space first, then verify that the locked decision still names it.
  SELECT (r.payload->>'space_id')::bigint INTO v_space_id
    FROM public.approval_requests r
   WHERE r.id=p_request_id AND r.consumer_type='drive.share' AND r.status='pending'
     AND ((r.approver_kind='user' AND r.approver_ref=p_actor)
       OR (r.approver_kind='role_group' AND EXISTS (
         SELECT 1 FROM public.admin_role_assignments a
          WHERE a.user_id=p_actor AND a.role_group_id=r.approver_ref)));
  IF FOUND THEN PERFORM public.drive_tree_lock(v_space_id); END IF;
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment, p_signed_exp);

  SELECT requester_user_id, payload INTO v_req
    FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'drive.share'
     AND (payload->>'space_id')::bigint = v_space_id
     AND status = v_status AND decided_by_user_id = p_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request does not match drive.share' USING ERRCODE = 'BZ108';
  END IF;

  IF v_status = 'approved' THEN
    -- A new version or a stronger policy may have committed since request.
    -- Raising also rolls the approval decision back, leaving it retryable.
    IF public.drive_space_worm_pending(v_space_id) THEN
      RAISE EXCEPTION 'space WORM locks pending' USING ERRCODE='BZ145',
        HINT='{"type":"immutable","detail":"share blocked until the retention lock is applied"}';
    END IF;
    IF (v_req.payload->>'role') NOT IN ('manager','editor','viewer') THEN
      RAISE EXCEPTION 'invalid role in payload' USING ERRCODE = 'BZ141',
        HINT = '{"type":"invalidArguments","detail":"role must be manager|editor|viewer"}';
    END IF;
    v_grantee:=(v_req.payload->>'grantee')::bigint;
    SELECT acl_mode INTO v_acl_mode FROM public.drive_spaces WHERE id=v_space_id;
    INSERT INTO drive_space_members (space_id, user_id, role, granted_by)
    VALUES (v_space_id, v_grantee,
            v_req.payload->>'role', v_req.requester_user_id)
    ON CONFLICT (space_id, user_id) DO UPDATE SET role = EXCLUDED.role;

    IF v_acl_mode='acl' THEN
      SELECT * INTO v_bump FROM public.drive_acl_bump(
        v_space_id,'user',v_grantee,NULL,'member_grant');
    END IF;

    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'drive.share'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
    END IF;
    PERFORM drive_notify_change(v_space_id, 0, 'member');
    PERFORM drive_access_audit(p_actor, v_space_id, 'share.approved',
                               'user', v_grantee,
                               NULL, jsonb_build_object('role', v_req.payload->>'role',
                                                        'request_id', p_request_id),
                               NULL, p_comment);
    RETURN 'applied';
  END IF;

  PERFORM drive_access_audit(p_actor, (v_req.payload->>'space_id')::bigint, 'share.denied',
                             'user', (v_req.payload->>'grantee')::bigint,
                             NULL, jsonb_build_object('request_id', p_request_id), NULL, p_comment);
  RETURN v_status;
END;
$$;

CREATE OR REPLACE FUNCTION drive_share_approval_decide(
  p_request_id bigint, p_actor bigint, p_decision text, p_comment text
) RETURNS text LANGUAGE plpgsql VOLATILE
SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  RETURN public.drive_share_approval_decide(p_request_id, p_actor, p_decision, p_comment, NULL::bigint);
END;
$$;

SELECT apply_worker_ownership('drive_share_approval_decide(BIGINT, BIGINT, TEXT, TEXT, BIGINT)'::regprocedure);
SELECT apply_worker_ownership('drive_share_approval_decide(BIGINT, BIGINT, TEXT, TEXT)'::regprocedure);

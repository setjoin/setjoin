-- mailserver/sql/reducers/drive_export_approval_decide.sql
-- drive.export applies the reviewed export under the same elevated authority
-- as drive_folder_member_grant.
-- SECURITY DEFINER, owned by setjoin_worker (BYPASSRLS) via the V115-genre DO
-- block footer below. The approver is virtually never a space member, so an
-- INVOKER-rights run would fail: drive_export_grants' INSERT is fine (minted_by
-- = the approver = current user), but nothing here relies on approver
-- membership to be correct — the footer exists because setjoin_owner (the
-- migration-loading role) is NOBYPASSRLS and FORCE binds owners too (P1 Locked
-- resolution R1), so a DEFINER function left un-ALTER'd runs under whatever
-- role loaded it, not a BYPASSRLS identity. Authorization is entirely
-- approval_decide's SoD/approver-auth (BZ106/107/108); every statement below
-- is scoped by the request row's OWN payload — nothing here reads a
-- caller-supplied id beyond p_request_id/p_actor, both bound by approval_decide.
-- G2: expires_at = now() (DECIDE time) + payload ttl_minutes — a request aged
-- past its original TTL still yields a live grant on approval.
-- audit: EXEMPT ACL mutation on owned Drive objects; carries drive_access_audit trail
CREATE OR REPLACE FUNCTION drive_export_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text,
  p_signed_exp bigint
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_status text;
  v_space_id bigint;
  v_req    record;
BEGIN
  IF NOT public.rls_caller_is_privileged()
     AND (p_actor IS NULL OR NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_actor) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  -- approval_decide takes the global audit lock. Reserve the reviewed
  -- space first, then verify that the locked decision still names it.
  SELECT (r.payload->>'space_id')::bigint INTO v_space_id
    FROM public.approval_requests r
   WHERE r.id=p_request_id AND r.consumer_type='drive.export' AND r.status='pending'
     AND ((r.approver_kind='user' AND r.approver_ref=p_actor)
       OR (r.approver_kind='role_group' AND EXISTS (
         SELECT 1 FROM public.admin_role_assignments a
          WHERE a.user_id=p_actor AND a.role_group_id=r.approver_ref)));
  IF FOUND THEN PERFORM public.drive_tree_lock(v_space_id); END IF;
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment, p_signed_exp);

  SELECT requester_user_id, payload INTO v_req
    FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'drive.export'
     AND (payload->>'space_id')::bigint = v_space_id
     AND status = v_status AND decided_by_user_id = p_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request does not match drive.export' USING ERRCODE = 'BZ108';
  END IF;

  IF v_status = 'approved' THEN
    INSERT INTO drive_export_grants
      (version_id, space_id, grantee, action, token_hash, approval_id, minted_by, expires_at)
    VALUES ((v_req.payload->>'version_id')::bigint,
            (v_req.payload->>'space_id')::bigint,
            v_req.requester_user_id,
            v_req.payload->>'action',
            v_req.payload->>'token_hash',
            p_request_id,
            p_actor,
            now() + ((v_req.payload->>'ttl_minutes')::int || ' minutes')::interval);  -- G2

    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'drive.export'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
    END IF;
    PERFORM drive_access_audit(p_actor, (v_req.payload->>'space_id')::bigint, 'export.approve',
                               'version', (v_req.payload->>'version_id')::bigint,
                               NULL, jsonb_build_object('request_id', p_request_id,
                                                        'action', v_req.payload->>'action'),
                               NULL, p_comment);
    RETURN 'applied';
  END IF;

  PERFORM drive_access_audit(p_actor, (v_req.payload->>'space_id')::bigint, 'export.deny',
                             'version', (v_req.payload->>'version_id')::bigint,
                             NULL, jsonb_build_object('request_id', p_request_id), NULL, p_comment);
  RETURN v_status;
END;
$$;

CREATE OR REPLACE FUNCTION drive_export_approval_decide(
  p_request_id bigint, p_actor bigint, p_decision text, p_comment text
) RETURNS text LANGUAGE plpgsql VOLATILE
SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  RETURN public.drive_export_approval_decide(p_request_id, p_actor, p_decision, p_comment, NULL::bigint);
END;
$$;

SELECT apply_worker_ownership('drive_export_approval_decide(BIGINT, BIGINT, TEXT, TEXT, BIGINT)'::regprocedure);
SELECT apply_worker_ownership('drive_export_approval_decide(BIGINT, BIGINT, TEXT, TEXT)'::regprocedure);

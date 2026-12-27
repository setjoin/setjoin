CREATE OR REPLACE FUNCTION public.mail_delegation_admin_revoke(
  p_actor_user_id bigint, p_mailbox_id bigint, p_grantee_user_id bigint, p_reason text
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_removed JSONB;
BEGIN
  IF NULLIF(btrim(p_reason),'') IS NULL THEN
    RAISE EXCEPTION 'Audit reason required' USING ERRCODE='BZ301';
  END IF;
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id) FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;
  WITH removed AS (
    DELETE FROM mailbox_delegates md
    WHERE md.mailbox_id = p_mailbox_id
      AND md.user_id = p_grantee_user_id
      AND EXISTS (SELECT 1 FROM mailboxes
                   WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id))
    RETURNING md.permission
  )
  SELECT jsonb_agg(permission) INTO v_removed FROM removed;

  IF v_removed IS NULL THEN
    IF NOT EXISTS (SELECT 1 FROM mailboxes
                    WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id)) THEN
      RAISE EXCEPTION 'Mailbox not found'
        USING ERRCODE = 'BZ114',
              HINT = jsonb_build_object('type','sharing_not_owner',
                                        'mailbox_id', p_mailbox_id)::TEXT;
    END IF;
    RETURN;  -- administrator, nothing to revoke: idempotent
  END IF;

  -- D8: one immutable audit row per revoke, tier core.
  PERFORM audit_write(
    p_actor_user_id, 'mailbox_delegate_revoked', 'mailbox_delegate', p_mailbox_id,
    jsonb_build_object('mailbox_id', p_mailbox_id,
                       'grantee_user_id', p_grantee_user_id,
                       'permissions', v_removed),
    NULL,
    NULL, p_reason, 'core');
  PERFORM public.emit_scope_revoked(
    p_grantee_user_id, 'mailbox', p_mailbox_id, 'delegate_revoked', NULL
  );
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_delegation_admin_revoke(bigint,bigint,bigint,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_delegation_admin_revoke(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_delegation_admin_revoke(bigint,bigint,bigint,text) TO setjoin_worker;

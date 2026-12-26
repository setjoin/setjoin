CREATE OR REPLACE FUNCTION public.mail_delegation_admin_grant(
  p_actor_user_id bigint, p_mailbox_id bigint, p_grantee_email text, p_permission text, p_reason text
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_grantee_uid BIGINT;
BEGIN
  IF NULLIF(btrim(p_reason),'') IS NULL THEN
    RAISE EXCEPTION 'Audit reason required' USING ERRCODE='BZ301';
  END IF;
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id) AND enabled AND public.mailbox_lifecycle_access_allowed(p_mailbox_id) FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;
  -- Permission must be one of the existing mailbox_delegates levels (D1: the
  -- table's CHECK set is THE model; no new enum).
  IF p_permission IS NULL
     OR p_permission NOT IN ('read','send_as','send_on_behalf','full_access','manage_calendar') THEN
    RAISE EXCEPTION 'Invalid delegate permission level'
      USING ERRCODE = 'BZ115',
            HINT = jsonb_build_object('type','sharing_invalid_permission',
                                      'permission', COALESCE(p_permission,''))::TEXT;
  END IF;

  -- Grantee resolved address-aware (primary ∪ alias ∪ UPN) through the one
  -- seam (ADR-004), never a hand-join.
  SELECT user_id INTO v_grantee_uid FROM resolve_identity(p_grantee_email);
  IF v_grantee_uid IS NULL THEN
    RAISE EXCEPTION 'Grantee not found'
      USING ERRCODE = 'BZ114',
            HINT = jsonb_build_object('type','sharing_grantee_not_found')::TEXT;
  END IF;

  -- R3: ownership in the same statement as the mutation (no TOCTOU).
  -- ON CONFLICT DO NOTHING → idempotent re-grant (FOUND=false, no audit).
  INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by)
  SELECT p_mailbox_id, v_grantee_uid, p_permission, p_actor_user_id
  WHERE EXISTS (SELECT 1 FROM mailboxes
                 WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id) AND enabled AND public.mailbox_lifecycle_access_allowed(p_mailbox_id))
  ON CONFLICT (mailbox_id, user_id, permission) DO NOTHING;

  IF NOT FOUND THEN
    IF NOT EXISTS (SELECT 1 FROM mailboxes
                    WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id) AND enabled AND public.mailbox_lifecycle_access_allowed(p_mailbox_id)) THEN
      RAISE EXCEPTION 'Mailbox not found'
        USING ERRCODE = 'BZ114',
              HINT = jsonb_build_object('type','sharing_not_owner',
                                        'mailbox_id', p_mailbox_id)::TEXT;
    END IF;
    RETURN;  -- administrator re-granting an existing row: idempotent no-op
  END IF;

  -- D8: one immutable audit row per grant, tier core.
  PERFORM audit_write(
    p_actor_user_id, 'mailbox_delegate_granted', 'mailbox_delegate', p_mailbox_id,
    NULL,
    jsonb_build_object('mailbox_id', p_mailbox_id,
                       'grantee_user_id', v_grantee_uid,
                       'permission', p_permission),
    NULL, p_reason, 'core');
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_delegation_admin_grant(bigint,bigint,text,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_delegation_admin_grant(bigint,bigint,text,text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_delegation_admin_grant(bigint,bigint,text,text,text) TO setjoin_worker;

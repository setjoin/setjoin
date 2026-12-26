CREATE OR REPLACE FUNCTION public.mail_submit_identity(
  p_user_id bigint, p_mailbox_id bigint, p_from_addr text, p_mode text, p_lock boolean
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_actor public.users%ROWTYPE;
  v_box public.mailboxes%ROWTYPE;
  v_personal bigint;
  v_mode text := p_mode;
  v_selector text := lower(btrim(p_from_addr));
  v_shared text;
  v_behalf boolean;
  v_grant public.mailbox_delegates%ROWTYPE;
BEGIN
  IF p_lock THEN
    PERFORM 1 FROM public.users WHERE id=p_user_id FOR SHARE;
    PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id
      OR (user_id=p_user_id AND is_primary) ORDER BY id FOR UPDATE;
    PERFORM 1 FROM public.mailbox_lifecycle l JOIN public.mailboxes mb ON mb.id=l.mailbox_id
      WHERE mb.id=p_mailbox_id OR (mb.user_id=p_user_id AND mb.is_primary)
      ORDER BY l.mailbox_id FOR SHARE OF l;
    PERFORM 1 FROM public.mailbox_delegates
      WHERE mailbox_id=p_mailbox_id AND user_id=p_user_id ORDER BY permission FOR SHARE;
    PERFORM 1 FROM public.aliases a JOIN public.mailboxes m ON m.id=a.mailbox_id
      WHERE lower(a.email)=v_selector AND (a.mailbox_id=p_mailbox_id
        OR (m.user_id=p_user_id AND m.is_primary)) FOR SHARE OF a;
  END IF;
  SELECT * INTO v_actor FROM public.users WHERE id=p_user_id AND enabled;
  SELECT * INTO v_box FROM public.mailboxes WHERE id=p_mailbox_id AND enabled
    AND public.mailbox_lifecycle_access_allowed(id);
  IF v_actor.id IS NULL OR v_box.id IS NULL THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ002', HINT='{"type":"forbidden"}';
  END IF;
  IF NULLIF(v_selector,'') IS NULL OR v_selector ~ '[[:cntrl:]]' OR p_from_addr<>btrim(p_from_addr) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  SELECT id INTO v_personal FROM public.mailboxes WHERE user_id=p_user_id AND is_primary
    AND enabled AND public.mailbox_lifecycle_access_allowed(id);
  IF lower(v_box.email)=v_selector THEN
    v_shared := v_box.email;
  ELSE
    SELECT email INTO v_shared FROM public.aliases WHERE mailbox_id=p_mailbox_id AND lower(email)=v_selector;
  END IF;
  IF v_box.user_id=p_user_id THEN
    IF v_shared IS NULL OR COALESCE(v_mode,'owner') <> 'owner' THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    v_mode := 'owner';
  ELSE
    v_behalf := lower(v_actor.email)=v_selector OR EXISTS (
      SELECT 1 FROM public.aliases WHERE mailbox_id=v_personal AND lower(email)=v_selector);
    IF v_mode IS NULL THEN
      IF v_shared IS NOT NULL AND v_behalf THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_mode := CASE WHEN v_shared IS NOT NULL THEN 'send_as' ELSE 'send_on_behalf' END;
    END IF;
    SELECT * INTO v_grant FROM public.mailbox_delegates d
    WHERE d.mailbox_id=p_mailbox_id AND d.user_id=p_user_id
      AND ((v_mode='send_as' AND v_shared IS NOT NULL AND d.permission IN ('send_as','full_access'))
        OR (v_mode='send_on_behalf' AND v_behalf AND d.permission='send_on_behalf'))
    ORDER BY (d.permission=v_mode) DESC LIMIT 1;
    IF v_grant.grant_instance IS NULL OR (v_personal IS NULL AND v_box.delegated_sent_policy <> 'shared_only') THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
  END IF;
  RETURN jsonb_build_object('actor_user_id',p_user_id,'submission_mailbox_id',p_mailbox_id,
    'personal_mailbox_id',v_personal,'mode',v_mode,'permission',v_grant.permission,
    'grant_instance',v_grant.grant_instance,'authorized_from',v_selector,'envelope_from',v_selector,
    'wire_from',CASE WHEN v_mode='send_on_behalf' THEN v_box.email ELSE v_shared END,
    'wire_from_name',CASE WHEN v_mode='owner' THEN v_actor.display_name
                          ELSE COALESCE(NULLIF(btrim(v_box.display_name),''),v_box.email) END,
    'sender_addr',CASE WHEN v_mode='send_on_behalf' THEN v_actor.email END);
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) TO setjoin_worker;

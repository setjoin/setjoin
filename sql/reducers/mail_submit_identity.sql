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
  v_identity jsonb;
  v_reserved boolean := p_lock AND NULLIF(current_setting('app.smtp_submission_phase',true),'') IS NOT NULL;
BEGIN
  -- SMTP already holds the complete ordered set. Never extend it by
  -- selecting a newly elected primary or a replacement delegate here.
  IF p_lock AND NOT v_reserved THEN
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
    IF (p_mode IS NOT NULL AND p_mode NOT IN ('send_as','send_on_behalf'))
       OR (v_shared IS NOT NULL AND v_behalf) THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    -- Select one grant before validating the selector. Replays supply the
    -- recorded mode and compare the entire authority, including grant_instance.
    SELECT * INTO v_grant FROM public.mailbox_delegates d
    WHERE d.mailbox_id=p_mailbox_id AND d.user_id=p_user_id
      AND d.permission IN ('send_as','send_on_behalf')
      AND (p_mode IS NULL OR d.permission=p_mode)
    ORDER BY CASE d.permission WHEN 'send_as' THEN 0 ELSE 1 END
    LIMIT 1;
    v_mode := v_grant.permission;
    IF v_grant.grant_instance IS NULL
       OR (v_mode='send_as' AND v_shared IS NULL)
       OR (v_mode='send_on_behalf' AND (v_behalf IS NOT TRUE OR v_shared IS NOT NULL))
       OR (v_personal IS NULL AND public.mail_sent_policy(v_box,v_mode) <> 'shared_only') THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
  END IF;
  v_identity := jsonb_build_object('actor_user_id',p_user_id,'submission_mailbox_id',p_mailbox_id,
    'personal_mailbox_id',v_personal,'mode',v_mode,'permission',v_grant.permission,
    'grant_instance',v_grant.grant_instance,'authorized_from',v_selector,'envelope_from',v_selector,
    'wire_from',CASE WHEN v_mode='send_on_behalf' THEN v_box.email ELSE v_shared END,
    'wire_from_name',CASE WHEN v_mode='owner' THEN v_actor.display_name
                          ELSE COALESCE(NULLIF(btrim(v_box.display_name),''),v_box.email) END,
    'sender_addr',CASE WHEN v_mode='send_on_behalf' THEN v_actor.email END);
  IF v_reserved THEN
    IF v_identity IS DISTINCT FROM
       NULLIF(current_setting('app.smtp_submission_reservation',true),'')::jsonb->'authority' THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission identity changed';
    END IF;
    PERFORM public.smtp_submission_assert_target(v_box.domain_id,p_mailbox_id);
    IF v_personal IS NOT NULL AND v_personal<>p_mailbox_id THEN
      PERFORM public.smtp_submission_assert_target(
        (SELECT domain_id FROM public.mailboxes WHERE id=v_personal AND user_id=p_user_id AND is_primary),
        v_personal);
    END IF;
  END IF;
  RETURN v_identity;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) TO setjoin_worker;

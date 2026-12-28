-- Keep the worker-only V017 signature. p_policy accepts a legacy policy name
-- or a JSON patch, e.g. {"messageCopyForSentAsEnabled":true,
-- "messageCopyForSendOnBehalfEnabled":false}. Omitted settings stay unchanged.
CREATE OR REPLACE FUNCTION public.mail_delegation_policy_set(
  p_actor_user_id bigint, p_mailbox_id bigint, p_policy text, p_reason text
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_previous text := current_setting('app.current_user_id',true);
  v_previous_policy_actor text := current_setting('app.mail_policy_actor',true);
  v_patch jsonb;
  v_old jsonb;
  v_new jsonb;
BEGIN
  IF p_policy IS JSON OBJECT WITH UNIQUE KEYS AND pg_input_is_valid(p_policy,'jsonb') THEN
    v_patch := p_policy::jsonb;
  ELSE
    v_patch := jsonb_build_object('policy',p_policy);
  END IF;
  IF NULLIF(btrim(p_reason),'') IS NULL OR v_patch = '{}'::jsonb
     OR v_patch - ARRAY['policy','messageCopyForSentAsEnabled','messageCopyForSendOnBehalfEnabled'] <> '{}'::jsonb
     OR (v_patch ? 'policy' AND COALESCE(v_patch->>'policy','') NOT IN ('both','shared_only','delegate_only'))
     OR jsonb_typeof(v_patch->'messageCopyForSentAsEnabled') <> 'boolean'
     OR jsonb_typeof(v_patch->'messageCopyForSendOnBehalfEnabled') <> 'boolean' THEN
    RAISE EXCEPTION 'Policy and audit reason required'
      USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;
  PERFORM set_config('app.current_user_id',p_actor_user_id::text,true);
  PERFORM set_config('app.mail_policy_actor',p_actor_user_id::text,true);
  SELECT jsonb_build_object(
    'policy',delegated_sent_policy,
    'messageCopyForSentAsEnabled',message_copy_for_sent_as_enabled,
    'messageCopyForSendOnBehalfEnabled',message_copy_for_send_on_behalf_enabled)
  INTO v_old FROM public.mailboxes
  WHERE id=p_mailbox_id AND public.mail_delegation_admin_allowed(p_actor_user_id,id) FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;

  v_new := v_old || v_patch;
  IF v_old IS DISTINCT FROM v_new THEN
    UPDATE public.mailboxes SET
      delegated_sent_policy=v_new->>'policy',
      message_copy_for_sent_as_enabled=(v_new->'messageCopyForSentAsEnabled')::boolean,
      message_copy_for_send_on_behalf_enabled=(v_new->'messageCopyForSendOnBehalfEnabled')::boolean
    WHERE id=p_mailbox_id AND public.mail_delegation_admin_allowed(p_actor_user_id,id);
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
    END IF;
    PERFORM public.audit_write(p_actor_user_id,'delegated_sent_policy_changed','mailbox',p_mailbox_id,
      v_old,v_new,NULL,p_reason,'core');
    PERFORM public.notify_state_change(p_mailbox_id,NULL,NULL,'updated');
  END IF;
  PERFORM set_config('app.mail_policy_actor',COALESCE(v_previous_policy_actor,''),true);
  PERFORM set_config('app.current_user_id',COALESCE(v_previous,''),true);
EXCEPTION WHEN OTHERS THEN
  PERFORM set_config('app.mail_policy_actor',COALESCE(v_previous_policy_actor,''),true);
  PERFORM set_config('app.current_user_id',COALESCE(v_previous,''),true);
  RAISE;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_delegation_policy_set(bigint,bigint,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_delegation_policy_set(bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_delegation_policy_set(bigint,bigint,text,text) TO setjoin_worker;

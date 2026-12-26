CREATE OR REPLACE FUNCTION public.mail_delegation_policy_set(
  p_actor_user_id bigint, p_mailbox_id bigint, p_policy text, p_reason text
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_previous text := current_setting('app.current_user_id',true);
  v_previous_policy_actor text := current_setting('app.mail_policy_actor',true);
  v_old text;
BEGIN
  IF NULLIF(btrim(p_reason),'') IS NULL OR p_policy IS NULL
     OR p_policy NOT IN ('both','shared_only','delegate_only') THEN
    RAISE EXCEPTION 'Policy and audit reason required' USING ERRCODE='BZ301';
  END IF;
  PERFORM set_config('app.current_user_id',p_actor_user_id::text,true);
  PERFORM set_config('app.mail_policy_actor',p_actor_user_id::text,true);
  SELECT delegated_sent_policy INTO v_old FROM public.mailboxes
  WHERE id=p_mailbox_id AND public.mail_delegation_admin_allowed(p_actor_user_id,id) FOR UPDATE;
  UPDATE public.mailboxes SET delegated_sent_policy=p_policy
  WHERE id=p_mailbox_id AND public.mail_delegation_admin_allowed(p_actor_user_id,id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;
  IF v_old IS DISTINCT FROM p_policy THEN
    PERFORM public.audit_write(p_actor_user_id,'delegated_sent_policy_changed','mailbox',p_mailbox_id,
      jsonb_build_object('policy',v_old),jsonb_build_object('policy',p_policy),NULL,p_reason,'core');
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

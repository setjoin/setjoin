-- Resolve placement from the locked target and the verified sending mode.
-- Keep mutable copy settings out of the grant identity used for replay.
CREATE OR REPLACE FUNCTION public.mail_sent_policy(p_target public.mailboxes, p_mode text)
RETURNS text LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_copy boolean;
BEGIN
  IF p_target IS NULL OR NOT COALESCE(
      p_target.delegated_sent_policy IN ('both','shared_only','delegate_only'), false) THEN
    RAISE EXCEPTION 'Invalid Sent policy' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  CASE p_mode
    WHEN 'owner' THEN RETURN 'shared_only';
    WHEN 'send_as' THEN v_copy := p_target.message_copy_for_sent_as_enabled;
    WHEN 'send_on_behalf' THEN v_copy := p_target.message_copy_for_send_on_behalf_enabled;
    ELSE RAISE EXCEPTION 'Unknown sending mode' USING ERRCODE='BZ003';
  END CASE;
  IF v_copy IS NULL THEN
    RAISE EXCEPTION 'Missing Sent copy flag' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  ELSIF v_copy THEN
    RETURN p_target.delegated_sent_policy;
  END IF;
  -- A shared-only policy forbids moving the sole copy into a personal mailbox.
  IF p_target.delegated_sent_policy='shared_only' THEN
    RAISE EXCEPTION 'No permitted Sent destination' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  RETURN 'delegate_only';
END;
$$;

REVOKE ALL ON FUNCTION public.mail_sent_policy(public.mailboxes,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mail_sent_policy(public.mailboxes,text) TO setjoin_app, setjoin_worker;

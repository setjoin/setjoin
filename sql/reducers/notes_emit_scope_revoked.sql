-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_emit_scope_revoked(
  p_member public.notes_notebook_members, p_acl_version bigint, p_reason text
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_id bigint;
BEGIN
  IF p_reason IS NULL OR p_reason NOT IN ('notes_member_revoked','notes_attachment_revoked','notes_role_changed')
     OR p_acl_version IS NULL OR p_acl_version <= p_member.acl_version THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  INSERT INTO public.scope_revocations(user_id, scope_kind, scope_id, reason, notes_acl_version)
  VALUES (p_member.member_user_id, 'notes', p_member.scope_id, p_reason, p_acl_version)
  RETURNING id INTO v_id;
  IF current_setting('app.capture_notify', true) = 'on' THEN
    INSERT INTO public._test_notify_log(channel, payload, seq)
    VALUES ('scope_revoked', v_id::text, nextval('public._test_notify_log_seq'));
  END IF;
  INSERT INTO public.notify_intents(channel, payload) VALUES ('scope_revoked', v_id::text);
  RETURN v_id;
END;
$$;

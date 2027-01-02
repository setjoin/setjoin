-- A read delegate may change only $seen. Build the patch here so this
-- entry point cannot carry any other keyword, field or mailbox change.
CREATE OR REPLACE FUNCTION public.jmap_email_set_seen(
  p_mailbox_id BIGINT,
  p_actor_user_id BIGINT,
  p_operation TEXT,
  p_message_ids BIGINT[],
  p_seen BOOLEAN[],
  p_if_in_state TEXT
) RETURNS JSONB LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor BIGINT := NULLIF(current_setting('app.current_user_id', true), '')::bigint;
  v_operation TEXT := current_setting('app.rust_operation_id', true);
  v_state BIGINT;
  v_updates JSONB;
  v_result JSONB;
BEGIN
  IF v_actor IS NULL OR v_actor IS DISTINCT FROM p_actor_user_id
      OR p_mailbox_id IS NULL
      OR current_setting('app.current_mailbox_id', true) IS DISTINCT FROM p_mailbox_id::text
      OR v_operation IS NULL OR v_operation IS DISTINCT FROM p_operation
      OR v_operation !~ '^[0-9a-f]{32}$' OR v_operation = repeat('0', 32) THEN
    RAISE EXCEPTION 'Invalid Seen scope'
      USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;

  IF COALESCE(cardinality(p_message_ids), 0) NOT BETWEEN 1 AND 128
      OR cardinality(p_seen) IS DISTINCT FROM cardinality(p_message_ids)
      OR array_ndims(p_message_ids) <> 1 OR array_ndims(p_seen) <> 1 THEN
    RAISE EXCEPTION 'Invalid Seen batch'
      USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;
  IF EXISTS (SELECT 1 FROM unnest(p_message_ids, p_seen) AS u(id, flag)
                 WHERE u.id IS NULL OR u.id <= 0 OR u.flag IS NULL)
      OR (SELECT count(DISTINCT id) FROM unnest(p_message_ids) AS u(id)) <> cardinality(p_message_ids)
  THEN
    RAISE EXCEPTION 'Invalid Seen updates'
      USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;

  -- Match the Email/set hierarchy lock order, including conditional updates.
  PERFORM u.id FROM public.users u JOIN public.mailboxes mb ON mb.user_id = u.id
    WHERE mb.id = p_mailbox_id FOR KEY SHARE OF u;
  -- Grant, revoke and lifecycle transitions lock this row. Check authority in
  -- a separate statement so a waiter sees the transaction that released it.
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;
  SELECT mb.jmap_email_state INTO v_state
    FROM public.mailboxes mb
    JOIN public.users actor ON actor.id = v_actor AND actor.enabled
   WHERE mb.id = p_mailbox_id AND mb.enabled
     AND public.mailbox_lifecycle_access_allowed(mb.id)
     AND (mb.user_id = v_actor OR public.rls_mailbox_delegate_for_current_user(
           mb.id, ARRAY['read','full_access']));
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;
  IF p_if_in_state IS NOT NULL AND p_if_in_state COLLATE "C" <> v_state::text THEN
    RAISE EXCEPTION 'Email state changed'
      USING ERRCODE = 'BZ304', HINT = '{"type":"stateMismatch"}';
  END IF;

  SELECT jsonb_object_agg(u.id::text, jsonb_build_object('keywords/$seen', u.flag))
    INTO v_updates FROM unnest(p_message_ids, p_seen) AS u(id, flag);
  v_result := public.jmap_email_set_update(p_mailbox_id, v_updates);

  INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
    VALUES (p_mailbox_id, v_actor, 'email_set', NULL, jsonb_build_object('operation', v_operation));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Seen audit was not recorded'
      USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;
  RETURN v_result;
END;
$$;

REVOKE ALL ON FUNCTION public.jmap_email_set_seen(BIGINT, BIGINT, TEXT, BIGINT[], BOOLEAN[], TEXT)
  FROM PUBLIC, setjoin_worker;
GRANT EXECUTE ON FUNCTION public.jmap_email_set_seen(BIGINT, BIGINT, TEXT, BIGINT[], BOOLEAN[], TEXT)
  TO setjoin_app;

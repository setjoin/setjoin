-- ── 7. Read-only precheck for mail_trash staging ─────────────────────────────
CREATE OR REPLACE FUNCTION agent_pending_action_trash_precheck(
  p_user_id BIGINT,
  p_mailbox_id BIGINT,
  p_message_ids BIGINT[]
)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_caller BIGINT;
  v_found_count INT;
  v_previews JSONB;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    v_caller := NULLIF(current_setting('app.current_user_id', TRUE), '')::BIGINT;
    IF v_caller IS NULL OR v_caller IS DISTINCT FROM p_user_id THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
    IF NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_message_ids IS NULL OR cardinality(p_message_ids) < 1 OR cardinality(p_message_ids) > 25 THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'messageIds must contain 1..25 IDs');
  END IF;

  IF EXISTS (
    SELECT 1
      FROM public.messages m
      JOIN public.message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at
      JOIN public.tags t ON t.id = mt.tag_id
     WHERE m.mailbox_id = p_mailbox_id
       AND m.id = ANY(p_message_ids)
       AND ((t.exclusive_group = 'location' AND t.name = 'Spam')
            OR t.exclusive_group = 'quarantine'
            OR t.name = 'Quarantined')
  ) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'spam_or_quarantined_excluded');
  END IF;

  SELECT count(*)::int INTO v_found_count
    FROM public.messages
   WHERE mailbox_id = p_mailbox_id AND id = ANY(p_message_ids) AND NOT is_deleted;
  IF v_found_count <> cardinality(p_message_ids) THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  SELECT COALESCE(jsonb_agg(
    jsonb_build_object('id', m.id::TEXT, 'subject', COALESCE(m.subject, ''))
    ORDER BY m.id
  ), '[]'::jsonb)
    INTO v_previews
    FROM public.messages m
   WHERE m.mailbox_id = p_mailbox_id AND m.id = ANY(p_message_ids) AND NOT m.is_deleted;

  RETURN jsonb_build_object(
    'status', 'ok',
    'mailboxId', p_mailbox_id,
    'messages', v_previews
  );
END;
$$;

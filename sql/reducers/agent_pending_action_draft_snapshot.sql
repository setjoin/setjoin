-- ── 6. Canonical draft snapshot helper for zero-drift mail_send staging ──────
CREATE OR REPLACE FUNCTION agent_pending_action_draft_snapshot(
  p_user_id BIGINT,
  p_mailbox_id BIGINT,
  p_draft_id BIGINT
)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_caller BIGINT;
  v_mb public.mailboxes%ROWTYPE;
  v_msg public.messages%ROWTYPE;
  v_attachments JSONB := '[]'::jsonb;
  v_snap TEXT;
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

  SELECT * INTO v_mb FROM public.mailboxes WHERE id = p_mailbox_id AND enabled = TRUE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'mailbox unavailable' USING ERRCODE = 'BZ002';
  END IF;

  SELECT * INTO v_msg
    FROM public.messages
   WHERE id = p_draft_id
     AND mailbox_id = p_mailbox_id
     AND NOT is_deleted;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;
  IF NOT v_msg.is_draft THEN
    RETURN jsonb_build_object('status', 'invalid', 'reason', 'not_a_draft');
  END IF;
  IF EXISTS (
    SELECT 1
      FROM public.message_tags mt
      JOIN public.tags t ON t.id = mt.tag_id
     WHERE mt.message_id = v_msg.id
       AND mt.received_at = v_msg.received_at
       AND t.mailbox_id = p_mailbox_id
       AND ((t.exclusive_group = 'location' AND t.name = 'Spam')
            OR t.exclusive_group = 'quarantine'
            OR t.name = 'Quarantined')
  ) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'spam_or_quarantined_excluded');
  END IF;

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'blobSha256', ma.blob_sha256,
        'filename', COALESCE(ma.filename, ''),
        'contentType', COALESCE(ma.content_type, ''),
        'sizeBytes', ma.size_bytes
      )
      ORDER BY COALESCE(ma.filename, ''), COALESCE(ma.content_type, ''), ma.blob_sha256, ma.size_bytes
    ),
    '[]'::jsonb
  )
    INTO v_attachments
    FROM public.message_attachments ma
   WHERE ma.message_id = v_msg.id
     AND ma.received_at = v_msg.received_at;

  -- Preserve the digest of a plain pre-V322 draft. Bind replies to the wire
  -- reference and the exact local key without returning that key to the agent.
  -- Epoch seconds retain microseconds independently of the session timezone.
  v_snap := encode(sha256(convert_to(
    public.audit_canon(jsonb_build_object(
      'fromAddr', COALESCE(v_msg.from_addr, ''),
      'to', COALESCE(v_msg.to_addrs, '[]'::jsonb),
      'cc', COALESCE(v_msg.cc_addrs, '[]'::jsonb),
      'bcc', COALESCE(v_msg.bcc_addrs, '[]'::jsonb),
      'subject', COALESCE(v_msg.subject, ''),
      'bodyText', COALESCE(v_msg.body_text, ''),
      'attachments', v_attachments
    ) || jsonb_strip_nulls(jsonb_build_object(
      'inReplyTo', v_msg.in_reply_to,
      'references', v_msg.references_hdr,
      'replyParentId', v_msg.reply_parent_id,
      'replyParentEpoch', extract(epoch FROM v_msg.reply_parent_received_at)
    ))),
    'UTF8'
  )), 'hex');

  RETURN jsonb_build_object(
    'status', 'ok',
    'draftId', v_msg.id::TEXT,
    'mailboxId', p_mailbox_id,
    'fromAddr', COALESCE(v_msg.from_addr, v_mb.email, ''),
    'to', COALESCE(v_msg.to_addrs, '[]'::jsonb),
    'cc', COALESCE(v_msg.cc_addrs, '[]'::jsonb),
    'bcc', COALESCE(v_msg.bcc_addrs, '[]'::jsonb),
    'subject', COALESCE(v_msg.subject, ''),
    'bodyText', COALESCE(v_msg.body_text, ''),
    'inReplyTo', v_msg.in_reply_to,
    'references', v_msg.references_hdr,
    'attachments', v_attachments,
    'draftSnapshotSha256', v_snap
  );
END;
$$;

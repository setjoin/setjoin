-- Agent safe write_local mail draft upsert (Issue #723, ARCH-039).
-- Creates or updates a draft message in the caller's mailbox (or authorized
-- delegated mailbox when grant.allow_delegated_mailboxes is true) and attributes
-- mailbox_audit_log.details with app.current_agent_grant_id in the same txn.

-- Approval visibility follows the requester and reviewer. Another authorized
-- mailbox editor must respect the same hold without seeing its payload.
CREATE OR REPLACE FUNCTION public.agent_mail_draft_pending_approval(
  p_mailbox_id bigint, p_draft_id bigint, p_received_at timestamptz
) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT (public.rls_caller_is_privileged() OR (
           NULLIF(current_setting('app.current_user_id', true), '')::bigint IS NOT NULL
           AND public.rls_mailbox_in_scope(p_mailbox_id)))
     AND EXISTS (
       SELECT 1 FROM public.approval_requests a
        WHERE a.consumer_type = 'mail.external_send' AND a.status = 'pending'
          AND a.payload->>'p_mailbox_id' = p_mailbox_id::text
          AND a.payload->>'p_source_message_id' = p_draft_id::text
          AND CASE WHEN pg_input_is_valid(a.payload->>'p_source_received_at', 'timestamptz')
                   THEN (a.payload->>'p_source_received_at')::timestamptz = p_received_at
                   ELSE true END
     )
$$;
SELECT public.apply_worker_ownership('public.agent_mail_draft_pending_approval(bigint,bigint,timestamptz)'::regprocedure);

CREATE OR REPLACE FUNCTION agent_mail_upsert_draft(
  p_mailbox_id    BIGINT,
  p_actor_user_id BIGINT,
  p_draft_id      BIGINT DEFAULT NULL,
  p_draft         JSONB DEFAULT '{}'::JSONB
) RETURNS JSONB AS $$
DECLARE
  v_agent_grant_id TEXT := NULLIF(current_setting('app.current_agent_grant_id', TRUE), '');
  v_drafts_tag_id  BIGINT;
  v_from_email     TEXT;
  v_from_name      TEXT;
  v_to             JSONB;
  v_cc             JSONB;
  v_bcc            JSONB;
  v_subject        TEXT;
  v_body_text      TEXT;
  v_in_reply_to    TEXT;
  v_references     TEXT;
  v_create_obj     JSONB;
  v_create_res     JSONB;
  v_msg_id         BIGINT;
  v_thread_id      TEXT;
  v_new_state      BIGINT;
  v_msg            public.messages%ROWTYPE;
  v_raw_msg        TEXT;
  v_attach_bytes   BIGINT;
  v_new_size       BIGINT;
  v_now            TIMESTAMPTZ := now();
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_actor_user_id IS NULL
       OR p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
       OR p_mailbox_id IS NULL
       OR NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_draft IS NULL OR jsonb_typeof(p_draft) <> 'object' THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'draft payload must be a JSON object');
  END IF;

  IF p_draft_id IS NULL THEN
    SELECT id INTO v_drafts_tag_id
      FROM public.tags
     WHERE mailbox_id = p_mailbox_id
       AND name = 'Drafts'
       AND exclusive_group = 'location'
     LIMIT 1;

    IF v_drafts_tag_id IS NULL THEN
      RETURN jsonb_build_object('status', 'error', 'detail', 'Drafts tag not found for mailbox');
    END IF;

    v_to := CASE WHEN jsonb_typeof(p_draft->'to') = 'array' THEN p_draft->'to' ELSE '[]'::jsonb END;
    v_cc := CASE WHEN jsonb_typeof(p_draft->'cc') = 'array' THEN p_draft->'cc' ELSE '[]'::jsonb END;
    v_bcc := CASE WHEN jsonb_typeof(p_draft->'bcc') = 'array' THEN p_draft->'bcc' ELSE '[]'::jsonb END;
    v_subject := COALESCE(p_draft->>'subject', '');
    v_body_text := COALESCE(p_draft->>'bodyText', '');
    v_in_reply_to := NULLIF(btrim(COALESCE(p_draft->>'inReplyTo', '')), '');
    v_references := NULLIF(btrim(COALESCE(p_draft->>'references', '')), '');

    SELECT email, display_name
      INTO v_from_email, v_from_name
      FROM public.mailboxes
     WHERE id = p_mailbox_id;

    v_create_obj := jsonb_build_object(
      'mailboxIds', jsonb_build_object(v_drafts_tag_id::text, TRUE),
      'from', jsonb_build_array(jsonb_build_object(
        'email', COALESCE(v_from_email, ''),
        'name', COALESCE(v_from_name, '')
      )),
      'to', v_to,
      'cc', v_cc,
      'bcc', v_bcc,
      'subject', v_subject,
      'bodyValues', jsonb_build_object('text', jsonb_build_object('value', v_body_text))
    );
    IF v_in_reply_to IS NOT NULL THEN
      v_create_obj := v_create_obj || jsonb_build_object('inReplyTo', v_in_reply_to);
    END IF;
    IF v_references IS NOT NULL THEN
      v_create_obj := v_create_obj || jsonb_build_object('references', v_references);
    END IF;

    v_create_res := public.jmap_email_set_create(p_mailbox_id, jsonb_build_object('draft', v_create_obj));
    v_msg_id := NULLIF(v_create_res->'created'->'draft'->>'id', '')::bigint;
    IF v_msg_id IS NULL THEN
      RETURN jsonb_build_object(
        'status', 'rejected',
        'error', COALESCE(v_create_res->'notCreated'->'draft', '{}'::jsonb)
      );
    END IF;

    SELECT thread_id INTO v_thread_id
      FROM public.messages
     WHERE id = v_msg_id AND mailbox_id = p_mailbox_id;

    INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
    VALUES (
      p_mailbox_id,
      p_actor_user_id,
      'email_set',
      v_msg_id,
      jsonb_strip_nulls(jsonb_build_object(
        'operation', 'agent_mail_upsert_draft_create',
        'agent_grant_id', v_agent_grant_id
      ))
    );

    RETURN jsonb_build_object(
      'status', 'ok',
      'created', TRUE,
      'draftId', v_msg_id::text,
      'threadId', COALESCE(v_thread_id, ''),
      'mailboxId', p_mailbox_id,
      'subject', v_subject,
      'state', COALESCE(v_create_res->>'newState', '')
    );
  END IF;

  -- Update existing draft in place: acquire canonical #481 mailbox lock first.
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  SELECT m.* INTO v_msg
    FROM public.messages m
   WHERE m.id = p_draft_id
     AND m.mailbox_id = p_mailbox_id
     AND NOT m.is_deleted
   FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF EXISTS (
    SELECT 1
      FROM public.message_tags mt
      JOIN public.tags t ON t.id = mt.tag_id
     WHERE mt.message_id = v_msg.id
       AND mt.received_at = v_msg.received_at
       AND t.mailbox_id = p_mailbox_id
       AND (
         (t.exclusive_group = 'location' AND t.name = 'Spam')
         OR t.exclusive_group = 'quarantine'
         OR t.name = 'Quarantined'
       )
  ) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'spam_or_quarantined_excluded');
  END IF;

  IF NOT v_msg.is_draft THEN
    RETURN jsonb_build_object('status', 'not_draft');
  END IF;

  IF public.agent_mail_draft_pending_approval(p_mailbox_id, v_msg.id, v_msg.received_at) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'pending_approval');
  END IF;

  v_to := CASE WHEN p_draft ? 'to' AND jsonb_typeof(p_draft->'to') = 'array'
               THEN p_draft->'to' ELSE v_msg.to_addrs END;
  v_cc := CASE WHEN p_draft ? 'cc' AND jsonb_typeof(p_draft->'cc') = 'array'
               THEN p_draft->'cc' ELSE v_msg.cc_addrs END;
  v_bcc := CASE WHEN p_draft ? 'bcc' AND jsonb_typeof(p_draft->'bcc') = 'array'
                THEN p_draft->'bcc' ELSE v_msg.bcc_addrs END;
  v_subject := CASE WHEN p_draft ? 'subject'
                    THEN COALESCE(p_draft->>'subject', '')
                    ELSE COALESCE(v_msg.subject, '') END;
  v_body_text := CASE WHEN p_draft ? 'bodyText'
                      THEN COALESCE(p_draft->>'bodyText', '')
                      ELSE COALESCE(v_msg.body_text, '') END;
  v_references := CASE WHEN p_draft ? 'references'
                       THEN NULLIF(btrim(COALESCE(p_draft->>'references', '')), '')
                       ELSE v_msg.references_hdr END;
  -- Omission preserves the exact local key, even when the Message-ID has
  -- duplicates. Explicit edits use the same mailbox resolver as Email/set
  -- creation. A clear or unresolved reference must drop the old key too.
  IF p_draft ? 'inReplyTo' THEN
    SELECT parent.id, parent.received_at, parent.message_id, parent.thread_id
      INTO v_msg.reply_parent_id, v_msg.reply_parent_received_at, v_in_reply_to, v_thread_id
      FROM public.resolve_reply_parent(p_mailbox_id, p_draft->'inReplyTo') parent
     WHERE parent.id <> v_msg.id;
    IF NOT (p_draft ? 'references') AND v_in_reply_to IS DISTINCT FROM v_msg.in_reply_to THEN
      v_references := NULL;
    END IF;
    v_thread_id := COALESCE(v_thread_id,
      public.compute_thread_id(v_msg.message_id, NULL, v_references, p_mailbox_id));
  ELSE
    v_in_reply_to := v_msg.in_reply_to;
    v_thread_id := v_msg.thread_id;
  END IF;

  v_raw_msg := 'Message-ID: ' || v_msg.message_id || E'\r\n';
  IF v_msg.from_name IS NOT NULL AND v_msg.from_name <> '' THEN
    v_raw_msg := v_raw_msg || 'From: ' || public.email_header_value(v_msg.from_name)
              || ' <' || public.email_header_value(v_msg.from_addr) || '>' || E'\r\n';
  ELSE
    v_raw_msg := v_raw_msg || 'From: ' || public.email_header_value(v_msg.from_addr) || E'\r\n';
  END IF;

  IF v_in_reply_to IS NOT NULL THEN
    v_raw_msg := v_raw_msg || 'In-Reply-To: ' || public.email_header_value(v_in_reply_to) || E'\r\n';
  END IF;
  v_raw_msg := v_raw_msg || 'To: ' || public.email_header_value(COALESCE((
    SELECT string_agg(
      COALESCE(NULLIF(r->>'name', ''), r->>'email') || ' <' || (r->>'email') || '>',
      ', '
    )
    FROM jsonb_array_elements(v_to) AS r
  ), '')) || E'\r\n';

  IF jsonb_array_length(v_cc) > 0 THEN
    v_raw_msg := v_raw_msg || 'Cc: ' || public.email_header_value(COALESCE((
      SELECT string_agg(
        COALESCE(NULLIF(r->>'name', ''), r->>'email') || ' <' || (r->>'email') || '>',
        ', '
      )
      FROM jsonb_array_elements(v_cc) AS r
    ), '')) || E'\r\n';
  END IF;

  v_raw_msg := v_raw_msg || 'Subject: ' || public.email_header_value(v_subject) || E'\r\n';
  v_raw_msg := v_raw_msg || 'Date: ' || to_char(v_now, 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n';
  v_raw_msg := v_raw_msg || 'Content-Type: text/plain; charset=utf-8' || E'\r\n\r\n' || v_body_text;

  SELECT COALESCE(SUM(size_bytes), 0) INTO v_attach_bytes
    FROM public.message_attachments
   WHERE message_id = v_msg.id AND received_at = v_msg.received_at;

  v_new_size := octet_length(v_raw_msg) + v_attach_bytes;
  IF v_new_size > 26214400 THEN
    RETURN jsonb_build_object(
      'status', 'rejected',
      'error', jsonb_build_object('type', 'tooLarge', 'description', 'message exceeds the 25 MB size limit')
    );
  END IF;
  IF v_new_size > v_msg.size_bytes AND NOT public.check_quota(p_mailbox_id, v_new_size - v_msg.size_bytes) THEN
    RETURN jsonb_build_object(
      'status', 'rejected',
      'error', jsonb_build_object('type', 'overQuota', 'description', 'mailbox is over quota')
    );
  END IF;

  UPDATE public.messages
     SET to_addrs       = v_to,
         cc_addrs       = v_cc,
         bcc_addrs      = v_bcc,
         subject        = v_subject,
         body_text      = v_body_text,
         body_html      = NULL,
         in_reply_to    = v_in_reply_to,
         reply_parent_id = v_msg.reply_parent_id,
         reply_parent_received_at = v_msg.reply_parent_received_at,
         thread_id      = v_thread_id,
         references_hdr = v_references,
         raw_ref        = v_raw_msg,
         size_bytes     = v_new_size
   WHERE id = v_msg.id
     AND mailbox_id = p_mailbox_id
     AND received_at = v_msg.received_at;

  v_new_state := public.bump_email_state(p_mailbox_id);
  PERFORM public.append_email_change(p_mailbox_id, v_new_state, v_msg.id, 'updated');
  PERFORM public.app_notify('tag:' || p_mailbox_id, json_build_object(
    'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
  PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');

  INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
  VALUES (
    p_mailbox_id,
    p_actor_user_id,
    'email_set',
    v_msg.id,
    jsonb_strip_nulls(jsonb_build_object(
      'operation', 'agent_mail_upsert_draft_update',
      'agent_grant_id', v_agent_grant_id
    ))
  );

  RETURN jsonb_build_object(
    'status', 'ok',
    'created', FALSE,
    'draftId', v_msg.id::text,
    'threadId', v_thread_id,
    'mailboxId', p_mailbox_id,
    'subject', v_subject,
    'state', v_new_state::text
  );
END;
$$ LANGUAGE plpgsql;

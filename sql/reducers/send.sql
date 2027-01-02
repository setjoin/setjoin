-- send(): called by JMAP EmailSubmission when a user sends a message.
-- Validates authorization, runs outbound transport rules, saves to Sent,
-- queues for SMTP delivery, and notifies clients.
--
-- INPUT: p_user_id (BIGINT, REQUIRED) — authenticated user performing the send
-- INPUT: p_mailbox_id (BIGINT, REQUIRED) — sending mailbox (ownership verified)
-- INPUT: p_raw_ref (TEXT, REQUIRED) — RFC 5322 raw message (MinIO path or inline)
-- INPUT: p_from_addr (TEXT, REQUIRED) — verified against send_as delegation
-- INPUT: p_to_addrs, p_cc_addrs, p_bcc_addrs (JSONB) — recipient arrays
-- INPUT: p_subject, p_body_text, p_body_html (TEXT) — message content
-- INPUT: p_size_bytes (BIGINT) — charged to the mailbox for the saved Sent copy
-- AUTHORIZATION: ownership or explicit send_as / send_on_behalf verified before dispatch
-- deps: dlp_check_outbound
CREATE OR REPLACE FUNCTION send(
  p_user_id         BIGINT,
  p_mailbox_id      BIGINT,    -- the sending mailbox (personal or shared)
  p_raw_ref         TEXT,      -- MinIO path to the composed RFC 5322 message
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs        JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_send_at         TIMESTAMPTZ DEFAULT NULL,   -- NULL = send now; future = scheduled send
  p_is_encrypted    BOOLEAN DEFAULT FALSE,       -- SP1: TRUE = encrypted-at-rest (raw_ref ciphertext); null the body cols, skip signature-append
  p_skip_approval   BOOLEAN DEFAULT FALSE,       -- T7: TRUE = bypass the external-send approval hold (set only by the approve-replay path)
  -- Attachment-metadata source for LOCAL delivery: threaded straight through to
  -- deliver() (see deliver.sql) so a local recipient's copy inherits the SAME
  -- message_attachments rows as the Sent copy (jmap_email_submission_set copies
  -- them onto the Sent copy separately, AFTER this call returns — local delivery
  -- has no other way to see them). Callers with nothing to copy (health-check
  -- alerts, vacation auto-reply — both p_has_attachments=>FALSE) simply omit it.
  p_source_message_id   BIGINT DEFAULT NULL,
  p_source_received_at  TIMESTAMPTZ DEFAULT NULL
) RETURNS BIGINT SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_mailbox       RECORD;
  v_sent_folder   BIGINT;
  v_sent_bytes    BIGINT;
  v_sent_exists   BOOLEAN := TRUE;
  v_smtp          boolean := NULLIF(current_setting('app.smtp_submission_phase',true),'') IS NOT NULL;
  v_transfer jsonb := CASE
    WHEN v_smtp AND p_user_id IS NOT NULL AND public.rls_caller_is_privileged() THEN
      NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb END;
  v_requires_binarymime boolean := v_transfer IS NOT NULL AND v_transfer =
    jsonb_build_object('xid',pg_current_xact_id_if_assigned()::text,'raw_ref',p_raw_ref,
                       'message_id',p_message_id,'requires_binarymime',true);
  -- Only worker-generated vacation sends enter the scoped evidence collector.
  -- From remains the verified mailbox address for the message itself.
  v_vacation      boolean := p_user_id IS NULL AND
                             current_setting('app.smtp_vacation_creates',true) IS NOT DISTINCT FROM '[]';
  v_envelope_from text;
  v_delivery      jsonb;
  v_creates       jsonb := '[]';
  v_sent_at       timestamptz;
  v_discard_rule_id bigint;
  v_message_id    BIGINT;
  v_rcpts         TEXT[];
  v_rcpt          TEXT;
  v_domain        TEXT;
  v_is_local      BOOL;
  v_is_owner boolean;
  v_parent_id     BIGINT;
  v_parent_at     TIMESTAMPTZ;
  v_parent_thread TEXT;
  v_dlp_enabled   BOOL;
  v_dlp_attachments JSONB;
  v_has_att_snap  BOOL := FALSE;
  v_smtp_att_raw  TEXT;
  v_dlp_violation RECORD;
  v_prev_timeout  TEXT := current_setting('statement_timeout', true);
BEGIN
  IF v_smtp THEN
    IF p_user_id IS NOT NULL THEN
      PERFORM public.mail_submit_identity(p_user_id,p_mailbox_id,p_from_addr,NULL,true);
    ELSE
      -- A nested vacation send has no actor and must reuse the reservation.
      PERFORM public.smtp_submission_assert_target(
        (SELECT domain_id FROM public.mailboxes WHERE id=p_mailbox_id AND email=p_from_addr),
        p_mailbox_id);
    END IF;
  ELSE
    IF p_user_id IS NOT NULL THEN
      PERFORM 1 FROM public.users WHERE id=p_user_id AND enabled FOR SHARE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'User unavailable' USING ERRCODE='BZ002';
      END IF;
    END IF;
    PERFORM 1 FROM mailboxes mb WHERE mb.id=p_mailbox_id
       OR (mb.user_id=p_user_id AND mb.is_primary) ORDER BY mb.id FOR UPDATE;
  END IF;
  SELECT mb.* INTO v_mailbox FROM mailboxes mb
  WHERE mb.id = p_mailbox_id AND mb.enabled = TRUE AND public.mailbox_lifecycle_access_allowed(mb.id)
  FOR UPDATE;

  IF v_mailbox.id IS NULL THEN
    RAISE EXCEPTION 'Mailbox not found or disabled'
      USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'user_id', p_user_id)::TEXT;
  END IF;

  IF NOT public.rls_caller_is_privileged() AND (p_user_id IS NULL
     OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint
     OR p_skip_approval OR p_is_encrypted) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  v_is_owner := p_user_id IS NOT NULL AND v_mailbox.user_id IS NOT DISTINCT FROM p_user_id;
  IF v_is_owner AND p_is_encrypted AND NOT p_skip_approval AND public.rls_caller_is_privileged() THEN
    RETURN public.send(p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_from_addr,p_to_addrs,
      p_cc_addrs,p_bcc_addrs,p_subject,p_in_reply_to,p_references_hdr,p_body_text,p_body_html,
      p_size_bytes,p_has_attachments,p_send_at,true,false,p_source_message_id,p_source_received_at,'owner','{}');
  END IF;
  IF p_user_id IS NOT NULL AND NOT v_is_owner THEN
    IF NOT public.rls_caller_is_privileged() OR p_skip_approval OR NOT EXISTS (
        SELECT 1 FROM public.mailbox_delegates WHERE mailbox_id=p_mailbox_id
        AND user_id=p_user_id AND permission IN ('send_as','send_on_behalf')) THEN
      RAISE EXCEPTION 'User cannot send from this mailbox' USING ERRCODE='BZ002';
    END IF;
    RETURN public.send(p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_from_addr,p_to_addrs,
      p_cc_addrs,p_bcc_addrs,p_subject,p_in_reply_to,p_references_hdr,p_body_text,p_body_html,
      p_size_bytes,p_has_attachments,p_send_at,p_is_encrypted,false,p_source_message_id,
      p_source_received_at,NULL,'{}');
  END IF;
  IF p_from_addr IS NULL OR btrim(p_from_addr)='' OR
     (lower(p_from_addr)<>lower(v_mailbox.email) AND NOT EXISTS (
       SELECT 1 FROM public.aliases WHERE mailbox_id=p_mailbox_id
         AND lower(email)=lower(p_from_addr) FOR SHARE)) THEN
    RAISE EXCEPTION 'Not authorized to send from this address'
      USING ERRCODE='BZ003', HINT='{"type":"send_as_unauthorized"}';
  END IF;
  v_envelope_from := CASE WHEN v_vacation THEN '' ELSE p_from_addr END;

  -- 2. Sending quota check (reset daily by pg_cron)
  IF v_mailbox.sending_quota_reset_at < CURRENT_DATE THEN
    UPDATE mailboxes SET sending_sent_today = 0, sending_quota_reset_at = CURRENT_DATE
    WHERE id = p_mailbox_id;
    v_mailbox.sending_sent_today := 0;
  END IF;

  IF v_mailbox.sending_sent_today >= v_mailbox.sending_quota_day THEN
    RAISE EXCEPTION 'Daily sending quota reached'
      USING ERRCODE = 'BZ004', HINT = jsonb_build_object('type', 'sending_quota_exceeded', 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;
  IF p_size_bytes IS NULL OR p_size_bytes < 0 THEN
    RAISE EXCEPTION 'Invalid message size' USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;

  -- Resolve once, before an approval can park this submission. During replay
  -- only an exact live parent of the locked, approved request is eligible.
  -- Missing and explicitly unresolved snapshots never fall back to a fresh
  -- Message-ID lookup, even if that header is now unique.
  IF v_is_owner AND NULLIF(p_in_reply_to, '') IS NOT NULL
     AND NULLIF(current_setting('app.current_agent_grant_id', true), '') IS NULL THEN
    IF p_skip_approval THEN
      SELECT m.id, m.received_at, m.thread_id INTO v_parent_id, v_parent_at, v_parent_thread
        FROM public.approval_requests a
        CROSS JOIN LATERAL public.verified_reply_parent(p_mailbox_id,
          (a.payload #>> '{reply_parent,id}')::bigint,
          (a.payload #>> '{reply_parent,received_at}')::timestamptz, p_in_reply_to) m
       WHERE a.id = NULLIF(current_setting('app.mail_approval_request_id', true), '')::bigint
         AND public.rls_caller_is_privileged()
         AND a.consumer_type = 'mail.external_send' AND a.status = 'approved'
         AND a.requester_user_id = p_user_id AND a.payload->>'p_mailbox_id' = p_mailbox_id::text
         AND a.payload->>'p_message_id' = p_message_id AND a.payload->>'p_in_reply_to' = p_in_reply_to
         AND a.payload->>'p_webhook_origin' IN ('jmap_submission','smtp_submission');
    ELSIF p_source_message_id IS NOT NULL AND current_setting('app.webhook_origin', true) = 'jmap_submission' THEN
      SELECT m.id, m.received_at, m.thread_id
        INTO v_parent_id, v_parent_at, v_parent_thread
        FROM public.messages d
        CROSS JOIN LATERAL public.verified_reply_parent(p_mailbox_id,
          d.reply_parent_id, d.reply_parent_received_at, p_in_reply_to) m
       WHERE d.mailbox_id = p_mailbox_id AND d.id = p_source_message_id
         AND d.received_at = p_source_received_at AND d.in_reply_to = p_in_reply_to
         AND d.reply_parent_id IS NOT NULL AND NOT d.is_deleted;
    ELSIF p_source_message_id IS NULL AND current_setting('app.webhook_origin', true) = 'smtp_submission' THEN
      SELECT id, received_at, thread_id INTO v_parent_id, v_parent_at, v_parent_thread
        FROM public.resolve_reply_parent(p_mailbox_id, jsonb_build_array(p_in_reply_to));
    END IF;
  END IF;

  IF v_smtp AND v_parent_id IS NOT NULL THEN
    PERFORM 1 FROM public.messages m WHERE m.mailbox_id=p_mailbox_id
      AND m.id=v_parent_id AND m.received_at=v_parent_at AND NOT m.is_deleted
      ORDER BY m.mailbox_id,m.id,m.received_at FOR UPDATE NOWAIT;
    IF NOT FOUND THEN
      RAISE serialization_failure USING MESSAGE='SMTP reply parent changed';
    END IF;
  END IF;

  v_dlp_enabled := current_setting('app.skip_dlp', true) IS DISTINCT FROM 'true'
    AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'feature.dlp'), TRUE);
  IF v_dlp_enabled OR (NOT COALESCE(p_skip_approval, FALSE) AND p_has_attachments) THEN
    IF COALESCE(p_skip_approval, FALSE)
       AND NULLIF(current_setting('app.mail_approval_request_id', true), '') IS NOT NULL
       AND public.rls_caller_is_privileged() THEN
      SELECT (a.payload ? 'dlp_attachments'),
             CASE WHEN jsonb_typeof(a.payload->'dlp_attachments') = 'array'
                  THEN NULLIF(a.payload->'dlp_attachments', '[]'::jsonb) END
        INTO v_has_att_snap, v_dlp_attachments
        FROM public.approval_requests a
       WHERE a.id = NULLIF(current_setting('app.mail_approval_request_id', true), '')::bigint
         AND a.consumer_type = 'mail.external_send'
         AND a.status = 'approved'
         AND a.requester_user_id = p_user_id
         AND a.payload->>'p_mailbox_id' = p_mailbox_id::text;
      v_has_att_snap := COALESCE(v_has_att_snap, FALSE);
    END IF;

    IF NOT v_has_att_snap AND p_has_attachments
       AND p_source_message_id IS NOT NULL AND p_source_received_at IS NOT NULL THEN
      -- Bind attachment metadata strictly to this mailbox + exact source draft identity.
      SELECT NULLIF(jsonb_agg(jsonb_build_object('filename', filename, 'size_bytes', size_bytes)), '[]'::jsonb)
        INTO v_dlp_attachments
      FROM message_attachments
      WHERE message_id = p_source_message_id AND received_at = p_source_received_at
        AND EXISTS (SELECT 1 FROM public.messages src WHERE src.id = p_source_message_id
          AND src.received_at = p_source_received_at AND src.mailbox_id = p_mailbox_id);
    END IF;

    IF NOT v_has_att_snap AND v_dlp_attachments IS NULL AND p_has_attachments
       AND public.rls_caller_is_privileged() THEN
      v_smtp_att_raw := NULLIF(current_setting('app.smtp_dlp_attachments', true), '');
      IF v_smtp_att_raw IS NOT NULL AND jsonb_typeof(v_smtp_att_raw::jsonb) = 'array' THEN
        v_dlp_attachments := NULLIF(v_smtp_att_raw::jsonb, '[]'::jsonb);
      END IF;
    END IF;
  END IF;
  -- Clear any caller-supplied SMTP attachment metadata immediately so it cannot linger across calls.
  PERFORM set_config('app.smtp_dlp_attachments', '', true);

  -- 2.6 Outbound external-send approval hold (T7). When approval.mail_external is on
  -- and a real user is sending to an external recipient, a matching policy can park the
  -- whole submission as an approval_request and RETURN NULL — BEFORE the Sent copy,
  -- quota bump, or outbound queue — so a denied message leaves no phantom Sent / consumed
  -- quota. The approve path replays this same send() with p_skip_approval=>true. Captured
  -- here (pre-signature/pre-auto-BCC) so the replay re-derives those exactly once.
  -- Skipped for: p_skip_approval (the replay), NULL p_user_id (system sends e.g. vacation;
  -- also requester_user_id is NOT NULL), toggle off, all-local recipients, or no policy.
  IF NOT COALESCE(p_skip_approval, FALSE)
     AND p_user_id IS NOT NULL
     AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'approval.mail_external'), FALSE)
  THEN
    DECLARE
      v_ext_domain TEXT;
      v_match      RECORD;
      v_akind      TEXT;
      v_aref       BIGINT;
      v_askip      BOOLEAN;
      v_ttl        INT;
    BEGIN
      -- First external recipient domain across to/cc/bcc (NULL = all local).
      -- ponytail: one domain drives the policy match (recipient_domain condition); a
      -- per-domain fan-out is YAGNI until a policy actually keys on a specific domain.
      SELECT split_part(addr, '@', 2) INTO v_ext_domain
      FROM (
        SELECT (jsonb_array_elements(COALESCE(p_to_addrs,  '[]'::JSONB))->>'email') AS addr
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_cc_addrs,  '[]'::JSONB))->>'email')
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_bcc_addrs, '[]'::JSONB))->>'email')
      ) r
      WHERE r.addr IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM domains d
          WHERE lower(d.name) = lower(split_part(r.addr, '@', 2)) AND d.is_local
        )
      ORDER BY 1
      LIMIT 1;

      IF v_ext_domain IS NOT NULL THEN
        -- Enforce blocking outbound DLP before approval policy matching, reviewer
        -- resolution, or persisting an external-send request (#840 / #843). Nonblocking
        -- verdicts leave zero side effects here and run once on actual dispatch.
        IF v_dlp_enabled THEN
          PERFORM dlp_check_outbound(
            p_mailbox_id, v_mailbox.domain_id,
            p_subject, p_body_text, p_body_html, v_dlp_attachments, NULL
          );
        END IF;

        SELECT * INTO v_match FROM approval_match_policies(
          'mail.external_send',
          jsonb_build_object('external', true, 'recipient_domain', v_ext_domain)
        );

        IF v_match.required THEN
          SELECT kind, ref, skip INTO v_akind, v_aref, v_askip
            FROM approval_resolve_approver(p_user_id, v_match.approver_spec);

          IF NOT COALESCE(v_askip, FALSE) THEN
            v_ttl := COALESCE(
              (SELECT (value #>> '{}')::int FROM system_config WHERE key = 'approval.request_ttl_minutes'),
              2880
            );
            PERFORM approval_request_create(
              'mail.external_send',
              p_user_id,
              'Send to ' || v_ext_domain,
              -- Replay payload: every send() arg, verbatim, so the approve path can
              -- re-invoke send() byte-identically (keys = the parameter names).
              jsonb_build_object(
                'p_user_id',         p_user_id,
                'p_mailbox_id',      p_mailbox_id,
                'p_raw_ref',         p_raw_ref,
                'p_message_id',      p_message_id,
                'p_from_addr',       p_from_addr,
                'p_to_addrs',        p_to_addrs,
                'p_cc_addrs',        p_cc_addrs,
                'p_bcc_addrs',       p_bcc_addrs,
                'p_subject',         p_subject,
                'p_in_reply_to',     p_in_reply_to,
                'p_references_hdr',  p_references_hdr,
                'p_body_text', CASE WHEN NOT p_is_encrypted THEN p_body_text END,
                'p_body_html', CASE WHEN NOT p_is_encrypted THEN p_body_html END,
                'p_size_bytes',      p_size_bytes,
                'p_has_attachments', p_has_attachments,
                'p_send_at',         p_send_at,
                'p_is_encrypted',    p_is_encrypted,
                'p_source_message_id',  p_source_message_id,
                'p_source_received_at', p_source_received_at,
                -- Private replay metadata, never a send() argument.
                'suppress_vacation', current_setting('app.skip_vacation',true) IS NOT DISTINCT FROM 'true',
                'dlp_attachments', v_dlp_attachments,
                'reply_parent', CASE WHEN v_parent_id IS NOT NULL THEN
                  jsonb_build_object('id', v_parent_id, 'received_at', v_parent_at) END,
                -- Protocol wrappers set these transaction-local values before
                -- calling send(). They are replay context only; send() itself
                -- never publishes, and generic/system callers leave them NULL.
                'p_webhook_origin', NULLIF(current_setting('app.webhook_origin',true),''),
                'p_webhook_envelope_rcpts', CASE
                  WHEN NULLIF(current_setting('app.webhook_envelope_rcpts',true),'') IS NULL THEN NULL
                  ELSE current_setting('app.webhook_envelope_rcpts',true)::jsonb
                END
              ) || CASE WHEN v_smtp THEN jsonb_build_object('requires_binarymime',v_requires_binarymime)
                        ELSE '{}'::jsonb END,
              v_match.winner_policy_id,
              v_akind,
              v_aref,
              v_ttl
            );
            RETURN NULL;   -- held: no Sent, no quota, no queue (NULL means pending approval)
          END IF;
          -- v_askip=true (manager→skip fallback): fall through to a normal send.
        END IF;
      END IF;
    END;
  END IF;

  -- 2.5 Apply per-identity rules (signature, reply-to, auto-BCC)
  IF p_from_addr IS NOT NULL THEN
    DECLARE
      v_identity_sig      TEXT;
      v_identity_reply_to TEXT;
      v_identity_bcc      TEXT;
    BEGIN
      SELECT signature, reply_to, bcc_send
      INTO v_identity_sig, v_identity_reply_to, v_identity_bcc
      FROM aliases WHERE mailbox_id = p_mailbox_id AND lower(email) = lower(p_from_addr);

      -- Auto-BCC: add to BCC recipients
      IF v_identity_bcc IS NOT NULL AND v_identity_bcc != '' THEN
        p_bcc_addrs := COALESCE(p_bcc_addrs, '[]'::JSONB) || jsonb_build_array(
          jsonb_build_object('email', v_identity_bcc, 'name', COALESCE(v_identity_sig, ''))
        );
      END IF;

      -- Signature: append if not already present in body. SKIP entirely on the
      -- encrypted path: the body columns are not the wire artifact there (raw_ref
      -- is the ciphertext, built upstream WITH any signature already inside it), so
      -- mutating p_body_text/p_body_html would only corrupt the cleartext we are
      -- about to discard (3.4 stores the signature inside the encrypted blob).
      IF NOT p_is_encrypted AND NOT v_vacation
         AND v_identity_sig IS NOT NULL AND v_identity_sig != ''
         AND p_body_text NOT LIKE '%' || v_identity_sig || '%' THEN
        p_body_text := p_body_text || E'\n\n-- \n' || v_identity_sig;
        IF p_body_html IS NOT NULL THEN
          p_body_html := p_body_html || '<br><br>--<br>' || replace(v_identity_sig, E'\n', '<br>');
        END IF;
      END IF;
    END;
  END IF;

  -- 3. Get Sent tag
  v_sent_folder := get_tag_id('Sent', p_mailbox_id);

  -- 4. Save copy to Sent tag
  INSERT INTO messages (
    mailbox_id, folder_id,
    message_id, subject, from_addr, from_name,
    to_addrs, cc_addrs, bcc_addrs,
    in_reply_to, references_hdr, reply_parent_id, reply_parent_received_at,
    body_text, body_html,
    size_bytes, has_attachments,
    thread_id, raw_ref, sent_at,
    is_read, imap_uid,
    priority, sensitivity, read_receipt_requested, delivery_receipt_requested,
    scheduled_at, submission_handed_off,
    crypto_type,
    held, received_at
  )
  SELECT
    p_mailbox_id, v_sent_folder,
    p_message_id, p_subject, p_from_addr,
    (SELECT display_name FROM users WHERE id = p_user_id),
    p_to_addrs, p_cc_addrs, p_bcc_addrs,
    p_in_reply_to, p_references_hdr, v_parent_id, v_parent_at,
    -- SP1 encrypted-at-rest: store NO cleartext for the Sent copy. raw_ref carries
    -- the ciphertext; the FTS trigger blanks body_tsv from a NULL body_text.
    -- subject stays. DLP at step 5a still scans the cleartext p_body_text args.
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_text END,
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_html END,
    p_size_bytes, p_has_attachments,
    COALESCE(v_parent_thread,
      compute_thread_id(p_message_id, p_in_reply_to, p_references_hdr, p_mailbox_id)),
    p_raw_ref, coalesce(p_send_at, now()),
    TRUE,   -- sent messages are pre-read
    next_imap_uid_for_tag(v_sent_folder),
    0, NULL, FALSE, FALSE,
    p_send_at, FALSE,
    -- SP1: mark the encrypted-at-rest Sent copy so decrypt-on-read fires for the
    -- sender's own copy (encrypt-to-self). Same flag that nulled the body above.
    CASE WHEN p_is_encrypted THEN 'smime-encrypted' ELSE NULL END,
    v_mailbox.litigation_hold, now()
  RETURNING id, size_bytes, received_at INTO v_message_id, v_sent_bytes, v_sent_at;

  -- 4a. Add Sent tag (trigger handles location exclusivity and counters)
  PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Sent', p_mailbox_id, 'send', TRUE);

  -- 5. Run outbound admin transport rules (DLP, disclaimers, BCC archive).
  -- Runs AFTER the Sent insert but within the same transaction. A DLP RAISE
  -- EXCEPTION rolls back the entire submission (Sent insert + quota bump +
  -- queue insert) — the user never sees a sent copy that never actually went out.
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    -- Identical submissions in one transaction also share received_at.
    -- Bind only this new Sent row while its rules run, even on discard.
    IF v_requires_binarymime THEN
      PERFORM set_config('app.smtp_submission_transfer',(v_transfer || jsonb_build_object(
        'rule_target',jsonb_build_array(p_mailbox_id,v_message_id,v_sent_at)))::text,true);
    END IF;
    v_discard_rule_id := public.apply_rules_result(
      v_message_id, v_sent_at, p_mailbox_id, 'outbound', FALSE, NULL, NULL, NULL);
    IF v_requires_binarymime THEN
      PERFORM set_config('app.smtp_submission_transfer',v_transfer::text,true);
    END IF;
    PERFORM set_config('statement_timeout', COALESCE(NULLIF(v_prev_timeout, ''), '0'), true);

    -- 5.2 Re-read rule-mutated recipient/body columns. apply_action has no
    -- return channel back into this function's locals — a bcc/append_footer/
    -- redirect rule action (rule_engine.sql) UPDATEs the Sent-copy `messages`
    -- row directly. The recipient/content resolution below (steps 6-8) must
    -- see those mutations, not the stale pre-rule parameters, so the effect
    -- actually reaches the SMTP envelope / local deliver() fan-out. When no
    -- such action fired this is a no-op (re-reads back the same values).
    -- Preserve cleartext bodies when p_is_encrypted=TRUE so Step 5a DLP scans real
    -- content while the Sent copy retains NULL body_text/body_html.
    SELECT to_addrs, cc_addrs, bcc_addrs,
           CASE WHEN p_is_encrypted THEN p_body_text ELSE body_text END,
           CASE WHEN p_is_encrypted THEN p_body_html ELSE body_html END
    INTO p_to_addrs, p_cc_addrs, p_bcc_addrs, p_body_text, p_body_html
    FROM messages WHERE id = v_message_id AND received_at = now() AND mailbox_id = p_mailbox_id;
    IF NOT FOUND THEN
      -- A discard action removed the copy before it consumed storage.
      v_sent_exists := FALSE;
      v_sent_bytes := 0;
    END IF;
  END IF;

  IF v_smtp OR v_vacation THEN
    IF v_sent_exists IS DISTINCT FROM (v_discard_rule_id IS NULL) THEN
      RAISE serialization_failure USING MESSAGE='SMTP Sent result and message presence disagree';
    END IF;
    IF v_sent_exists AND v_vacation THEN
      v_creates := jsonb_build_array(jsonb_build_object(
        'mailbox_id',p_mailbox_id,'message_id',v_message_id,'received_at',v_sent_at));
    END IF;
    IF v_sent_exists AND v_smtp THEN
      PERFORM set_config('app.smtp_submission_creates',
        (current_setting('app.smtp_submission_creates')::jsonb || jsonb_build_object(
          'mailbox_id',p_mailbox_id,'message_id',v_message_id,'received_at',v_sent_at))::text,true);
    END IF;
  END IF;

  -- 5a. DLP check (skip if feature.dlp disabled or app.skip_dlp='true')
  IF v_dlp_enabled THEN
    SELECT * INTO v_dlp_violation FROM dlp_check_outbound(
      p_mailbox_id, v_mailbox.domain_id,
      p_subject, p_body_text, p_body_html, v_dlp_attachments, v_message_id
    ) LIMIT 1;

    IF v_dlp_violation.violated THEN
      CASE v_dlp_violation.action
        WHEN 'quarantine' THEN
          -- Move to Spam through the single location seam. send() emits ONE
          -- notify_state_change at step 10, so suppress the per-swap push here
          -- (p_notify => FALSE) — no double bump. Provenance preserved ('dlp').
          PERFORM transition_message_location(v_message_id, now()::TIMESTAMPTZ, 'Spam', p_mailbox_id, 'dlp', FALSE);
        WHEN 'notify_admin' THEN
          UPDATE messages SET spam_headers = coalesce(spam_headers,'{}') || jsonb_build_object('dlp_flag', TRUE)
          WHERE id = v_message_id AND received_at = now() AND mailbox_id = p_mailbox_id;
        ELSE NULL;
      END CASE;
    END IF;
  END IF; -- v_dlp_enabled

  -- 5b. Charge once before local delivery. The quota trigger evaluates the
  -- send and storage thresholds against the same projected mailbox usage.
  UPDATE public.mailboxes
     SET used_bytes = used_bytes + v_sent_bytes,
         sending_sent_today = sending_sent_today + 1
   WHERE id = p_mailbox_id AND enabled
     AND user_id IS NOT DISTINCT FROM v_mailbox.user_id
     AND v_sent_bytes BETWEEN 0 AND quota_bytes - used_bytes;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Destination quota exceeded'
      USING ERRCODE = 'BZ004', HINT = jsonb_build_object('type', 'sending_quota_exceeded', 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- 5c. Tag retention.
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true' AND v_sent_exists THEN
    PERFORM tag_retention(v_message_id, now()::TIMESTAMPTZ, p_mailbox_id);
  END IF;

  -- 6. Collect all recipient addresses into a flat array
  SELECT COALESCE(array_agg(r->>'email'), ARRAY[]::TEXT[])
  INTO v_rcpts
  FROM (
    SELECT jsonb_array_elements(p_to_addrs) AS r
    UNION ALL
    SELECT jsonb_array_elements(p_cc_addrs)
    UNION ALL
    SELECT jsonb_array_elements(p_bcc_addrs)
  ) x;

  -- The journal stores one envelope_to per row. Use the same post-rule
  -- recipients as delivery, including Bcc-only submissions.
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    PERFORM public.journal_if_policy_matches(
      p_message_id, v_envelope_from, r.addr, p_raw_ref, v_mailbox.domain_id, 'outbound'
    ) FROM unnest(v_rcpts) AS r(addr);
  END IF;

  -- 7. Deliver locally with an explicit verified reverse path.
  --    We build a separate array of external recipients for the outbound queue.
  DECLARE
    v_external_rcpts TEXT[] := ARRAY[]::TEXT[];
    v_local_delivered BOOLEAN := FALSE;
  BEGIN
    FOREACH v_rcpt IN ARRAY v_rcpts
    LOOP
      v_domain := split_part(v_rcpt, '@', 2);
      SELECT EXISTS(SELECT 1 FROM domains WHERE lower(name) = lower(v_domain) AND is_local)
      INTO v_is_local;

      IF v_is_local THEN
        -- p_body_text/p_body_html are passed as the CLEARTEXT for the recipient's
        -- in-deliver scanning; deliver() nulls them for storage when p_is_encrypted.
        v_delivery := public.mail_deliver_attributed_v3(NULL,NULL,p_raw_ref,p_message_id,
          p_from_addr, (SELECT display_name FROM users WHERE id = p_user_id),
          v_rcpt,
          p_to_addrs, p_cc_addrs, '[]'::JSONB,
          p_subject, p_in_reply_to, p_references_hdr,
          p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, now(),
          'pass',NULL,NULL,0::real,NULL,NULL,NULL,false,NULL,false,0,NULL,NULL,NULL,NULL,NULL,
          p_is_encrypted,p_source_message_id,p_source_received_at,p_mailbox_id,NULL,
          CASE WHEN p_user_id IS NOT NULL THEN v_envelope_from END);
        -- A group can expand to zero or more delivered and discarded copies.
        v_local_delivered := v_local_delivered
          OR v_delivery @> '{"outcome":"delivered"}'::jsonb
          OR v_delivery @> '{"leaves":[{"outcome":"delivered"}]}'::jsonb;
        IF v_vacation THEN
          SELECT v_creates || COALESCE(jsonb_agg(jsonb_build_object(
            'mailbox_id',leaf->'subject_mailbox_id','message_id',leaf->'message_id',
            'received_at',leaf->'received_at')),'[]'::jsonb) INTO v_creates
          FROM jsonb_array_elements(COALESCE(v_delivery->'leaves',jsonb_build_array(v_delivery))) leaf
          WHERE leaf->>'outcome'='delivered';
        END IF;
        PERFORM set_config('statement_timeout', COALESCE(NULLIF(v_prev_timeout, ''), '0'), true);
      ELSE
        v_external_rcpts := array_append(v_external_rcpts, v_rcpt);
      END IF;
    END LOOP;

    -- 8. Queue only external recipients for outbound SMTP delivery
    IF array_length(v_external_rcpts, 1) > 0 THEN
      IF p_send_at IS NULL OR p_send_at <= now() THEN
        INSERT INTO outbound_queue_hot
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk,
           requires_binarymime)
        VALUES
          (p_message_id, v_envelope_from, v_external_rcpts, p_raw_ref, 'pending', now(), p_mailbox_id, v_message_id,
           v_requires_binarymime);
      ELSE
        INSERT INTO outbound_queue
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk,
           requires_binarymime)
        VALUES
          (p_message_id, v_envelope_from, v_external_rcpts, p_raw_ref, 'deferred', p_send_at, p_mailbox_id, v_message_id,
           v_requires_binarymime);
      END IF;
    END IF;
    -- 9. Undo cannot retract a local copy, even while SMTP is deferred.
    -- A local-only send still has no undoable queue row.
    IF cardinality(v_rcpts) > 0 AND
       (p_send_at IS NULL OR p_send_at <= now() OR cardinality(v_external_rcpts) = 0
        OR v_local_delivered) THEN
      UPDATE public.messages SET submission_handed_off = true
       WHERE mailbox_id = p_mailbox_id AND id = v_message_id AND received_at = now();
      IF v_parent_id IS NOT NULL THEN
        PERFORM public.rule_rescue(p_mailbox_id, v_parent_id, v_parent_at, 'reply', p_user_id);
      END IF;
    END IF;
  END;

  -- 10. Notify clients: precise 'created' journal row for the Sent copy
  --     (offline #3, T8) + tag state bump + push on tag:{mailbox_id}.
  IF v_sent_exists THEN
    PERFORM notify_state_change(p_mailbox_id, v_sent_folder, v_message_id, 'created');
  END IF;
  IF v_vacation THEN
    PERFORM set_config('app.smtp_vacation_creates',v_creates::text,true);
  END IF;

  RETURN v_message_id;
END;
$$ LANGUAGE plpgsql;

-- send_read_receipt: queues an MDN (RFC 3798) when a recipient reads a message.
--
-- Privacy gate (Track A): the RECIPIENT controls whether an MDN is ever sent via the
-- per-user read_receipt_policy ∈ {ask, always, never} (V081). This is a HARD gate —
-- "logic where the data is" — so a buggy or hostile client cannot leak a receipt the
-- recipient disallowed:
--   never  → NEVER send (returns status 'suppressed'), even if a client passes consent.
--   ask    → send only with explicit recipient consent (p_consent = TRUE); otherwise
--            'declined'. The webmail prompts the user and passes their choice.
--   always → send.
-- Default policy is 'ask', so the privacy-preserving behavior holds with no setup.
-- p_consent is nullable per project rule (no NOT NULL on params); NULL is treated as FALSE.
--
-- The prior 3-arg overload (no policy gate) is dropped so the gate cannot be bypassed by
-- resolving to the older signature.
--
-- ADR-003 currency: p_mailbox_id is the caller's account MAILBOX id (parseAccountID),
-- never a users.id. Ownership is the mailbox itself (mb.id = p_mailbox_id). The sender
-- user behind that mailbox — needed for the per-recipient privacy policy — is resolved
-- through the account_scope() seam, not by treating the mailbox id as a user id.
-- (account_scope is declared in this file's top-of-file deps header.)
DROP FUNCTION IF EXISTS send_read_receipt(BIGINT, BIGINT, TEXT);

CREATE OR REPLACE FUNCTION send_read_receipt(
  p_mailbox_id BIGINT,
  p_message_id BIGINT,
  p_recipient_email TEXT,
  p_consent BOOLEAN DEFAULT FALSE
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_orig_msg_id   TEXT;
  v_orig_from     TEXT;
  v_orig_subject  TEXT;
  v_orig_received TIMESTAMPTZ;
  v_mdn_raw       TEXT;
  v_mdn_msg_id    TEXT;
  v_now           TIMESTAMPTZ := now();
  v_boundary      TEXT := 'mdn-boundary-20384727';
  v_policy        TEXT;
  v_user_id       BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  -- Ownership: the message must live in the caller's account mailbox (R1/R3).
  -- p_mailbox_id is a mailbox id, so scope by mb.id (NOT mb.user_id, which would
  -- treat the mailbox id as a user id and match zero rows for any real account).
  PERFORM 1 FROM messages m
  JOIN mailboxes mb ON mb.id = m.mailbox_id
  WHERE m.id = p_message_id AND mb.id = p_mailbox_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Message not found'
      USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'message_id', p_message_id, 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- Resolve the owning (sender) user behind the account mailbox for the policy
  -- lookup. NULL for a shared/resource mailbox or an unknown one; a NULL user_id
  -- has no global policy row, so get_read_receipt_policy() falls back to 'ask'.
  SELECT s.user_id INTO v_user_id FROM account_scope(p_mailbox_id) s;

  -- Privacy gate (the enforcement point — every policy value is honored here).
  v_policy := get_read_receipt_policy(v_user_id);
  IF v_policy = 'never' THEN
    RETURN jsonb_build_object('status', 'suppressed', 'reason', 'policy_never');
  END IF;
  IF v_policy = 'ask' AND COALESCE(p_consent, FALSE) = FALSE THEN
    RETURN jsonb_build_object('status', 'declined', 'reason', 'no_consent');
  END IF;
  -- policy 'always', or 'ask' with consent -> fall through and send.

  -- Ownership already established above (mb.id = p_mailbox_id); fetch by message id.
  SELECT m.message_id, m.from_addr, COALESCE(m.subject, ''),
         COALESCE(m.sent_at, m.received_at)
  INTO v_orig_msg_id, v_orig_from, v_orig_subject, v_orig_received
  FROM messages m WHERE m.id = p_message_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'message not found');
  END IF;

  IF EXISTS (SELECT 1 FROM read_receipts WHERE message_id = p_message_id AND recipient_email = p_recipient_email) THEN
    RETURN jsonb_build_object('status', 'already_sent');
  END IF;

  v_mdn_msg_id := '<mdn-' || p_message_id || '-' || EXTRACT(EPOCH FROM v_now)::TEXT || '@mailserver>';

  -- email_header_value(): strip CR/LF from echoed original-message fields (From/Subject/
  -- Message-ID were attacker-supplied on the inbound side) → no MDN header injection.
  v_mdn_raw := 'From: ' || email_header_value(p_recipient_email) || E'\r\n' ||
    'To: ' || email_header_value(v_orig_from) || E'\r\n' ||
    'Message-ID: ' || v_mdn_msg_id || E'\r\n' ||
    'Date: ' || to_char(v_now AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n' ||
    'Subject: Read: ' || email_header_value(v_orig_subject) || E'\r\n' ||
    'MIME-Version: 1.0' || E'\r\n' ||
    'Content-Type: multipart/report; report-type=disposition-notification; boundary="' || v_boundary || '"' || E'\r\n' ||
    E'\r\n' ||
    '--' || v_boundary || E'\r\n' ||
    'Content-Type: text/plain; charset=utf-8' || E'\r\n' || E'\r\n' ||
    'Your message was displayed on ' || to_char(v_now AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n' ||
    '--' || v_boundary || E'\r\n' ||
    'Content-Type: message/disposition-notification' || E'\r\n' || E'\r\n' ||
    'Reporting-UA: mailserver; JMAP Webmail' || E'\r\n' ||
    'Original-Recipient: rfc822;' || email_header_value(p_recipient_email) || E'\r\n' ||
    'Final-Recipient: rfc822;' || email_header_value(p_recipient_email) || E'\r\n' ||
    'Original-Message-ID: ' || email_header_value(v_orig_msg_id) || E'\r\n' ||
    'Disposition: manual-action/MDN-sent-manually; displayed' || E'\r\n' ||
    '--' || v_boundary || '--';

  INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status)
  VALUES (v_mdn_msg_id, p_recipient_email, ARRAY[v_orig_from], v_mdn_raw, 'pending');

  INSERT INTO read_receipts (message_id, received_at, recipient_email, read_at)
  VALUES (p_message_id, v_orig_received, p_recipient_email, v_now)
  ON CONFLICT DO NOTHING;

  RETURN jsonb_build_object('status', 'sent', 'mdnMessageId', v_mdn_msg_id);
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.send_read_receipt(bigint,bigint,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.send_read_receipt(bigint,bigint,text,boolean) TO setjoin_app, setjoin_worker;

CREATE OR REPLACE FUNCTION send(
  p_user_id         BIGINT,
  p_mailbox_id      BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs        JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_send_at         TIMESTAMPTZ,
  p_is_encrypted    BOOLEAN,
  p_skip_approval   BOOLEAN,
  p_source_message_id   BIGINT,
  p_source_received_at  TIMESTAMPTZ,
  p_mode text,
  p_context jsonb
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_identity jsonb;
  v_mailbox public.mailboxes%ROWTYPE;
  v_source public.messages%ROWTYPE;
  v_snapshot jsonb;
  v_dlp_attachments jsonb;
  v_verdict jsonb;
  v_policy text;
  v_evidence jsonb;
  v_fire boolean := p_context ? 'action_id';
  v_future boolean := COALESCE(p_send_at>now(),false);
  v_approved boolean := COALESCE(p_skip_approval,false);
  v_result jsonb;
  v_id bigint;
  v_dest bigint;
  v_at timestamptz := now();
  v_rcpt text;
  v_external text[] := '{}';
  v_rcpts text[];
  v_audit bigint;
  v_audit_at timestamptz;
  v_ordinal integer := 0;
  v_origin text := CASE WHEN v_fire THEN 'scheduled_send' WHEN v_approved THEN 'approval_replay'
    ELSE NULLIF(current_setting('app.webhook_origin',true),'') END;
  v_dlp_enabled boolean;
  v_delegated boolean;
  v_original_raw text := p_raw_ref;
  v_stage jsonb;
  v_unprocessed jsonb;
  v_smtp boolean := NULLIF(current_setting('app.smtp_submission_phase',true),'') IS NOT NULL;
  v_requires_binarymime boolean := CASE
    WHEN v_smtp AND p_user_id IS NOT NULL AND public.rls_caller_is_privileged() THEN
      NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb IS NOT DISTINCT FROM
        jsonb_build_object('xid',pg_current_xact_id_if_assigned()::text,'raw_ref',p_raw_ref,
                           'message_id',p_message_id,'requires_binarymime',true)
    ELSE false END;
  v_smtp_plan jsonb;
  v_smtp_envelope jsonb;
  v_sender_alias jsonb;
  v_auto_bcc text;
  v_approved_payload jsonb;
  v_prev_timeout text := current_setting('statement_timeout',true);
BEGIN
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,p_from_addr,p_mode,true);
  v_delegated := v_identity->>'mode'<>'owner';
  IF ((v_fire OR v_approved) AND v_delegated AND NOT (p_context ? 'authority'))
     OR (p_context ? 'authority' AND p_context->'authority' IS DISTINCT FROM v_identity) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  SELECT * INTO STRICT v_mailbox FROM public.mailboxes WHERE id=p_mailbox_id;
  IF p_source_message_id IS NOT NULL THEN
    SELECT * INTO v_source FROM public.messages WHERE mailbox_id=p_mailbox_id AND id=p_source_message_id
      AND received_at=p_source_received_at AND NOT is_deleted FOR UPDATE;
    IF NOT FOUND AND (v_delegated OR v_fire OR p_is_encrypted) THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    PERFORM 1 FROM public.message_attachments a WHERE a.message_id=v_source.id
      AND a.received_at=v_source.received_at FOR SHARE;
    SELECT jsonb_agg(jsonb_build_object('filename',a.filename,'size_bytes',a.size_bytes) ORDER BY a.id)
    INTO v_dlp_attachments FROM public.message_attachments a
    WHERE a.message_id=v_source.id AND a.received_at=v_source.received_at;
  ELSE
    v_dlp_attachments := COALESCE(p_context->'dlp_attachments',
      NULLIF(current_setting('app.smtp_dlp_attachments',true),'')::jsonb);
  END IF;
  IF v_delegated AND public.mail_sent_policy(v_mailbox,v_identity->>'mode')='delegate_only'
     AND public.mail_submission_held(p_mailbox_id,p_source_message_id,p_source_received_at) THEN
    RAISE EXCEPTION 'Shared copy required by hold' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF v_delegated AND (
       (v_source.id IS NOT NULL AND v_source.held AND (v_fire OR v_future OR (v_approved AND p_context->>'submit_only'='true')))
       OR (p_context ? 'inline' AND v_future AND v_mailbox.litigation_hold)
     ) THEN
    RAISE EXCEPTION 'Submission conflicts with hold' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF v_smtp AND v_delegated THEN
    v_smtp_plan := NULLIF(current_setting('app.smtp_submission_reservation',true),'')::jsonb;
    v_smtp_envelope := NULLIF(current_setting('app.webhook_envelope_rcpts',true),'')::jsonb;
    v_sender_alias := v_smtp_plan->'sender_alias';
    -- Custom settings cannot supply a copy destination. Recheck the
    -- selected alias and its route under the complete reservation.
    IF jsonb_typeof(v_sender_alias) IS DISTINCT FROM 'object'
       OR v_smtp_plan IS DISTINCT FROM public.smtp_submission_plan(
            p_user_id,p_mailbox_id,p_from_addr,p_mode,v_smtp_plan->'envelope')
       OR (NOT v_approved AND v_smtp_envelope IS DISTINCT FROM v_smtp_plan->'envelope') THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission routing changed';
    END IF;
    IF v_approved THEN
      -- This is the same immutable row locked by the deciding worker.
      -- No pre-upgrade hold can establish which sender alias was selected
      -- or whether it had a blind destination when the request was made.
      SELECT a.payload INTO v_approved_payload FROM public.approval_requests a
       WHERE a.id=NULLIF(current_setting('app.mail_approval_request_id',true),'')::bigint
         AND a.consumer_type='mail.external_send' AND a.status='approved'
         AND a.requester_user_id=p_user_id AND a.payload->>'p_mailbox_id'=p_mailbox_id::text
         AND a.payload->>'p_webhook_origin'='smtp_submission'
         AND a.payload->'p_webhook_envelope_rcpts'=v_smtp_envelope
         AND a.payload->'authority'=v_identity AND a.payload->'evidence'=p_context;
      IF NOT FOUND OR p_context->'sender_alias' IS DISTINCT FROM v_sender_alias
         OR p_context->'to_addrs' IS DISTINCT FROM p_to_addrs
         OR p_context->'cc_addrs' IS DISTINCT FROM p_cc_addrs
         OR p_context->'bcc_addrs' IS DISTINCT FROM p_bcc_addrs THEN
        RAISE EXCEPTION 'Sender copy authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_dlp_attachments := NULLIF(v_approved_payload->'dlp_attachments','null'::jsonb);
    END IF;
    -- Preserve visibility when an explicit RCPT already covers the copy.
    -- Configured copies use the routing expansion budget, never a client
    -- RCPT slot or an extra externally visible publication ordinal.
    v_auto_bcc := v_sender_alias->>'target';
    IF EXISTS (SELECT FROM jsonb_array_elements(v_smtp_plan->'recipients') r WHERE r->>'email'=v_auto_bcc) THEN
      v_auto_bcc := NULL;
    END IF;
    IF v_approved AND v_auto_bcc IS NOT NULL AND
       (p_context#>'{effective,bcc_addrs}' @> jsonb_build_array(jsonb_build_object('email',v_auto_bcc))) IS NOT TRUE THEN
      RAISE EXCEPTION 'Sender copy was not approved' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
  END IF;
  PERFORM set_config('app.smtp_dlp_attachments','',true);
  v_policy := public.mail_policy_fingerprint(p_mailbox_id);
  v_evidence := jsonb_build_object('version',17,'authority',v_identity,
    'actor_user_id',p_user_id,'submission_mailbox_id',p_mailbox_id,
    'is_encrypted',p_is_encrypted,'policy',v_policy,
    'source_fingerprint',public.mail_source_fingerprint(p_mailbox_id,p_source_message_id,p_source_received_at),
    'wire_fingerprint',encode(sha256(convert_to(p_raw_ref,'UTF8')),'hex'),
    'submit_only',COALESCE((p_context->>'submit_only')::boolean,false),
    'approved',v_approved,'staged_charge',0,
    'to_addrs',p_to_addrs,'cc_addrs',p_cc_addrs,'bcc_addrs',p_bcc_addrs);
  -- The worker pins the personal selector at submission. A future
  -- approval reuses it even if the same address now has a new alias ID.
  -- Keep this display metadata outside the authority compared at dispatch.
  IF v_future AND NOT v_delegated AND NOT v_smtp
     AND current_setting('app.webhook_origin',true) = 'jmap_submission'
     AND p_context->'authority' = v_identity
     AND jsonb_typeof(p_context->'jmap_identity_id') = 'string' THEN
    v_evidence := v_evidence || jsonb_build_object('jmap_identity_id',p_context->'jmap_identity_id');
  END IF;
  IF v_sender_alias IS NOT NULL THEN
    v_evidence := v_evidence || jsonb_build_object('sender_alias',v_sender_alias);
  END IF;
  -- An owner can detach a reply without changing the wire. Compare all
  -- other fields against the scheduled source, but never use the saved
  -- header as authority for rescue.
  IF NOT v_delegated AND NOT p_is_encrypted AND p_in_reply_to IS NOT NULL THEN
    v_evidence := v_evidence || jsonb_build_object('reply_header',p_in_reply_to);
  END IF;
  IF v_fire AND NOT v_delegated AND NOT p_is_encrypted AND p_in_reply_to IS NULL
     AND p_context ? 'reply_header' THEN
    v_evidence := v_evidence || jsonb_build_object('source_fingerprint',
      public.mail_source_fingerprint(p_mailbox_id,p_source_message_id,p_source_received_at,p_context->>'reply_header'));
  END IF;
  -- Even an unencrypted owner approval must still name the reviewed draft.
  IF v_approved AND p_source_message_id IS NOT NULL AND (
       v_evidence->>'source_fingerprint' IS NULL
       OR v_evidence->>'source_fingerprint' IS DISTINCT FROM p_context->>'source_fingerprint') THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF (v_fire OR v_approved) AND p_context ? 'version' AND (
       p_context->>'version'<>'17'
       OR (v_delegated OR p_is_encrypted) AND (
          v_evidence->>'source_fingerprint' IS DISTINCT FROM p_context->>'source_fingerprint'
          OR v_evidence->>'wire_fingerprint' IS DISTINCT FROM p_context->>'wire_fingerprint')) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF (v_fire OR v_approved) AND p_is_encrypted AND p_context ? 'version'
     AND p_context->>'policy' IS DISTINCT FROM v_policy THEN
    RAISE EXCEPTION 'Encrypted submission requires a new policy review'
      USING ERRCODE='BZ005', HINT='{"type":"dlp_blocked"}';
  END IF;
  IF v_delegated THEN
    -- Only a trusted preparation bound to this identity may vouch for an
    -- opaque object. Raw inline wire is normalized even without Rust.
    IF p_context->'authority'=v_identity AND p_context->>'prepared_wire'=v_evidence->>'wire_fingerprint' THEN
      v_evidence := v_evidence || jsonb_build_object('prepared_wire',p_context->>'prepared_wire');
      IF NOT p_is_encrypted AND v_source.id IS NOT NULL AND p_raw_ref IS DISTINCT FROM v_source.raw_ref THEN
        v_evidence := v_evidence || jsonb_build_object('prepared_raw_ref',p_raw_ref,'prepared_size',p_size_bytes);
      END IF;
    ELSIF p_is_encrypted THEN
      RAISE EXCEPTION 'Unverified encrypted wire' USING ERRCODE='BZ003';
    ELSE
      p_raw_ref := public.mail_render_wire(p_raw_ref,v_identity);
    END IF;
  END IF;
  IF p_context->>'undo'='true' THEN
    v_evidence := v_evidence || jsonb_build_object('undo',true);
  END IF;
  v_snapshot := jsonb_build_object('authority',v_identity,'source_id',p_source_message_id,
    'source_at',p_source_received_at,'message_id',p_message_id,'subject',p_subject,
    'from_addr',v_identity->>'wire_from','from_name',v_identity->>'wire_from_name',
    'sender_addr',v_identity->>'sender_addr','in_reply_to',p_in_reply_to,'references_hdr',p_references_hdr,
    'body_text',p_body_text,'body_html',p_body_html,'size_bytes',p_size_bytes,'has_attachments',p_has_attachments,
    'crypto_type',CASE WHEN p_is_encrypted THEN 'smime-encrypted' END,'raw_ref',p_raw_ref,
    'thread_id',COALESCE(v_source.thread_id,public.compute_thread_id(p_message_id,p_in_reply_to,p_references_hdr,p_mailbox_id)),
    'to_addrs',p_to_addrs,'cc_addrs',p_cc_addrs,'bcc_addrs',p_bcc_addrs);
  IF p_context ? 'inline' THEN
    v_snapshot := v_snapshot||jsonb_build_object('attachments',p_context->'attachments');
    v_dlp_attachments := p_context->'attachments';
    IF v_future THEN
      v_stage := public.mail_inline_stage(p_mailbox_id,p_user_id,v_snapshot,true);
      v_source.id := (v_stage->>'id')::bigint;
      v_source.received_at := (v_stage->>'received_at')::timestamptz;
      v_evidence := v_evidence||jsonb_build_object('source_fingerprint',
        public.mail_source_fingerprint(p_mailbox_id,v_source.id,v_source.received_at));
      p_source_message_id := v_source.id;
      p_source_received_at := v_source.received_at;
    END IF;
  END IF;
  v_unprocessed := v_snapshot;
  -- Keep the explicit, bounded lists for approval reservation. The selected
  -- copy participates in transport, policy and the immutable effective list.
  IF v_auto_bcc IS NOT NULL THEN
    v_snapshot := jsonb_set(v_snapshot,'{bcc_addrs}',
      (v_snapshot->'bcc_addrs') || jsonb_build_array(jsonb_build_object('email',v_auto_bcc)));
  END IF;
  v_dlp_enabled := current_setting('app.skip_dlp',true) IS DISTINCT FROM 'true'
    AND COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.dlp'),true);
  IF v_fire AND (p_context ? 'version') AND (
      (p_context->>'is_encrypted')::boolean IS DISTINCT FROM p_is_encrypted OR
      p_context->>'source_fingerprint' IS DISTINCT FROM v_evidence->>'source_fingerprint') THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF p_is_encrypted AND (v_fire OR v_approved) THEN
    IF p_context ? 'version' THEN
      IF NOT (p_context ? 'verdict' AND p_context ? 'effective') THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_snapshot := v_snapshot || (p_context->'effective');
      v_verdict := p_context->'verdict';
    ELSIF EXISTS (SELECT 1 FROM public.rules WHERE enabled AND is_transport_rule)
       OR (v_dlp_enabled AND EXISTS (SELECT 1 FROM public.dlp_policies d WHERE d.enabled
         AND (d.domain_id IS NULL OR d.domain_id=v_mailbox.domain_id) AND (d.applies_to_all OR EXISTS (
           SELECT 1 FROM public.dlp_policy_targets t WHERE t.policy_id=d.id AND t.mailbox_id=p_mailbox_id)))) THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
  ELSE
    IF current_setting('app.skip_rules',true) IS DISTINCT FROM 'true' THEN
      v_snapshot := public.mail_outbound_evaluate(p_user_id,p_mailbox_id,v_snapshot,
        CASE WHEN v_future THEN 'schedule' WHEN v_approved THEN 'approval_replay' ELSE 'dispatch' END);
    END IF;
    IF v_dlp_enabled THEN
      SELECT to_jsonb(d) - 'reason' INTO v_verdict FROM public.dlp_check_outbound(
        p_mailbox_id,v_mailbox.domain_id,p_subject,v_snapshot->>'body_text',p_body_html,v_dlp_attachments,NULL) d;
    END IF;
  END IF;
  IF v_smtp THEN
    IF v_requires_binarymime AND v_snapshot->>'raw_ref' IS DISTINCT FROM v_original_raw THEN
      RAISE serialization_failure USING MESSAGE='Prepared SMTP binary object changed';
    END IF;
    -- Effective recipients on older encrypted holds may lack optional lists.
    v_snapshot := v_snapshot || jsonb_build_object(
      'to_addrs',COALESCE(NULLIF(v_snapshot->'to_addrs','null'::jsonb),'[]'::jsonb),
      'cc_addrs',COALESCE(NULLIF(v_snapshot->'cc_addrs','null'::jsonb),'[]'::jsonb),
      'bcc_addrs',COALESCE(NULLIF(v_snapshot->'bcc_addrs','null'::jsonb),'[]'::jsonb));
  END IF;
  p_to_addrs := v_snapshot->'to_addrs';
  p_cc_addrs := v_snapshot->'cc_addrs';
  p_bcc_addrs := v_snapshot->'bcc_addrs';
  -- Only a successful policy evaluation may discard the cleartext source.
  IF p_is_encrypted AND NOT v_fire AND NOT v_approved AND v_source.id IS NOT NULL THEN
    UPDATE public.messages SET body_text=NULL, body_html=NULL, crypto_type='smime-encrypted'
      WHERE mailbox_id=p_mailbox_id AND id=v_source.id AND received_at=v_source.received_at
        AND raw_ref=p_raw_ref;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    v_evidence := v_evidence||jsonb_build_object('source_fingerprint',
      public.mail_source_fingerprint(p_mailbox_id,v_source.id,v_source.received_at));
  END IF;
  v_evidence := v_evidence || jsonb_build_object('verdict',v_verdict,'effective',
    jsonb_build_object('to_addrs',p_to_addrs,'cc_addrs',p_cc_addrs,'bcc_addrs',p_bcc_addrs,
      'forward',COALESCE(v_snapshot->'forward','[]')));
  -- Transport may have changed the recipients. Recompute SMTP keys with
  -- the same local-domain rule as reservation, including approval replay.
  -- Keep malformed addresses intact for the validation below.
  WITH addresses AS (
    SELECT btrim(r->>'email') AS email,n
      FROM jsonb_array_elements(p_to_addrs||p_cc_addrs||p_bcc_addrs) WITH ORDINALITY t(r,n)
  ), recipients AS (
    SELECT CASE WHEN NOT v_smtp OR d.is_local THEN lower(a.email)
                ELSE left(a.email,-length(split_part(a.email,'@',-1)))||lower(split_part(a.email,'@',-1))
           END AS addr,min(n) AS ord
      FROM addresses a LEFT JOIN public.domains d
        ON v_smtp AND d.is_local AND lower(d.name)=lower(split_part(a.email,'@',-1))
     GROUP BY 1
  )
  SELECT array_agg(addr ORDER BY ord) INTO v_rcpts FROM recipients;
  IF COALESCE(cardinality(v_rcpts),0)=0 OR EXISTS (SELECT 1 FROM unnest(v_rcpts) addr
      WHERE addr IS NULL OR (addr !~ '^[^@[:space:]]+@[^@[:space:]]+$'
        AND (NOT v_smtp OR public.rule_forwarding_address_valid(to_jsonb(addr)) IS NOT TRUE))) THEN
    RAISE EXCEPTION 'Invalid recipients' USING ERRCODE='BZ301';
  END IF;
  IF v_policy IS DISTINCT FROM public.mail_policy_fingerprint(p_mailbox_id) THEN
    IF v_smtp THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission policy changed';
    END IF;
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF NOT v_approved
     AND p_user_id IS NOT NULL
     AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'approval.mail_external'), FALSE)
  THEN
    DECLARE
      v_ext_domain TEXT;
      v_match      RECORD;
      v_akind      TEXT;
      v_aref       BIGINT;
      v_askip      BOOLEAN;
      v_ttl        INT;
    BEGIN
      -- A configured copy must neither bypass review of its own domain
      -- nor displace the review of a client recipient. Choose one winning
      -- policy by priority across those destinations. Other submissions
      -- retain their existing first-domain selection.
      WITH external_domains AS (
        SELECT DISTINCT split_part(addr,'@',-1) AS name
          FROM (
            SELECT jsonb_array_elements(p_to_addrs||p_cc_addrs||p_bcc_addrs)->>'email' AS addr
            UNION ALL SELECT jsonb_array_elements_text(v_snapshot->'forward')
          ) r
         WHERE r.addr IS NOT NULL AND NOT EXISTS (
           SELECT FROM public.domains d WHERE d.is_local AND lower(d.name)=lower(split_part(r.addr,'@',-1)))
         ORDER BY 1 LIMIT CASE WHEN v_sender_alias->>'target' IS NULL THEN 1 END
      )
      SELECT d.name,m.* INTO v_match
        FROM external_domains d
        CROSS JOIN LATERAL public.approval_match_policies('mail.external_send',
          jsonb_build_object('external',true,'recipient_domain',d.name)) m
        LEFT JOIN public.approval_policies ap ON ap.id=m.winner_policy_id AND ap.consumer_type='mail.external_send'
       ORDER BY m.required DESC,ap.priority,d.name LIMIT 1;
      IF FOUND THEN
        v_ext_domain := v_match.name;

        IF v_match.required THEN
          SELECT kind, ref, skip INTO v_akind, v_aref, v_askip
            FROM approval_resolve_approver(p_user_id, v_match.approver_spec);

          IF NOT COALESCE(v_askip, FALSE) THEN
            v_ttl := COALESCE(
              (SELECT (value #>> '{}')::int FROM system_config WHERE key = 'approval.request_ttl_minutes'),
              2880
            );
            IF v_fire THEN
              RAISE EXCEPTION 'Policy now requires approval' USING ERRCODE='BZ003';
            END IF;
            IF p_context ? 'inline' AND NOT v_future THEN
              IF v_mailbox.litigation_hold THEN
                RAISE EXCEPTION 'Cannot retire a held inline stage' USING ERRCODE='BZ003';
              END IF;
              v_stage := public.mail_inline_stage(p_mailbox_id,p_user_id,v_unprocessed,false);
              p_source_message_id := (v_stage->>'id')::bigint;
              p_source_received_at := (v_stage->>'received_at')::timestamptz;
              v_evidence := v_evidence||jsonb_build_object('source_fingerprint',
                public.mail_source_fingerprint(p_mailbox_id,p_source_message_id,p_source_received_at));
            END IF;
            PERFORM approval_request_create(
              'mail.external_send',
              p_user_id,
              'Send to ' || v_ext_domain,
              -- Replay payload: every send() arg, verbatim, so the approve path can
              -- re-invoke send() byte-identically (keys = the parameter names).
              jsonb_build_object(
                'authority', v_identity, 'evidence', v_evidence,
                'p_user_id',         p_user_id,
                'p_mailbox_id',      p_mailbox_id,
                'p_raw_ref',         v_original_raw,
                'p_message_id',      p_message_id,
                'p_from_addr',       p_from_addr,
                'p_to_addrs',        v_unprocessed->'to_addrs',
                'p_cc_addrs',        v_unprocessed->'cc_addrs',
                'p_bcc_addrs',       v_unprocessed->'bcc_addrs',
                'p_subject',         p_subject,
                'p_in_reply_to',     p_in_reply_to,
                'p_references_hdr',  p_references_hdr,
                'p_body_text', CASE WHEN NOT p_is_encrypted THEN p_body_text END,
                'p_body_html', CASE WHEN NOT p_is_encrypted THEN p_body_html END,
                'p_size_bytes',      p_size_bytes,
                'p_has_attachments', p_has_attachments,
                'p_send_at',         p_send_at,
                'p_is_encrypted',    p_is_encrypted,
                'p_source_message_id',  p_source_message_id,
                'p_source_received_at', p_source_received_at,
                -- Private replay metadata, never a send() argument.
                'suppress_vacation', current_setting('app.skip_vacation',true) IS NOT DISTINCT FROM 'true',
                'dlp_attachments', v_dlp_attachments,
                'reply_parent', NULL,
                -- Protocol wrappers set these transaction-local values before
                -- calling send(). They are replay context only; send() itself
                -- never publishes, and generic/system callers leave them NULL.
                'p_webhook_origin', NULLIF(current_setting('app.webhook_origin',true),''),
                'p_webhook_envelope_rcpts', CASE
                  WHEN NULLIF(current_setting('app.webhook_envelope_rcpts',true),'') IS NULL THEN NULL
                  ELSE current_setting('app.webhook_envelope_rcpts',true)::jsonb
                END
              ) || CASE WHEN v_smtp THEN jsonb_build_object('requires_binarymime',v_requires_binarymime)
                        ELSE '{}'::jsonb END,
              v_match.winner_policy_id,
              v_akind,
              v_aref,
              v_ttl
            );
            RETURN NULL;
          END IF;
          -- v_askip=true (manager→skip fallback): fall through to a normal send.
        END IF;
      END IF;
    END;
  END IF;
  IF v_future THEN
    IF v_source.id IS NULL THEN
      RAISE EXCEPTION 'Scheduled source required' USING ERRCODE='BZ301';
    END IF;
    PERFORM public.message_schedule(p_mailbox_id,v_source.id,p_send_at,NULL,v_evidence);
    PERFORM public.notify_state_change(p_mailbox_id,NULL,v_source.id,'updated');
    RETURN v_source.id;
  END IF;

  UPDATE public.mailboxes SET sending_sent_today=CASE WHEN sending_quota_reset_at<current_date
    THEN 1 ELSE sending_sent_today+1 END,sending_quota_reset_at=current_date
  WHERE id=p_mailbox_id AND enabled AND sending_quota_day >
    CASE WHEN sending_quota_reset_at<current_date THEN 0 ELSE sending_sent_today END;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Daily sending quota reached' USING ERRCODE='BZ004';
  END IF;
  IF v_verdict->>'action'='notify_admin' THEN
    v_snapshot := v_snapshot||jsonb_build_object('spam_headers',
      COALESCE(v_snapshot->'spam_headers','{}')||jsonb_build_object('dlp_flag',true));
  END IF;
  IF v_fire AND NOT v_delegated THEN
    v_id := v_source.id;
    v_dest := p_mailbox_id;
    UPDATE public.messages SET submission_handed_off=true,is_draft=false,scheduled_at=NULL,
      to_addrs=p_to_addrs,cc_addrs=p_cc_addrs,bcc_addrs=p_bcc_addrs,
      body_text=v_snapshot->>'body_text',raw_ref=v_snapshot->>'raw_ref',
      spam_headers=CASE WHEN v_snapshot ? 'spam_headers' THEN
        COALESCE(spam_headers,'{}')||(v_snapshot->'spam_headers') ELSE spam_headers END
    WHERE mailbox_id=p_mailbox_id AND id=v_id AND received_at=p_source_received_at;
    DELETE FROM public.message_tags mt USING public.tags t
      WHERE mt.message_id=v_id AND mt.received_at=p_source_received_at
        AND mt.tag_id=t.id AND t.mailbox_id=p_mailbox_id
        AND t.exclusive_group='snooze';
    IF NOT EXISTS (
      SELECT 1 FROM public.message_tags
      WHERE message_id=v_id AND received_at=p_source_received_at
        AND tag_id=public.get_tag_id('Sent',p_mailbox_id)
    ) THEN
      PERFORM public.tag_message(v_id,p_source_received_at,'Sent',p_mailbox_id,'schedule',true);
    END IF;
    IF current_setting('app.skip_retention',true) IS DISTINCT FROM 'true' THEN
      PERFORM public.tag_retention(v_id,p_source_received_at,p_mailbox_id);
    END IF;
    PERFORM public.notify_state_change(p_mailbox_id,public.get_tag_id('Sent',p_mailbox_id),v_id,'created');
  ELSE
    v_result := public.mail_sent_finalize(p_user_id,p_mailbox_id,v_snapshot,v_at);
    v_dest := (v_result->>'canonical_mailbox_id')::bigint;
    v_id := (v_result->>'canonical_message_id')::bigint;
    IF v_smtp THEN
      -- Both copies use the handoff timestamp. Neither canonical choice
      -- alone proves which independent Sent messages were created.
      PERFORM set_config('app.smtp_submission_creates',
        (current_setting('app.smtp_submission_creates')::jsonb ||
          (SELECT jsonb_agg(jsonb_build_object('mailbox_id',c.mailbox_id,
             'message_id',c.message_id,'received_at',v_at) ORDER BY c.mailbox_id)
           FROM (VALUES (p_mailbox_id,(v_result->>'shared_message_id')::bigint),
                        ((v_identity->>'personal_mailbox_id')::bigint,
                         (v_result->>'delegate_message_id')::bigint)) c(mailbox_id,message_id)
           WHERE c.message_id IS NOT NULL))::text,true);
    END IF;
  END IF;
  IF v_delegated THEN
    INSERT INTO public.mailbox_audit_log(mailbox_id,actor_user_id,action,message_id,details,occurred_at)
    VALUES(p_mailbox_id,p_user_id,'delegated_send',(v_result->>'shared_message_id')::bigint,v_result||jsonb_build_object(
      'grant_instance',v_identity->'grant_instance','mode',v_identity->>'mode',
      'wire_message_id',p_message_id,'thread_id',v_snapshot->>'thread_id'),v_at)
    RETURNING id,occurred_at INTO v_audit,v_audit_at;
    PERFORM public.mail_work_record_first_response(p_mailbox_id,p_user_id,v_snapshot->>'thread_id',
      (v_result->>'handoff_id')::uuid,v_audit,v_audit_at,v_dest,v_id,v_at);
  END IF;
  IF (v_verdict->>'violated')::boolean THEN
    INSERT INTO public.dlp_violations(policy_id,message_id,mailbox_id,violation_type,matched_text,action_taken)
    VALUES((v_verdict->>'policy_id')::bigint,
      CASE WHEN v_delegated THEN (v_result->>'shared_message_id')::bigint ELSE v_id END,p_mailbox_id,'content_match','outbound policy',v_verdict->>'action');
    IF v_verdict->>'action'='quarantine' THEN
      RAISE EXCEPTION 'Quarantine requires review' USING ERRCODE='BZ005';
    END IF;
  END IF;
  IF current_setting('app.skip_journaling',true) IS DISTINCT FROM 'true' THEN
    -- Transport forwards are queued separately from the normal delivery loop.
    PERFORM public.journal_if_policy_matches(p_message_id,v_identity->>'wire_from',r.addr,
      v_snapshot->>'raw_ref',v_mailbox.domain_id,'outbound')
    FROM (
      SELECT unnest(v_rcpts) AS addr
      UNION ALL
      SELECT jsonb_array_elements_text(v_snapshot->'forward')
    ) r;
  END IF;
  FOREACH v_rcpt IN ARRAY v_rcpts LOOP
    v_ordinal := v_ordinal+1;
    IF EXISTS(SELECT 1 FROM public.domains WHERE lower(name)=split_part(v_rcpt,'@',-1) AND is_local) THEN
      PERFORM public.mail_deliver_attributed_v3(NULL,NULL,v_snapshot->>'raw_ref',p_message_id,
        v_identity->>'wire_from',v_identity->>'wire_from_name',v_rcpt,p_to_addrs,p_cc_addrs,'[]',
        p_subject,p_in_reply_to,p_references_hdr,v_snapshot->>'body_text',p_body_html,
        p_size_bytes,p_has_attachments,v_at,'pass',NULL,NULL,0::real,NULL,NULL,NULL,false,NULL,
        false,0,NULL,NULL,NULL,NULL,NULL,p_is_encrypted,COALESCE(p_source_message_id,v_id),
        COALESCE(p_source_received_at,v_at),CASE WHEN p_source_message_id IS NULL THEN v_dest ELSE p_mailbox_id END,
        v_identity->>'sender_addr',v_identity->>'envelope_from');
      PERFORM set_config('statement_timeout',COALESCE(NULLIF(v_prev_timeout,''),'0'),true);
    ELSE
      v_external := array_append(v_external,v_rcpt);
    END IF;
    IF NOT (v_smtp AND v_delegated) AND v_origin IN ('jmap_submission','scheduled_send','approval_replay','smtp_submission') THEN
      IF v_delegated THEN
        PERFORM public.webhook_mail_committed_publish(p_mailbox_id,v_dest,v_id,v_at,
          (v_result->>'handoff_id')::uuid,'mail.sent',v_origin,v_identity->>'envelope_from',v_rcpt,v_ordinal);
      ELSE
        PERFORM public.webhook_mail_committed_publish(v_id,'mail.sent',v_origin,v_identity->>'envelope_from',v_rcpt,v_ordinal);
      END IF;
    END IF;
  END LOOP;
  IF v_smtp AND v_delegated THEN
    -- Publish the authenticated envelope, including its original ordinals,
    -- as the owner wrapper does. Do not disclose an alias archive address.
    PERFORM public.webhook_mail_committed_publish(p_mailbox_id,v_dest,v_id,v_at,
      (v_result->>'handoff_id')::uuid,'mail.sent',v_origin,v_identity->>'envelope_from',r.addr,r.n::integer)
    FROM jsonb_array_elements_text(v_smtp_envelope) WITH ORDINALITY r(addr,n);
  END IF;
  IF cardinality(v_external)>0 THEN
    INSERT INTO public.outbound_queue_hot(message_id,from_addr,rcpt_addrs,raw_ref,status,next_attempt_at,
      mailbox_id,message_pk,dedup_key,requires_binarymime)
    VALUES(p_message_id,v_identity->>'envelope_from',v_external,v_snapshot->>'raw_ref',
      'pending',now(),v_dest,v_id,p_context->>'dedup_key',v_requires_binarymime);
  END IF;
  INSERT INTO public.outbound_queue(message_id,from_addr,rcpt_addrs,raw_ref,status,forward_unwrap_links,
    requires_binarymime)
    SELECT p_message_id,v_identity->>'envelope_from',ARRAY[value],v_snapshot->>'raw_ref','pending',true,
      v_requires_binarymime
      FROM jsonb_array_elements_text(v_snapshot->'forward');
  IF v_delegated AND (v_fire OR (v_approved AND p_context->>'submit_only'='true')) THEN
    IF v_mailbox.litigation_hold THEN
      -- The shared Sent copy is committed with this handoff. Soft-delete the
      -- source so recoverable_item_capture preserves it in Deletions.
      UPDATE public.messages SET is_deleted=true,deleted_at=v_at,scheduled_at=NULL
        WHERE mailbox_id=p_mailbox_id AND id=v_source.id AND received_at=v_source.received_at
          AND NOT held AND NOT is_deleted;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Submission conflicts with hold' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      DELETE FROM public.message_tags mt USING public.tags t
        WHERE mt.message_id=v_source.id AND mt.received_at=v_source.received_at
          AND mt.tag_id=t.id AND t.mailbox_id=p_mailbox_id;
      PERFORM public.notify_state_change(p_mailbox_id,NULL,v_source.id,'destroyed');
    ELSE
      PERFORM public.delete_draft_message(v_source.id,v_source.received_at,p_mailbox_id,true);
    END IF;
  ELSIF NOT v_delegated AND v_source.reply_parent_id IS NOT NULL AND NULLIF(v_source.in_reply_to,'') IS NOT NULL THEN
    PERFORM public.rule_rescue(p_mailbox_id,parent.id,parent.received_at,'reply',p_user_id)
      FROM public.verified_reply_parent(p_mailbox_id,v_source.reply_parent_id,
        v_source.reply_parent_received_at,v_source.in_reply_to) parent;
  END IF;
  IF v_policy IS DISTINCT FROM public.mail_policy_fingerprint(p_mailbox_id) THEN
    IF v_smtp THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission policy changed';
    END IF;
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  RETURN v_id;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
REVOKE ALL ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz) TO setjoin_app, setjoin_worker;
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) TO setjoin_worker;

-- V024: both send paths charge the same UTC quota day, including deferred dispatch.
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz) SET timezone = 'UTC';
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) SET timezone = 'UTC';

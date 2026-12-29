-- JMAP EmailSubmission/* reducers (RFC 8621 §7)
-- Thin wrapper around the existing send() reducer.

-- jmap_email_submission_set: create email submissions (send mail).
-- p_submissions is a JSONB object keyed by creation-id. Supports:
--   onSendUndoWindowSeconds — scheduled undo window
--   sendAt (urn:setjoin:params:jmap:mail) — B2 future scheduled send; when set
--           the draft is kept and tagged Scheduled via message_schedule().
-- Returns the standard JMAP set response shape.
CREATE OR REPLACE FUNCTION jmap_email_submission_set(
  p_mailbox_id        BIGINT,
  p_user_id           BIGINT,
  p_submissions       JSONB,
  p_processed_raw_ref JSONB DEFAULT NULL, -- Phase 3: map creationId → processed-blob-ref (signed and/or encrypted; NULL = unchanged)
  p_is_encrypted      JSONB DEFAULT NULL  -- Phase 3: map creationId → bool (TRUE = encrypted-at-rest; 3.3 nulls body cols)
) RETURNS JSONB AS $$
DECLARE
  v_created       JSONB := '{}'::JSONB;
  v_notCreated    JSONB := '{}'::JSONB;
  v_old_state     BIGINT;
  v_new_state     BIGINT;
  v_creation_id   TEXT;
  v_sub           JSONB;
  v_email_id      BIGINT;
  v_msg           RECORD;
  v_to_addrs      JSONB;
  v_cc_addrs      JSONB;
  v_bcc_addrs     JSONB;
  v_send_at       TIMESTAMPTZ;
  v_sent_id       BIGINT;
  v_processed_ref TEXT;
  v_is_enc        BOOLEAN;
  v_clear_text    TEXT;       -- cleartext body kept for send()'s in-txn DLP scan on the encrypted path
  v_clear_html    TEXT;
  v_old_raw_ref   TEXT;
  v_shared        INT;
  v_webhook_rcpts JSONB;
  v_webhook_rcpt  JSONB;
  v_webhook_ordinal BIGINT;
  v_webhook_from TEXT;
  v_identity jsonb;
  v_identity_id text;
  v_prepared jsonb;
  v_extended boolean;
  v_private boolean;
  v_undo boolean;
  v_preserve_source boolean;
  v_full boolean;
  v_lease boolean;
BEGIN
  PERFORM 1 FROM public.users WHERE id=p_user_id AND enabled FOR SHARE;
  PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id OR (user_id=p_user_id AND is_primary)
    ORDER BY id FOR UPDATE;
  SELECT jmap_email_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  FOR v_creation_id, v_sub IN SELECT * FROM jsonb_each(p_submissions)
  LOOP
    BEGIN
      v_prepared := p_processed_raw_ref->v_creation_id;
      IF v_sub->>'identityId' LIKE 'd%' THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      IF EXISTS (SELECT 1 FROM jsonb_each(p_submissions) WHERE value ? 'inlineEmail') THEN
        IF (SELECT count(*) FROM jsonb_each(p_submissions))<>1 THEN
          RAISE EXCEPTION 'Inline submission must be isolated' USING ERRCODE='BZ301';
        END IF;
        v_created := v_created || public.mail_inline_submit(p_mailbox_id,p_user_id,
          v_creation_id,v_sub,v_prepared);
        CONTINUE;
      END IF;
      v_email_id := (v_sub->>'emailId')::BIGINT;
      IF v_email_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidArguments', 'description', 'emailId is required'));
        CONTINUE;
      END IF;

      -- R1: load the draft AND verify ownership in the same statement.
      SELECT m.* INTO v_msg
      FROM messages m
      WHERE m.id = v_email_id AND m.mailbox_id = p_mailbox_id
        AND m.received_at = (
          SELECT min(c.received_at) FROM public.messages c
          WHERE c.mailbox_id = p_mailbox_id AND c.id = v_email_id HAVING count(*) = 1
        );

      IF v_msg.id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'notFound', 'description', 'emailId not found'));
        CONTINUE;
      END IF;

      -- Validate explicit non-null envelope BEFORE any authorization side effect
      -- or draft/blob mutation (draftSessionId, raw_ref swap, orphaned blob, or
      -- encrypted body-nulling UPDATE). Absent/null envelope falls through.
      IF (v_sub ? 'envelope') AND jsonb_typeof(v_sub->'envelope') IS DISTINCT FROM 'null' THEN
        IF jsonb_typeof(v_sub->'envelope') IS DISTINCT FROM 'object'
           OR jsonb_typeof(v_sub->'envelope'->'rcptTo') IS DISTINCT FROM 'array' THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
            jsonb_build_object('type', 'invalidProperties',
              'description', 'envelope must be an object with a rcptTo array'));
          CONTINUE;
        ELSIF (v_sub->'envelope') ? 'mailFrom' AND (
            jsonb_typeof(v_sub#>'{envelope,mailFrom}') IS DISTINCT FROM 'object'
            OR jsonb_typeof(v_sub#>'{envelope,mailFrom,email}') IS DISTINCT FROM 'string'
            OR (v_sub#>>'{envelope,mailFrom,email}') !~ '^[^@[:space:]<>]+@[^@[:space:]<>]+$') THEN
          RAISE EXCEPTION 'Invalid envelope.mailFrom' USING ERRCODE='BZ301';
        ELSIF NOT EXISTS (
          SELECT 1
          FROM jsonb_array_elements(v_sub->'envelope'->'rcptTo') AS rcpt
          WHERE jsonb_typeof(rcpt) = 'object'
            AND jsonb_typeof(rcpt->'email') = 'string'
            AND btrim(rcpt->>'email') <> ''
        ) THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
            jsonb_build_object('type', 'invalidProperties',
              'description', 'envelope.rcptTo must contain at least one recipient email'));
          CONTINUE;
        END IF;
      END IF;
      v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,v_msg.from_addr,v_sub->>'delegateMode',true);
      IF v_msg.is_deleted OR (v_sub#>'{envelope,mailFrom}' IS NOT NULL AND
         lower(btrim(v_sub#>>'{envelope,mailFrom,email}')) IS DISTINCT FROM v_identity->>'envelope_from') THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      -- Full access controls draft editing only. The identity check above authorizes sending.
      v_full := v_identity->>'mode'='owner' OR EXISTS (SELECT 1 FROM public.mailbox_delegates
        WHERE mailbox_id=p_mailbox_id AND user_id=p_user_id AND permission='full_access');
      v_lease := EXISTS (SELECT 1 FROM public.mail_draft_collaboration
        WHERE mailbox_id=p_mailbox_id AND message_id=v_email_id AND received_at=v_msg.received_at AND state='active');
      IF (NOT v_full AND (NOT v_lease OR v_sub ? 'onSuccessUpdateEmail'))
         OR (v_lease AND NOT (v_sub ? 'draftSessionId')) THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      -- RFC 8621 §7. A selector can assert the already authorized sender.
      -- Only the owner has personal Identity/get IDs in this account.
      -- mail_submit_identity locked the actor, mailbox and selected alias.
      v_identity_id := NULL;
      IF v_identity->>'mode' = 'owner' THEN
        -- A personal alias can repeat the primary address. Omission
        -- prefers the primary, while an explicit selector must match exactly.
        IF (NOT (v_sub ? 'identityId') OR v_sub->'identityId' = to_jsonb('i' || p_user_id::text))
           AND v_identity->>'personal_mailbox_id' = p_mailbox_id::text AND EXISTS (
             SELECT 1 FROM public.users u WHERE u.id = p_user_id AND u.enabled
               AND lower(u.email) = v_identity->>'authorized_from'
           ) THEN
          v_identity_id := 'i' || p_user_id::text;
        ELSE
          SELECT 'a' || a.id::text INTO v_identity_id FROM public.aliases a
           WHERE a.mailbox_id = p_mailbox_id AND lower(a.email) = v_identity->>'authorized_from'
             AND (NOT (v_sub ? 'identityId') OR v_sub->'identityId' = to_jsonb('a' || a.id::text))
           FOR SHARE;
        END IF;
      END IF;
      IF v_sub ? 'identityId' AND v_sub->'identityId' IS DISTINCT FROM to_jsonb(v_identity_id) THEN
        RAISE EXCEPTION 'Invalid submission identity'
          USING ERRCODE='BZ301', HINT='{"type":"invalidProperties"}';
      END IF;
      IF v_sub ? 'draftSessionId' OR v_sub ? 'draftLeaseEpoch' OR v_sub ? 'draftRevision' THEN
        IF NOT (v_sub ? 'draftSessionId' AND v_sub ? 'draftLeaseEpoch' AND v_sub ? 'draftRevision') THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
            jsonb_build_object('type','invalidArguments','description','complete shared draft lease tuple is required'));
          CONTINUE;
        END IF;
        PERFORM mail_draft_submission_authorize(
          p_mailbox_id,p_user_id,(v_sub->>'draftSessionId')::uuid,
          (v_sub->>'draftLeaseEpoch')::bigint,(v_sub->>'draftRevision')::bigint,
          v_email_id,v_msg.received_at);
      END IF;
      SELECT * INTO STRICT v_msg FROM public.messages WHERE id=v_email_id AND mailbox_id=p_mailbox_id
        AND received_at=v_msg.received_at AND NOT is_deleted FOR UPDATE;
      PERFORM 1 FROM public.message_attachments WHERE message_id=v_email_id AND received_at=v_msg.received_at FOR SHARE;
      IF v_identity IS DISTINCT FROM public.mail_submit_identity(p_user_id,p_mailbox_id,
           v_msg.from_addr,v_sub->>'delegateMode',true) THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_is_enc := COALESCE((p_is_encrypted ->> v_creation_id)::BOOLEAN,FALSE);
      v_preserve_source := v_identity->>'mode'<>'owner' AND NOT v_is_enc;
      SELECT public.mail_sent_policy(mb,v_identity->>'mode')='delegate_only'
        INTO v_private FROM public.mailboxes mb WHERE mb.id=p_mailbox_id;
      IF jsonb_typeof(v_prepared)='object' THEN
        IF v_prepared->'authority' IS DISTINCT FROM v_identity OR v_prepared->>'source' IS DISTINCT FROM
           public.mail_source_fingerprint(p_mailbox_id,v_email_id,v_msg.received_at) THEN
          RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
        END IF;
        v_processed_ref := v_prepared->>'raw_ref';
        IF v_prepared ? 'size' THEN
          v_msg.size_bytes := (v_prepared->>'size')::bigint;
          IF NOT v_preserve_source THEN
            UPDATE public.messages SET size_bytes=v_msg.size_bytes WHERE mailbox_id=p_mailbox_id
              AND id=v_email_id AND received_at=v_msg.received_at;
          END IF;
        END IF;
      ELSE
        v_processed_ref := p_processed_raw_ref->>v_creation_id;
        IF NOT v_full OR (v_identity->>'mode'<>'owner' AND v_processed_ref IS NOT NULL) THEN
          RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
        END IF;
      END IF;
      IF v_preserve_source AND v_processed_ref IS NOT NULL THEN
        -- Only the dispatch snapshot gets assembled bytes. Cancellation must
        -- reopen the original draft, not its signed or multipart wire.
        v_msg.raw_ref := v_processed_ref;
      ELSIF v_processed_ref IS NOT NULL AND v_processed_ref IS DISTINCT FROM v_msg.raw_ref THEN
        -- lock the draft row for the swap (closes the concurrent-submission TOCTOU)
        SELECT raw_ref INTO v_old_raw_ref
          FROM messages WHERE id = v_email_id AND mailbox_id = p_mailbox_id
            AND received_at = v_msg.received_at FOR UPDATE;
        -- orphan the old (unprocessed) blob if no other message references it (raw_ref
        -- is NOT ref-counted; messages is partitioned by received_at so dedup keys on both).
        SELECT COUNT(*) INTO v_shared FROM messages
          WHERE raw_ref = v_old_raw_ref AND (id != v_email_id OR received_at != v_msg.received_at);
        IF v_shared = 0 THEN
          INSERT INTO orphaned_message_blobs(raw_ref) VALUES (v_old_raw_ref) ON CONFLICT DO NOTHING;
        END IF;
        -- swap (R3: ownership in the same WHERE)
        UPDATE messages SET raw_ref = v_processed_ref WHERE id = v_email_id AND mailbox_id = p_mailbox_id
          AND received_at = v_msg.received_at;
        v_msg.raw_ref := v_processed_ref;  -- REQUIRED: the immediate send() below passes the snapshot
      END IF;


      -- Keep cleartext for in-transaction DLP before any encrypted source is scrubbed. The worker scans
      -- p_body_text/p_body_html (step 5a) but stores NULL when p_is_encrypted, so
      -- we MUST keep feeding it the cleartext (the "scan cleartext, store ciphertext"
      -- contract). v_msg already holds the cleartext draft bodies; capture them so
      -- nulling the stored draft row below doesn't also blank what send() scans.
      v_clear_text := v_msg.body_text;
      v_clear_html := v_msg.body_html;
      IF v_is_enc AND v_processed_ref IS NULL THEN
        RAISE EXCEPTION 'Missing encrypted wire' USING ERRCODE='BZ301';
      END IF;

      -- Recipients: explicit envelope wins (validated pre-mutation above and
      -- partitioned against message headers so Bcc never leaks into To/Cc).
      -- Only absent or null envelope falls through to draft headers.
      IF NOT (v_sub ? 'envelope') OR jsonb_typeof(v_sub->'envelope') = 'null' THEN
        v_to_addrs := v_msg.to_addrs;
        v_cc_addrs := v_msg.cc_addrs;
        v_bcc_addrs := v_msg.bcc_addrs;
      ELSE
        SELECT COALESCE(jsonb_agg(jsonb_set(t.elem, '{email}', to_jsonb(btrim(t.elem->>'email'))) ORDER BY t.ord), '[]'::JSONB)
        INTO v_to_addrs
        FROM (
          SELECT DISTINCT ON (lower(btrim(elem->>'email'))) elem, ord
          FROM jsonb_array_elements(COALESCE(v_msg.to_addrs, '[]'::JSONB)) WITH ORDINALITY AS a(elem, ord)
          WHERE jsonb_typeof(elem) = 'object'
            AND jsonb_typeof(elem->'email') = 'string'
            AND btrim(elem->>'email') <> ''
            AND EXISTS (
              SELECT 1
              FROM jsonb_array_elements(v_sub->'envelope'->'rcptTo') AS rcpt
              WHERE jsonb_typeof(rcpt) = 'object'
                AND jsonb_typeof(rcpt->'email') = 'string'
                AND lower(btrim(rcpt->>'email')) = lower(btrim(elem->>'email'))
            )
          ORDER BY lower(btrim(elem->>'email')), ord
        ) t;

        SELECT COALESCE(jsonb_agg(jsonb_set(c.elem, '{email}', to_jsonb(btrim(c.elem->>'email'))) ORDER BY c.ord), '[]'::JSONB)
        INTO v_cc_addrs
        FROM (
          SELECT DISTINCT ON (lower(btrim(elem->>'email'))) elem, ord
          FROM jsonb_array_elements(COALESCE(v_msg.cc_addrs, '[]'::JSONB)) WITH ORDINALITY AS a(elem, ord)
          WHERE jsonb_typeof(elem) = 'object'
            AND jsonb_typeof(elem->'email') = 'string'
            AND btrim(elem->>'email') <> ''
            AND EXISTS (
              SELECT 1
              FROM jsonb_array_elements(v_sub->'envelope'->'rcptTo') AS rcpt
              WHERE jsonb_typeof(rcpt) = 'object'
                AND jsonb_typeof(rcpt->'email') = 'string'
                AND lower(btrim(rcpt->>'email')) = lower(btrim(elem->>'email'))
            )
            AND NOT EXISTS (
              SELECT 1
              FROM jsonb_array_elements(v_to_addrs) AS t
              WHERE lower(btrim(t->>'email')) = lower(btrim(elem->>'email'))
            )
          ORDER BY lower(btrim(elem->>'email')), ord
        ) c;

        SELECT COALESCE(jsonb_agg(jsonb_set(b.elem, '{email}', to_jsonb(btrim(b.elem->>'email'))) ORDER BY b.ord), '[]'::JSONB)
        INTO v_bcc_addrs
        FROM (
          SELECT DISTINCT ON (lower(btrim(elem->>'email'))) elem, ord
          FROM jsonb_array_elements(v_sub->'envelope'->'rcptTo') WITH ORDINALITY AS a(elem, ord)
          WHERE jsonb_typeof(elem) = 'object'
            AND jsonb_typeof(elem->'email') = 'string'
            AND btrim(elem->>'email') <> ''
            AND NOT EXISTS (
              SELECT 1
              FROM jsonb_array_elements(v_to_addrs) AS t
              WHERE lower(btrim(t->>'email')) = lower(btrim(elem->>'email'))
            )
            AND NOT EXISTS (
              SELECT 1
              FROM jsonb_array_elements(v_cc_addrs) AS c
              WHERE lower(btrim(c->>'email')) = lower(btrim(elem->>'email'))
            )
          ORDER BY lower(btrim(elem->>'email')), ord
        ) b;
      END IF;
      v_webhook_rcpts := COALESCE(v_to_addrs,'[]'::jsonb)
        || COALESCE(v_cc_addrs,'[]'::jsonb) || COALESCE(v_bcc_addrs,'[]'::jsonb);
      v_webhook_from := COALESCE(v_sub->'envelope'->'mailFrom'->>'email',v_msg.from_addr);

      -- B2: parse the namespaced sendAt (future = scheduled send).
      v_send_at := NULL;
      IF v_sub ? 'sendAt' AND (v_sub->>'sendAt') IS NOT NULL THEN
        v_send_at := (v_sub->>'sendAt')::TIMESTAMPTZ;
      END IF;
      v_undo := (v_identity->>'mode'<>'owner' OR v_is_enc) AND COALESCE(v_send_at<=now(),true)
        AND COALESCE((v_sub->>'onSendUndoWindowSeconds')::int,0)>0;
      IF v_undo THEN
        v_send_at := now()+make_interval(secs=>(v_sub->>'onSendUndoWindowSeconds')::int);
      END IF;
      PERFORM set_config('app.webhook_origin','jmap_submission',true);
      PERFORM set_config('app.webhook_envelope_rcpts',v_webhook_rcpts::text,true);
      v_extended := v_identity->>'mode'<>'owner' OR v_is_enc OR COALESCE(v_send_at>now(),false);
      IF v_extended THEN
        v_sent_id := public.send(p_user_id,p_mailbox_id,v_msg.raw_ref,v_msg.message_id,v_msg.from_addr,
          v_to_addrs,v_cc_addrs,v_bcc_addrs,v_msg.subject,v_msg.in_reply_to,v_msg.references_hdr,
          v_clear_text,v_clear_html,v_msg.size_bytes,v_msg.has_attachments,v_send_at,v_is_enc,false,
          v_email_id,v_msg.received_at,v_identity->>'mode',jsonb_build_object('authority',v_identity,'undo',v_undo,
            'jmap_identity_id',v_identity_id,
            'prepared_wire',CASE WHEN v_processed_ref IS NOT NULL AND jsonb_typeof(v_prepared)='object'
              THEN encode(sha256(convert_to(v_processed_ref,'UTF8')),'hex') END));
        IF v_send_at>now() AND v_sent_id IS NOT NULL THEN
          v_created := v_created||jsonb_build_object(v_creation_id,jsonb_build_object(
            'id',v_email_id::text,'emailId',v_email_id::text,'undoStatus','pending','sendAt',v_send_at));
          CONTINUE;
        END IF;
      ELSE
        v_sent_id := send(
          p_user_id, p_mailbox_id, v_msg.raw_ref, v_msg.message_id, v_msg.from_addr,
          v_to_addrs, v_cc_addrs, v_bcc_addrs, v_msg.subject,
          v_msg.in_reply_to, v_msg.references_hdr, v_clear_text, v_clear_html,
          v_msg.size_bytes, v_msg.has_attachments,
          CASE WHEN (v_sub->>'onSendUndoWindowSeconds')::INT > 0
               THEN now() + make_interval(secs => (v_sub->>'onSendUndoWindowSeconds')::INT)
               ELSE NULL END,
          v_is_enc,
          -- The draft (v_email_id/v_msg.received_at) is the attachment-metadata
          -- source: send() threads this through to deliver() so a LOCAL recipient's
          -- copy also gets the draft's message_attachments rows, not just the Sent
          -- copy (copied separately below).
          p_source_message_id => v_email_id,
          p_source_received_at => v_msg.received_at
        );

        IF v_sent_id IS NOT NULL THEN
          FOR v_webhook_rcpt,v_webhook_ordinal IN
            SELECT value,ordinality FROM jsonb_array_elements(v_webhook_rcpts) WITH ORDINALITY
          LOOP
            PERFORM webhook_mail_committed_publish(
              v_sent_id,'mail.sent','jmap_submission',v_webhook_from,
              v_webhook_rcpt->>'email',v_webhook_ordinal::integer);
          END LOOP;
          PERFORM mail_work_record_first_response(p_mailbox_id,p_user_id,v_msg.thread_id,v_sent_id);
        END IF;

        -- Carry the draft's attachment metadata onto the Sent copy so the sender's
        -- reading pane shows + downloads the attachments (the wire bytes are already in
        -- the assembled raw_ref). The V075 trigger bumps the blob ref_count for the Sent
        -- copy; the draft's rows decrement it back when the draft is deleted below.
        IF v_sent_id IS NOT NULL AND v_msg.has_attachments THEN
          INSERT INTO message_attachments
            (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
          SELECT v_sent_id, ms.received_at, ma.blob_sha256, ma.content_type, ma.filename,
                 ma.content_id, ma.disposition, ma.size_bytes
          FROM message_attachments ma, messages ms
          WHERE ma.message_id = v_email_id AND ma.received_at = v_msg.received_at
            AND ms.id = v_sent_id AND ms.mailbox_id = p_mailbox_id
            AND ms.received_at = now();
        END IF;
      END IF;

      -- RFC 8621 §7 onSuccessUpdateEmail: when present, keep the draft and apply
      -- the requested patch (tag-on-send). When absent, delete the draft (legacy).
      -- T7: v_sent_id IS NULL when send() held the message for external-send approval
      -- (no Sent copy was created). Guard draft deletion and patch application on
      -- v_sent_id IS NOT NULL — the draft must survive to keep the raw_ref blob
      -- ref_count ≥ 1 for the approve-replay path. Use COALESCE so the JMAP `id`
      -- field is never null (held path returns the draft's own id).
      IF v_sub ? 'onSuccessUpdateEmail' AND jsonb_typeof(v_sub->'onSuccessUpdateEmail') = 'object' THEN
        -- Only apply the patch when the send actually completed (v_sent_id IS NOT NULL).
        -- Held sends skip the patch: the send hasn't happened yet.
        IF v_sent_id IS NOT NULL THEN
          DECLARE
            v_patch_key   TEXT;
            v_patch_val   JSONB;
            v_norm        JSONB := '{}'::JSONB;
          BEGIN
            -- The retained source is distinct from the newly submitted copy.
            -- Mark old drafts before a success patch can clear their $draft flag.
            IF v_msg.is_draft AND v_msg.submission_handed_off IS NULL THEN
              UPDATE public.messages m SET submission_handed_off = false
               WHERE m.mailbox_id = p_mailbox_id AND m.id = v_email_id
                 AND m.received_at = v_msg.received_at AND m.submission_handed_off IS NULL
                 AND NOT public.rule_replay_eligible(m.mailbox_id,m.id,m.received_at,
                     m.is_draft,m.scheduled_at,m.submission_handed_off,true);
            END IF;
            -- The patch map is keyed by an Email id or a "#creationId" back-ref.
            -- We re-key every patch onto the actual draft id (v_email_id) and
            -- delegate to jmap_email_set_update, which enforces p_mailbox_id (R1/R3).
            FOR v_patch_key, v_patch_val IN SELECT * FROM jsonb_each(v_sub->'onSuccessUpdateEmail')
            LOOP
              v_norm := v_norm || jsonb_build_object(v_email_id::TEXT, v_patch_val);
            END LOOP;
            PERFORM jmap_email_set_update(p_mailbox_id, v_norm);
          END;
        END IF;

        v_created := v_created || jsonb_build_object(v_creation_id, jsonb_build_object(
          'id', CASE WHEN v_private THEN v_email_id ELSE COALESCE(v_sent_id,v_email_id) END::text,
          'emailId', v_email_id::TEXT,
          -- T7: held for external-send approval → the client shows a "held" state and
          -- must NOT arm the undo-send timer (no scheduled/undo row exists — it is an
          -- approval_request). v_sent_id IS NULL exactly when send() held the message.
          'heldForApproval', (v_sent_id IS NULL)
        ));
      ELSE
        -- Legacy path: delete the draft on a normal (non-held) send. send() above
        -- already pushed the state change, so suppress the helper's bump (p_notify =>
        -- FALSE) to preserve the no-double-bump invariant, and record an exact
        -- 'destroyed' journal entry for the deleted draft on that same state seq
        -- so JMAP Email/changes & IMAP QRESYNC VANISHED observe the draft removal (#554).
        -- T7: skip deletion when held (v_sent_id IS NULL) — the draft must survive.
        IF v_sent_id IS NOT NULL AND v_private THEN
          PERFORM public.delete_draft_message(v_email_id,v_msg.received_at,p_mailbox_id,true);
        ELSIF v_sent_id IS NOT NULL THEN
          DECLARE
            v_draft_tag_id BIGINT;
            v_cur_state    BIGINT;
          BEGIN
            SELECT mt.tag_id INTO v_draft_tag_id
            FROM message_tags mt
            JOIN tags t ON t.id = mt.tag_id
            WHERE mt.message_id = v_email_id
              AND mt.received_at = v_msg.received_at
              AND t.mailbox_id = p_mailbox_id
              AND mt.is_primary = TRUE
            LIMIT 1;
            SELECT jmap_email_state INTO v_cur_state FROM mailboxes WHERE id = p_mailbox_id;
            IF v_cur_state IS NOT NULL THEN
              PERFORM set_config('app.imap_retire_modseq', (GREATEST(v_cur_state, 0) + 1)::TEXT, TRUE);
            END IF;
            PERFORM delete_draft_message(v_email_id, v_msg.received_at, p_mailbox_id, FALSE);
            PERFORM set_config('app.imap_retire_modseq', '', TRUE);
            IF v_cur_state IS NOT NULL THEN
              PERFORM append_email_change(
                p_mailbox_id, v_cur_state, v_email_id, 'destroyed',
                COALESCE(v_draft_tag_id, v_msg.folder_id), v_msg.imap_uid
              );
            END IF;
          END;
        END IF;

        v_created := v_created || jsonb_build_object(v_creation_id, jsonb_build_object(
          'id', CASE WHEN v_private THEN v_email_id ELSE COALESCE(v_sent_id,v_email_id) END::text,
          'emailId', v_email_id::TEXT,
          -- T7: held for external-send approval (see above) → client shows "held",
          -- must NOT arm undo-send. v_sent_id IS NULL exactly when send() held it.
          'heldForApproval', (v_sent_id IS NULL)
        ));
      END IF;

    EXCEPTION WHEN OTHERS THEN
      v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
        jsonb_build_object(
          -- BZ004 (daily sending quota, raised by send()) maps to the RFC 8621
          -- SetError type the client can branch on. Flattening it to
          -- invalidArguments destroyed the classification at this boundary and
          -- the UI showed "Please try again" for a quota that resets tomorrow.
          'type', CASE WHEN SQLSTATE='BZ004' THEN 'overQuota'
              WHEN SQLSTATE IN ('BZ002','BZ003') THEN 'forbidden'
              WHEN SQLSTATE='BZ301' THEN 'invalidProperties' ELSE 'invalidArguments' END,
          'description', SQLERRM));
    END;
  END LOOP;

  -- Each per-submission path (immediate send → notify_state_change inside send();
  -- scheduled send → notify_state_change above) has already advanced
  -- jmap_email_state through the single owner. Read the authoritative current
  -- value for the JMAP response instead of open-coding another bump (which would
  -- double-count and bypass the trigger/helper).
  SELECT jmap_email_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$ LANGUAGE plpgsql;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) TO setjoin_worker;

-- V024: resolve the worker's unqualified names and scheduled timestamps consistently.
ALTER FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) SET search_path = pg_catalog, public, pg_temp;
ALTER FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) SET timezone = 'UTC';

-- jmap_email_submission_get: NULL ids select all pending submissions.
-- An empty array selects none. Legacy and delegated actions lack personal IDs.
CREATE OR REPLACE FUNCTION jmap_email_submission_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[] DEFAULT NULL
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_list      JSONB;
  v_not_found JSONB;
  v_state     BIGINT;
  v_actor     text := NULLIF(current_setting('app.current_user_id',true),'');
BEGIN
  WITH account AS MATERIALIZED (
    SELECT mb.jmap_email_state AS state,
           CASE WHEN mb.user_id::text = v_actor
                  OR (v_actor IS NULL AND public.rls_caller_is_privileged())
                THEN mb.user_id END AS owner_id
    FROM public.mailboxes mb WHERE mb.id = p_mailbox_id
  ), pending AS MATERIALIZED (
    -- A message can have redundant actions. Select the earliest complete
    -- action before filtering. Never borrow an identity from a sibling UUID.
    SELECT DISTINCT ON (sa.payload->>'message_id')
           sa.payload->>'message_id' AS mid, sa.fire_at, sa.id AS action_id,
           sa.payload->>'undo' = 'true' AS undo,
           CASE WHEN a.owner_id > 0
             AND jsonb_typeof(sa.payload->'message_id') = 'number'
             AND jsonb_typeof(sa.payload->'received_at') = 'string'
             AND pg_input_is_valid(sa.payload->>'received_at','timestamptz')
             AND jsonb_typeof(sa.payload#>'{authority,authorized_from}') = 'string'
             AND sa.payload#>>'{authority,authorized_from}' <> ''
             AND sa.payload#>'{authority,authorized_from}' = sa.payload#>'{authority,envelope_from}'
             AND sa.payload @> jsonb_build_object(
               'version',17,'actor_user_id',a.owner_id,'submission_mailbox_id',p_mailbox_id,
               'authority',jsonb_build_object('mode','owner','actor_user_id',a.owner_id,
                                               'submission_mailbox_id',p_mailbox_id))
             AND jsonb_typeof(sa.payload->'jmap_identity_id') = 'string'
             AND ((sa.payload->>'jmap_identity_id' = 'i' || a.owner_id::text
                   AND sa.payload#>'{authority,personal_mailbox_id}' = to_jsonb(p_mailbox_id))
                  OR (sa.payload->>'jmap_identity_id' ~ '^a[1-9][0-9]{0,18}$'
                      AND pg_input_is_valid(substr(sa.payload->>'jmap_identity_id',2),'bigint')))
             THEN sa.payload->>'jmap_identity_id' END AS identity_id
    FROM public.scheduled_actions sa CROSS JOIN account a
    WHERE sa.mailbox_id = p_mailbox_id AND sa.action_kind = 'send'
      AND sa.status IN ('pending','enqueued')
      AND (p_ids IS NULL OR (sa.payload->>'message_id')::bigint = ANY(p_ids))
    ORDER BY sa.payload->>'message_id', sa.fire_at, sa.id
  ), requested AS (
    SELECT r.mid, min(r.ord) AS ord
    FROM unnest(p_ids) WITH ORDINALITY AS r(mid,ord)
    GROUP BY r.mid
  )
  SELECT (SELECT state FROM account),
         COALESCE((SELECT jsonb_agg(
           jsonb_build_object('id',p.mid,'emailId',p.mid,'undoStatus','pending',
                              'sendAt',p.fire_at,'undoSendBefore',CASE WHEN p.undo THEN p.fire_at END)
           || CASE WHEN p.identity_id IS NULL THEN '{}'::jsonb
                   ELSE jsonb_build_object('identityId',p.identity_id) END
           ORDER BY p.fire_at,p.action_id) FROM pending p), '[]'::jsonb),
         COALESCE((SELECT jsonb_agg(r.mid::text ORDER BY r.ord)
                   FROM requested r
                   WHERE NOT EXISTS (SELECT 1 FROM pending p WHERE p.mid::bigint = r.mid)),
                  '[]'::jsonb)
    INTO v_state,v_list,v_not_found;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', COALESCE(v_state, 0)::TEXT,
    'list', v_list,
    'notFound', v_not_found
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.jmap_email_submission_get(bigint,bigint[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_email_submission_get(bigint,bigint[]) TO setjoin_app, setjoin_worker;

-- jmap_email_submission_query: return ids of pending/deferred submissions.
-- Ordered by sendAt ascending. Filters strictly by p_mailbox_id (R1) and honors
-- RFC 8621 §7.3 FilterCondition fields (before, after, undoStatus, emailIds,
-- threadIds, identityIds). Total counts all matching submissions before pagination.
CREATE OR REPLACE FUNCTION jmap_email_submission_query(
  p_mailbox_id BIGINT,
  p_filter     JSONB DEFAULT NULL,
  p_position   INT   DEFAULT 0,
  p_limit      INT   DEFAULT 50
) RETURNS JSONB AS $$
DECLARE
  v_ids    JSONB;
  v_total  BIGINT;
  v_state  BIGINT;
  v_filter JSONB := CASE WHEN p_filter IS NOT NULL AND jsonb_typeof(p_filter) = 'object'
                         THEN p_filter ELSE '{}'::JSONB END;
  v_before TIMESTAMPTZ;
  v_after  TIMESTAMPTZ;
  v_undo   TEXT;
  v_actor  text := NULLIF(current_setting('app.current_user_id',true),'');
  v_identity_ids jsonb;
BEGIN
  IF v_filter ? 'before' AND NULLIF(v_filter->>'before', '') IS NOT NULL THEN
    v_before := (v_filter->>'before')::TIMESTAMPTZ;
  END IF;
  IF v_filter ? 'after' AND NULLIF(v_filter->>'after', '') IS NOT NULL THEN
    v_after := (v_filter->>'after')::TIMESTAMPTZ;
  END IF;
  IF v_filter ? 'undoStatus' AND (v_filter->>'undoStatus') IS NOT NULL THEN
    v_undo := v_filter->>'undoStatus';
  END IF;

  IF v_filter ? 'identityIds' THEN
    v_identity_ids := v_filter->'identityIds';
    IF jsonb_typeof(v_identity_ids) <> 'array' THEN
      v_identity_ids := '[]'::jsonb;
    ELSIF EXISTS (SELECT 1 FROM jsonb_array_elements(v_identity_ids) e
                  WHERE jsonb_typeof(e) <> 'string') THEN
      v_identity_ids := '[]'::jsonb;
    END IF;
  END IF;

  -- Count and page the same scoped, filtered snapshot, including empty pages.
  WITH account AS MATERIALIZED (
    SELECT mb.jmap_email_state AS state,
           CASE WHEN mb.user_id::text = v_actor
                  OR (v_actor IS NULL AND public.rls_caller_is_privileged())
                THEN mb.user_id END AS owner_id
    FROM public.mailboxes mb WHERE mb.id = p_mailbox_id
  ), pending AS (
    -- A message can have redundant actions. Select the earliest complete
    -- action before filtering. Never borrow an identity from a sibling UUID.
    SELECT DISTINCT ON (sa.payload->>'message_id')
           sa.payload->>'message_id' AS mid, sa.fire_at, sa.id AS action_id,
           sa.payload->>'received_at' AS received_at,
           CASE WHEN a.owner_id > 0
             AND jsonb_typeof(sa.payload->'message_id') = 'number'
             AND jsonb_typeof(sa.payload->'received_at') = 'string'
             AND pg_input_is_valid(sa.payload->>'received_at','timestamptz')
             AND jsonb_typeof(sa.payload#>'{authority,authorized_from}') = 'string'
             AND sa.payload#>>'{authority,authorized_from}' <> ''
             AND sa.payload#>'{authority,authorized_from}' = sa.payload#>'{authority,envelope_from}'
             AND sa.payload @> jsonb_build_object(
               'version',17,'actor_user_id',a.owner_id,'submission_mailbox_id',p_mailbox_id,
               'authority',jsonb_build_object('mode','owner','actor_user_id',a.owner_id,
                                               'submission_mailbox_id',p_mailbox_id))
             AND jsonb_typeof(sa.payload->'jmap_identity_id') = 'string'
             AND ((sa.payload->>'jmap_identity_id' = 'i' || a.owner_id::text
                   AND sa.payload#>'{authority,personal_mailbox_id}' = to_jsonb(p_mailbox_id))
                  OR (sa.payload->>'jmap_identity_id' ~ '^a[1-9][0-9]{0,18}$'
                      AND pg_input_is_valid(substr(sa.payload->>'jmap_identity_id',2),'bigint')))
             THEN sa.payload->>'jmap_identity_id' END AS identity_id
    FROM public.scheduled_actions sa CROSS JOIN account a
    WHERE sa.mailbox_id = p_mailbox_id AND sa.action_kind = 'send'
      AND sa.status IN ('pending','enqueued')
    ORDER BY sa.payload->>'message_id', sa.fire_at, sa.id
  ), matched AS MATERIALIZED (
    SELECT p.mid,p.fire_at,p.action_id FROM pending p
    WHERE (v_before IS NULL OR p.fire_at < v_before)
      AND (v_after IS NULL OR p.fire_at >= v_after)
      AND (v_undo IS NULL OR v_undo = 'pending')
      AND (v_identity_ids IS NULL OR p.identity_id IN (
        SELECT jsonb_array_elements_text(v_identity_ids)
      ))
      AND (
        NOT (v_filter ? 'emailIds')
        OR jsonb_typeof(v_filter->'emailIds') <> 'array'
        OR p.mid IN (SELECT jsonb_array_elements_text(v_filter->'emailIds'))
      )
      AND (
        NOT (v_filter ? 'threadIds')
        OR jsonb_typeof(v_filter->'threadIds') <> 'array'
        OR EXISTS (
          SELECT 1 FROM public.messages m
          WHERE m.mailbox_id = p_mailbox_id AND m.id = p.mid::bigint
            AND (p.received_at IS NULL OR m.received_at =
                 CASE WHEN pg_input_is_valid(p.received_at,'timestamptz')
                      THEN p.received_at::timestamptz END)
            AND m.thread_id IN (SELECT jsonb_array_elements_text(v_filter->'threadIds'))
        )
      )
  ), page AS (
    SELECT mid, fire_at, action_id FROM matched
    ORDER BY fire_at, action_id
    OFFSET GREATEST(p_position, 0)
    LIMIT LEAST(GREATEST(p_limit, 1), 256)
  )
  SELECT (SELECT state FROM account), (SELECT count(*) FROM matched),
         COALESCE(jsonb_agg(mid ORDER BY fire_at, action_id), '[]'::jsonb)
    INTO v_state,v_total,v_ids FROM page;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'queryState', COALESCE(v_state, 0)::TEXT,
    'canCalculateChanges', FALSE,
    'position', GREATEST(p_position, 0),
    'total', v_total,
    'ids', v_ids
  );
END;
$$ LANGUAGE plpgsql;

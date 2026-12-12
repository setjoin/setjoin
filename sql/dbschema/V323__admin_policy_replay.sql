-- #769. Read-only previews of admin policy drafts and shared mail protection.
BEGIN;
SET LOCAL search_path = public, pg_catalog;

ALTER TABLE public.messages ADD COLUMN IF NOT EXISTS submission_handed_off boolean;
COMMENT ON COLUMN public.messages.submission_handed_off IS
    'Server-owned submission outcome. True after first handoff, false while unsent, NULL for ordinary or legacy mail.';

-- Resolve old sends by their local key. Bound malformed action payloads
-- to the largest textual bigint before indexing.
CREATE INDEX IF NOT EXISTS scheduled_actions_rule_sent_idx
    ON public.scheduled_actions (mailbox_id, (payload->>'message_id'))
    WHERE action_kind = 'send' AND status = 'done' AND length(payload->>'message_id') <= 19;
CREATE INDEX IF NOT EXISTS outbound_queue_rule_message_idx
    ON public.outbound_queue (mailbox_id, message_pk) WHERE message_pk IS NOT NULL;

-- Source: sql/reducers/jmap_email.sql (jmap_email_set_create)
CREATE OR REPLACE FUNCTION jmap_email_set_create(
  p_mailbox_id BIGINT,
  p_creates    JSONB
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_created      JSONB := '{}'::JSONB;
  v_notCreated   JSONB := '{}'::JSONB;
  v_old_state    BIGINT;
  v_new_state    BIGINT;
  v_created_ids  BIGINT[] := '{}'::BIGINT[];
  v_created_tags BIGINT[] := '{}'::BIGINT[];
  v_idx          INT;
  v_creation_id  TEXT;
  v_obj          JSONB;
  v_from         JSONB;
  v_to           JSONB;
  v_subject      TEXT;
  v_body_values  JSONB;
  v_text_body    TEXT;
  v_html_body    TEXT;
  v_mailbox_ids  JSONB;
  v_first_tag_id BIGINT;
  v_tag_id       BIGINT;
  v_message_id   TEXT;
  v_raw_msg      TEXT;
  v_size_bytes   BIGINT;
  v_msg_id       BIGINT;
  v_attachments  JSONB;
  v_attach_bytes BIGINT;
  v_att          JSONB;
  v_now          TIMESTAMPTZ := now();
  v_from_addr    TEXT;
  v_from_name    TEXT;
  v_to_addrs     JSONB := '[]'::JSONB;
  v_cc_addrs     JSONB := '[]'::JSONB;
  v_bcc_addrs    JSONB := '[]'::JSONB;
  v_reply_to     TEXT;
  v_priority     INT := 0;
  v_sensitivity  TEXT;
  v_read_rr      BOOL := FALSE;
  v_deliver_rr   BOOL := FALSE;
  v_scheduled_at TIMESTAMPTZ;
  v_vote_options JSONB;
  v_vote_response TEXT;
  v_reply_to_arr JSONB;
  v_parent       RECORD;
BEGIN
  SELECT jmap_email_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  v_new_state := v_old_state;

  FOR v_creation_id, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    BEGIN
      -- Parse envelope
      v_from := COALESCE(v_obj->'from', '[]'::JSONB);
      v_to := COALESCE(v_obj->'to', '[]'::JSONB);
      v_subject := v_obj->>'subject';
      v_body_values := v_obj->'bodyValues';
      v_mailbox_ids := v_obj->'mailboxIds';
      v_reply_to_arr := COALESCE(v_obj->'replyTo', '[]'::JSONB);
      v_priority := COALESCE((v_obj->>'priority')::INT, 0);
      v_sensitivity := v_obj->>'sensitivity';
      v_read_rr := COALESCE((v_obj->>'readReceiptRequested')::BOOL, FALSE);
      v_deliver_rr := COALESCE((v_obj->>'deliveryReceiptRequested')::BOOL, FALSE);
      v_scheduled_at := (v_obj->>'scheduledAt')::TIMESTAMPTZ;
      v_vote_options := v_obj->'voteOptions';
      v_vote_response := v_obj->>'voteResponse';

      IF v_mailbox_ids IS NULL OR jsonb_typeof(v_mailbox_ids) != 'object' THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidArguments', 'description', 'mailboxIds required'));
        CONTINUE;
      END IF;

      -- Extract text body
      IF v_body_values ? 'text' THEN
        v_text_body := v_body_values->'text'->>'value';
      END IF;
      IF v_body_values ? 'html' THEN
        v_html_body := v_body_values->'html'->>'value';
      END IF;

      -- Build from
      IF jsonb_array_length(v_from) > 0 THEN
        v_from_addr := v_from->0->>'email';
        v_from_name := v_from->0->>'name';
      END IF;
      IF v_from_addr IS NULL THEN
        SELECT u.email INTO v_from_addr
        FROM users u
        JOIN mailboxes mb ON mb.user_id = u.id
        WHERE mb.id = p_mailbox_id
        LIMIT 1;
      END IF;

      -- Build to/cc/bcc/reply-to
      IF jsonb_array_length(v_to) > 0 THEN
        v_to_addrs := v_to;
      END IF;
      v_cc_addrs := COALESCE(v_obj->'cc', '[]'::JSONB);
      v_bcc_addrs := COALESCE(v_obj->'bcc', '[]'::JSONB);
      IF jsonb_array_length(v_reply_to_arr) > 0 THEN
        v_reply_to := v_reply_to_arr->0->>'email';
      END IF;

      -- Resolve first mailboxId to tag ID for folder_id
      SELECT key::BIGINT INTO v_first_tag_id
      FROM jsonb_each(v_mailbox_ids)
      WHERE key::BIGINT IN (SELECT id FROM tags WHERE mailbox_id = p_mailbox_id)
      LIMIT 1;

      IF v_first_tag_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidArguments', 'description', 'mailboxIds empty'));
        CONTINUE;
      END IF;

      SELECT * INTO v_parent FROM public.resolve_reply_parent(p_mailbox_id, v_obj->'inReplyTo');

      -- Generate Message-ID
      v_message_id := '<' || gen_random_uuid()::TEXT || '@mailserver>';

      -- Build RFC 5322 raw message with all headers
      v_raw_msg := 'Message-ID: ' || v_message_id || E'\r\n';
      -- email_header_value() strips CR/LF from every user-controlled value below → no
      -- RFC 5322 header injection (a bare CR/LF would otherwise inject arbitrary headers
      -- or split the message; the vote-response path can carry attacker CRLF from a
      -- received vote header).
      IF v_from_name IS NOT NULL AND v_from_name != '' THEN
        v_raw_msg := v_raw_msg || 'From: ' || email_header_value(v_from_name) || ' <' || email_header_value(v_from_addr) || '>' || E'\r\n';
      ELSE
        v_raw_msg := v_raw_msg || 'From: ' || email_header_value(v_from_addr) || E'\r\n';
      END IF;

      IF v_parent.message_id IS NOT NULL THEN
        v_raw_msg := v_raw_msg || 'In-Reply-To: ' || email_header_value(v_parent.message_id) || E'\r\n';
      END IF;

      -- To header
      v_raw_msg := v_raw_msg || 'To: ' || email_header_value(COALESCE((
        SELECT string_agg(
          COALESCE((r->>'name')::text, (r->>'email')::text) || ' <' || (r->>'email')::text || '>',
          ', '
        )
        FROM jsonb_array_elements(v_to_addrs) AS r
      ), '')) || E'\r\n';

      -- Cc header
      IF jsonb_array_length(v_cc_addrs) > 0 THEN
        v_raw_msg := v_raw_msg || 'Cc: ' || email_header_value(COALESCE((
          SELECT string_agg(
            COALESCE((r->>'name')::text, (r->>'email')::text) || ' <' || (r->>'email')::text || '>',
            ', '
          )
          FROM jsonb_array_elements(v_cc_addrs) AS r
        ), '')) || E'\r\n';
      END IF;

      -- Reply-To header
      IF v_reply_to IS NOT NULL AND v_reply_to != '' THEN
        v_raw_msg := v_raw_msg || 'Reply-To: ' || email_header_value(v_reply_to) || E'\r\n';
      END IF;

      -- Priority header
      IF v_priority = 1 THEN
        v_raw_msg := v_raw_msg || 'X-Priority: 1 (High)' || E'\r\n';
        v_raw_msg := v_raw_msg || 'Importance: high' || E'\r\n';
      ELSIF v_priority = -1 THEN
        v_raw_msg := v_raw_msg || 'X-Priority: 5 (Low)' || E'\r\n';
        v_raw_msg := v_raw_msg || 'Importance: low' || E'\r\n';
      END IF;

      -- Sensitivity header
      IF v_sensitivity IS NOT NULL THEN
        v_raw_msg := v_raw_msg || 'Sensitivity: ' || email_header_value(v_sensitivity) || E'\r\n';
      END IF;

      -- Read receipt header
      IF v_read_rr THEN
        v_raw_msg := v_raw_msg || 'Disposition-Notification-To: ' || v_from_addr || E'\r\n';
      END IF;

      -- Voting buttons header
      IF v_vote_options IS NOT NULL AND jsonb_array_length(v_vote_options) > 0 THEN
        v_raw_msg := v_raw_msg || 'X-Mailserver-Voting: ' ||
          email_header_value(array_to_string(ARRAY(SELECT jsonb_array_elements_text(v_vote_options)), ';')) || E'\r\n';
      END IF;

      -- Vote response header
      IF v_vote_response IS NOT NULL AND v_vote_response != '' THEN
        v_raw_msg := v_raw_msg || 'X-Mailserver-Vote-Response: ' || email_header_value(v_vote_response) || E'\r\n';
      END IF;

      v_raw_msg := v_raw_msg || 'Subject: ' || email_header_value(v_subject) || E'\r\n';
      v_raw_msg := v_raw_msg || 'Date: ' || to_char(v_now, 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n';

      IF v_html_body IS NOT NULL AND v_html_body != '' THEN
        v_raw_msg := v_raw_msg || 'Content-Type: multipart/alternative; boundary="boundary_' || v_creation_id || '"' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || '--boundary_' || v_creation_id || E'\r\n';
        v_raw_msg := v_raw_msg || 'Content-Type: text/plain; charset=utf-8' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || COALESCE(v_text_body, '') || E'\r\n';
        v_raw_msg := v_raw_msg || '--boundary_' || v_creation_id || E'\r\n';
        v_raw_msg := v_raw_msg || 'Content-Type: text/html; charset=utf-8' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || v_html_body || E'\r\n';
        v_raw_msg := v_raw_msg || '--boundary_' || v_creation_id || '--' || E'\r\n';
      ELSE
        v_raw_msg := v_raw_msg || 'Content-Type: text/plain; charset=utf-8' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || COALESCE(v_text_body, '');
      END IF;

      -- Outbound attachments: the blob bytes are NOT in v_raw_msg (the wire MIME with
      -- the bytes is assembled in Go at submission — only Go can read MinIO). The
      -- message still accounts for the attachment bytes for quota + has_attachments.
      --
      -- er5-s12 (occ_913c9852b75a06f007751b04, resource-exhaustion
      -- .attachment-size-trust): blobId IS the sha256 of an ALREADY-UPLOADED
      -- blob (message_attachments.blob_sha256 FKs blobs.sha256), so the
      -- authoritative size is blobs.size_bytes — the client-declared "size"
      -- is untrusted request input. Summing the declaration let a create
      -- understate the 25MiB message cap and the mailbox quota (declare 0 or
      -- a negative size on an oversized blob) and defer the real bytes to the
      -- submission assembler. Every attachment must declare EXACTLY its
      -- blob's real size, and the accounting below sums blobs.size_bytes,
      -- never the declaration. A garbled (non-numeric) declaration raises
      -- inside the predicate and lands in the per-creation invalidArguments
      -- handler below, same as before; a blobId with no uploaded blob row is
      -- refused here with a clear SetError instead of the opaque FK failure
      -- at the message_attachments INSERT.
      v_attachments  := COALESCE(v_obj->'attachments', '[]'::JSONB);
      v_attach_bytes := COALESCE(
        (SELECT SUM(b.size_bytes) FROM jsonb_array_elements(v_attachments) a
           JOIN blobs b ON b.sha256 = a->>'blobId'), 0);
      v_size_bytes := octet_length(v_raw_msg) + v_attach_bytes;

      -- Per-message caps (trust boundary — enforce at the source, not at send).
      IF jsonb_array_length(v_attachments) > 100 THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'tooManyAttachments', 'description', 'at most 100 attachments per message'));
        CONTINUE;
      END IF;
      -- er5-s12 (cont.): the size-trust refusal keeps the pre-existing
      -- refusal precedence (count cap first, then size-trust, then the total
      -- size cap): every attachment must reference an uploaded blob and
      -- declare its EXACT size — the declaration itself is never summed or
      -- persisted (see above).
      IF EXISTS (
        SELECT 1 FROM jsonb_array_elements(v_attachments) a
          LEFT JOIN blobs b ON b.sha256 = a->>'blobId'
         WHERE b.sha256 IS NULL
            OR COALESCE((a->>'size')::BIGINT, -1) IS DISTINCT FROM b.size_bytes
      ) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidAttachments', 'description',
            'every attachment must reference an uploaded blob and declare its exact size'));
        CONTINUE;
      END IF;
      IF v_size_bytes > 26214400 THEN  -- 25 MiB/message (Gmail parity)
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'tooLarge', 'description', 'message exceeds the 25 MB size limit'));
        CONTINUE;
      END IF;

      -- Quota enforcement — reject if over limit
      IF NOT check_quota(p_mailbox_id, v_size_bytes) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'overQuota', 'description', 'mailbox is over quota'));
        CONTINUE;
      END IF;

      -- Insert message with all new fields
      INSERT INTO messages (
        mailbox_id, folder_id,
        message_id, subject, from_addr, from_name,
        to_addrs, cc_addrs, bcc_addrs, reply_to,
        in_reply_to, reply_parent_id, reply_parent_received_at,
        body_text, body_html,
        size_bytes, has_attachments,
        thread_id, raw_ref, sent_at,
        is_read, is_draft, submission_handed_off, imap_uid,
        priority, sensitivity, read_receipt_requested, delivery_receipt_requested,
        vote_options, scheduled_at,
        held, received_at
      ) VALUES (
        p_mailbox_id, v_first_tag_id,
        v_message_id, v_subject, v_from_addr, v_from_name,
        v_to_addrs, v_cc_addrs, v_bcc_addrs, v_reply_to,
        v_parent.message_id, v_parent.id, v_parent.received_at,
        v_text_body, v_html_body,
        v_size_bytes, (jsonb_array_length(v_attachments) > 0),
        COALESCE(v_parent.thread_id,
          compute_thread_id(v_message_id, v_obj->>'inReplyTo', v_obj->>'references', p_mailbox_id)),
        v_raw_msg, COALESCE(v_scheduled_at, v_now),
        FALSE, TRUE, FALSE, next_imap_uid_for_tag(v_first_tag_id),
        v_priority, v_sensitivity, v_read_rr, v_deliver_rr,
        v_vote_options, v_scheduled_at,
        FALSE, v_now
      ) RETURNING id INTO v_msg_id;

      -- Persist attachment metadata (one row per blobId). The AFTER INSERT trigger
      -- (V075) bumps blobs.ref_count; the Go submission assembler reads these rows to
      -- stream the bytes from S3 into the wire MIME. blobId IS the sha256 (no translate).
      FOR v_att IN SELECT * FROM jsonb_array_elements(v_attachments)
      LOOP
        INSERT INTO message_attachments
          (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
        VALUES (
          v_msg_id, v_now,
          v_att->>'blobId',
          COALESCE(v_att->>'type', 'application/octet-stream'),
          v_att->>'name',
          v_att->>'cid',
          COALESCE(v_att->>'disposition', 'attachment'),
          -- er5-s12: persist the blob's authoritative size (equality with the
          -- declaration is already enforced above; the blob is the authority).
          COALESCE((SELECT b.size_bytes FROM blobs b WHERE b.sha256 = v_att->>'blobId'), 0)
        );
      END LOOP;

      -- Add tags
      FOR v_tag_id IN
        SELECT key::BIGINT FROM jsonb_each(v_mailbox_ids)
        WHERE key::BIGINT IN (SELECT id FROM tags WHERE mailbox_id = p_mailbox_id)
      LOOP
        -- Verify tag belongs to p_mailbox_id's mailbox (R3: ownership check)
        PERFORM 1 FROM tags
        WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'Tag not found'
            USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden","tag_id":"' || v_tag_id || '"}';
        END IF;

        INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (v_msg_id, v_now, v_tag_id, 'user', v_tag_id = v_first_tag_id);
      END LOOP;

      v_created_ids  := array_append(v_created_ids,  v_msg_id);
      v_created_tags := array_append(v_created_tags, v_first_tag_id);
      v_created := v_created || jsonb_build_object(v_creation_id,
        jsonb_build_object('id', v_msg_id::TEXT));

    EXCEPTION WHEN OTHERS THEN
      IF SQLSTATE = 'BZ002' THEN
        RAISE;  -- Re-raise security violations (tag ownership)
      END IF;
      v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
        jsonb_build_object('type', 'invalidArguments', 'description', SQLERRM));
    END;
  END LOOP;

  -- Batch-collapse (#554): ONE bump + N precise 'created' journal rows + ONE push (no resync sentinel).
  IF array_length(v_created_ids, 1) IS NOT NULL THEN
    v_new_state := bump_email_state(p_mailbox_id);
    FOR v_idx IN 1..array_length(v_created_ids, 1) LOOP
      PERFORM append_email_change(
        p_mailbox_id, v_new_state, v_created_ids[v_idx], 'created', v_created_tags[v_idx]
      );
    END LOOP;
    PERFORM app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/jmap_email_submission.sql (jmap_email_submission_set)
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
BEGIN
  -- Canonical lock order: users -> mailboxes -> messages.
  IF p_user_id IS NOT NULL THEN
    PERFORM 1 FROM users WHERE id = p_user_id FOR KEY SHARE;
  END IF;

  -- Authoritative baseline for the JMAP oldState (captured before any per-submission
  -- path advances jmap_email_state). newState is read — not re-bumped — at the end.
  -- FOR UPDATE (not FOR KEY SHARE) because send() locks mailboxes FOR UPDATE;
  -- acquiring FOR KEY SHARE here and upgrading inside send() would deadlock (40P01).
  SELECT jmap_email_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  FOR v_creation_id, v_sub IN SELECT * FROM jsonb_each(p_submissions)
  LOOP
    BEGIN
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

      -- Shared-draft collaboration is opt-in per submission. Once a client
      -- supplies any lease field it must supply the complete tuple; the
      -- authorization reducer locks and terminalizes the session in this same
      -- send transaction, so a failed send rolls the terminal state back.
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

      -- Phase 3: if the Go handler PROCESSED this submission (signed and/or
      -- encrypted), swap the draft's raw_ref to the processed blob in-txn so BOTH
      -- the immediate send() (via the v_msg snapshot, updated below) and the
      -- scheduled path (message_schedule re-reads the row) carry the final wire
      -- artifact.
      -- INVARIANT: raw_ref is the processed WIRE artifact. For a SIGNED-only blob
      -- body_text/body_html/body_tsv stay the cleartext display/search cache; the
      -- ENCRYPTED-at-rest body-null surgery lives in send()/deliver() (3.3),
      -- driven by p_is_encrypted. NULL/omitted p_processed_raw_ref => unchanged.
      v_processed_ref := p_processed_raw_ref ->> v_creation_id;
      IF v_processed_ref IS NOT NULL AND v_processed_ref IS DISTINCT FROM v_msg.raw_ref THEN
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

      -- SP1: did the Go handler ENCRYPT this submission? Drives encrypted-at-rest:
      -- send()/deliver() null the stored body columns when TRUE. NULL/omitted => FALSE.
      v_is_enc := COALESCE((p_is_encrypted ->> v_creation_id)::BOOLEAN, FALSE);

      -- Cleartext snapshot for the immediate path's in-txn DLP: send() scans
      -- p_body_text/p_body_html (step 5a) but stores NULL when p_is_encrypted, so
      -- we MUST keep feeding it the cleartext (the "scan cleartext, store ciphertext"
      -- contract). v_msg already holds the cleartext draft bodies; capture them so
      -- nulling the stored draft row below doesn't also blank what send() scans.
      v_clear_text := v_msg.body_text;
      v_clear_html := v_msg.body_html;

      -- Encrypted-at-rest for the STORED draft row. The SCHEDULED path moves THIS
      -- row to Sent in place at fire time (scheduled_action_send: tag move, no
      -- re-store), so nulling its bodies now is what makes the scheduled Sent copy
      -- encrypted-at-rest; the immediate path also keeps this row when
      -- onSuccessUpdateEmail is present, so null it for that case too. The
      -- ciphertext is already in raw_ref (swapped above). Guarded so a signed-only
      -- submission leaves the cleartext draft cache untouched (Phase D invariant).
      -- R3: ownership in the same WHERE.
      -- SP1: also stamp the at-rest discriminator. The SCHEDULED path moves THIS
      -- row to Sent in place (scheduled_action_send: tag move, no re-store), so
      -- this UPDATE is the only place the scheduled Sent copy gets marked
      -- encrypted; without crypto_type the body is nulled but decrypt-on-read
      -- (cryptoType=='smime-encrypted') never fires → the sender's scheduled Sent
      -- copy renders blank. Same flag (v_is_enc) that nulls the body.
      IF v_is_enc THEN
        UPDATE messages SET body_text = NULL, body_html = NULL, crypto_type = 'smime-encrypted'
          WHERE id = v_email_id AND mailbox_id = p_mailbox_id AND received_at = v_msg.received_at;
      END IF;

      -- Recipients: explicit envelope wins, else message headers.
      IF v_sub ? 'envelope' THEN
        v_to_addrs := v_sub->'envelope'->'rcptTo';
        v_cc_addrs := '[]'::JSONB;
        v_bcc_addrs := '[]'::JSONB;
      ELSE
        v_to_addrs := v_msg.to_addrs;
        v_cc_addrs := v_msg.cc_addrs;
        v_bcc_addrs := v_msg.bcc_addrs;
      END IF;
      v_webhook_rcpts := COALESCE(v_to_addrs,'[]'::jsonb)
        || COALESCE(v_cc_addrs,'[]'::jsonb) || COALESCE(v_bcc_addrs,'[]'::jsonb);
      v_webhook_from := COALESCE(v_sub->'envelope'->'mailFrom'->>'email',v_msg.from_addr);

      -- B2: parse the namespaced sendAt (future = scheduled send).
      v_send_at := NULL;
      IF v_sub ? 'sendAt' AND (v_sub->>'sendAt') IS NOT NULL THEN
        v_send_at := (v_sub->>'sendAt')::TIMESTAMPTZ;
      END IF;

      -- S/MIME signing (Phase D) is handled entirely in the EmailSubmission/set Go
      -- handler BEFORE this reducer runs: it signs at submission, swaps the draft's
      -- raw_ref via p_processed_raw_ref (above), strips signSMIME, and surfaces a
      -- missing/unusable cert as a per-creation notCreated. No worker-side sign
      -- intent is threaded from here anymore (Phase D3 removed it).

      IF v_send_at IS NOT NULL AND v_send_at > now() THEN
        -- Scheduled send: keep the draft, tag it Scheduled, and enqueue a `send`
        -- scheduled_action (A6) via message_schedule(); the deferred-action
        -- dispatcher fires it when sendAt passes. message_schedule() does not bump
        -- state itself; the Scheduled tag move is a visibility change, so push it
        -- through the single owner here. The raw_ref already carries the signed
        -- wire artifact (swapped above), so no extra payload is threaded.
        PERFORM message_schedule(p_mailbox_id, v_email_id, v_send_at, NULL,
          jsonb_build_object(
            'actor_user_id',p_user_id,
            'webhook_envelope_from',v_webhook_from,
            'webhook_envelope_rcpts',v_webhook_rcpts));
        -- ponytail: scheduled-draft tag move is 'updated' (same message, re-tagged Scheduled)
        PERFORM notify_state_change(p_mailbox_id, NULL, v_email_id, 'updated');
        v_created := v_created || jsonb_build_object(v_creation_id, jsonb_build_object(
          'id', v_email_id::TEXT,
          'emailId', v_email_id::TEXT,
          'undoStatus', 'pending',
          'sendAt', v_send_at
        ));
        CONTINUE;  -- do not delete the draft; do not send now
      END IF;

      -- Immediate send (optionally with an undo-send window). send() handles
      -- the Sent copy + outbound queue; p_send_at NULL = send now.
      -- Pass the CLEARTEXT bodies (v_clear_*) so send()'s in-txn DLP scans real
      -- content; send() stores NULL bodies itself when p_is_encrypted=TRUE.
      PERFORM set_config('app.webhook_origin','jmap_submission',true);
      PERFORM set_config('app.webhook_envelope_rcpts',v_webhook_rcpts::text,true);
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
          AND ms.id = v_sent_id;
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
          'id', COALESCE(v_sent_id, v_email_id)::TEXT,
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
        IF v_sent_id IS NOT NULL THEN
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
          'id', COALESCE(v_sent_id, v_email_id)::TEXT,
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
          'type', CASE WHEN SQLSTATE = 'BZ004' THEN 'overQuota' ELSE 'invalidArguments' END,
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

-- Source: sql/reducers/message_lifecycle.sql
-- message_lifecycle.sql: scheduled-send / undo-send lifecycle.
--
-- A6 (Scheduled Actions): the unified process_message_timers() cron handler is
-- GONE — firing is now the deferred-action dispatcher (dispatch_scheduled_actions)
-- + the `send` handler. message_schedule enqueues a `send` scheduled_action (the
-- "second fact") and still applies the Scheduled tag (the "first fact", §6
-- two-facts decoupling), WITHOUT touching the dropped tags.timer_type side-channel.
-- message_cancel cancels the pending action and restores Drafts.

-- message_schedule: schedule a message for later delivery or an undo-send window.
-- p_mailbox_id: the mailbox ID (ownership validated)
-- p_message_id: the message to schedule
-- p_send_at: when to send (future scheduled send)
-- p_undo_window_s: seconds to wait before sending (undo-send window)
-- p_extra_payload: optional JSONB merged into the scheduled_action payload
CREATE OR REPLACE FUNCTION message_schedule(
    p_mailbox_id    BIGINT,
    p_message_id    BIGINT,
    p_send_at       TIMESTAMPTZ DEFAULT NULL,
    p_undo_window_s INT DEFAULT NULL,
    p_extra_payload JSONB DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
    v_msg            RECORD;
    v_scheduled_tag  BIGINT;
    v_drafts_tag     BIGINT;
    v_received_at    TIMESTAMPTZ;
    v_effective_send TIMESTAMPTZ;
    v_is_undo        BOOLEAN;
    v_action_id      UUID;
BEGIN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

    -- A local ID alone is ambiguous if it occurs in multiple partitions.
    SELECT m.id, m.received_at, m.is_draft, m.scheduled_at, m.submission_handed_off INTO v_msg
      FROM public.messages m
     WHERE m.id = p_message_id AND m.mailbox_id = p_mailbox_id
       AND m.received_at = (
           SELECT min(c.received_at) FROM public.messages c
            WHERE c.mailbox_id = p_mailbox_id AND c.id = p_message_id HAVING count(*) = 1
       )
     FOR UPDATE;

    IF v_msg.id IS NULL THEN
        RAISE EXCEPTION 'Message not found'
            USING ERRCODE = 'BZ020', HINT = jsonb_build_object('type', 'message_not_found', 'message_id', p_message_id)::TEXT;
    END IF;

    v_received_at := v_msg.received_at;

    SELECT id INTO v_scheduled_tag FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Scheduled';
    SELECT id INTO v_drafts_tag    FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Drafts';

    -- Determine effective send time and whether this is an undo-send window.
    IF p_undo_window_s IS NOT NULL AND p_undo_window_s > 0 THEN
        v_effective_send := now() + make_interval(secs => p_undo_window_s);
        v_is_undo := TRUE;
    ELSIF p_send_at IS NOT NULL AND p_send_at > now() THEN
        v_effective_send := p_send_at;
        v_is_undo := FALSE;
    ELSE
        -- Immediate send: no deferred action needed.
        v_effective_send := NULL;
        v_is_undo := FALSE;
    END IF;

    IF v_effective_send IS NOT NULL THEN
        IF public.rule_replay_eligible(p_mailbox_id, p_message_id, v_received_at,
                v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off, true) THEN
            RAISE invalid_parameter_value USING MESSAGE = 'Message has already been submitted';
        END IF;

        -- First fact: move the draft to the Scheduled tag (snooze exclusive group).
        IF v_drafts_tag IS NOT NULL THEN
            DELETE FROM message_tags
            WHERE message_id = p_message_id
              AND received_at = v_received_at
              AND tag_id = v_drafts_tag;
        END IF;

        INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (p_message_id, v_received_at, v_scheduled_tag, 'schedule', TRUE)
        ON CONFLICT (message_id, received_at, tag_id) DO UPDATE
            SET added_by = EXCLUDED.added_by, is_primary = EXCLUDED.is_primary;

        -- Second fact: enqueue the deferred `send` action. dedup_key defaults to the
        -- action id (egress idempotency). payload carries the message reference + the
        -- undo flag so the submission view can derive undoSendBefore.
        -- Only worker submissions supply envelope and actor metadata.
        -- No caller can replace the resolved copy or the undo decision.
        IF jsonb_typeof(p_extra_payload) IS DISTINCT FROM 'object' THEN
            p_extra_payload := '{}'::jsonb;
        ELSIF NOT public.rls_caller_is_privileged() THEN
            p_extra_payload := p_extra_payload - ARRAY[
                'actor_user_id','webhook_envelope_from','webhook_envelope_rcpts'];
        END IF;
        v_action_id := enqueue_scheduled_action(
            'send', v_effective_send,
            p_extra_payload || jsonb_build_object(
                'message_id', p_message_id, 'received_at', v_received_at, 'undo', v_is_undo),
            p_mailbox_id);

        -- An old draft can predate the submission outcome column.
        UPDATE public.messages SET submission_handed_off = false
         WHERE mailbox_id = p_mailbox_id AND id = p_message_id AND received_at = v_received_at
           AND submission_handed_off IS NULL;
    END IF;

    RETURN jsonb_build_object(
        'messageId', p_message_id::TEXT,
        'scheduled', v_effective_send IS NOT NULL,
        'sendAt', v_effective_send,
        'undo', v_is_undo,
        'actionId', v_action_id
    );
END;
$$ LANGUAGE plpgsql;

-- message_cancel: cancel a pending scheduled send / undo-send.
-- Cancels the deferred `send` action and restores the Drafts tag.
CREATE OR REPLACE FUNCTION message_cancel(
    p_mailbox_id BIGINT,
    p_message_id BIGINT
) RETURNS JSONB AS $$
DECLARE
    v_msg           RECORD;
    v_scheduled_tag BIGINT;
    v_drafts_tag    BIGINT;
    v_received_at   TIMESTAMPTZ;
    v_cancelled     INT;
BEGIN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

    SELECT min(m.received_at) INTO v_received_at FROM public.messages m
     WHERE m.id = p_message_id AND m.mailbox_id = p_mailbox_id HAVING count(*) = 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Message not found'
            USING ERRCODE = 'BZ020', HINT = jsonb_build_object('type', 'message_not_found', 'message_id', p_message_id)::TEXT;
    END IF;

    -- Match the instant even if the caller uses a different time zone.
    -- Claim the action before locking the copy, in the same order as dispatch.
    DELETE FROM public.scheduled_actions a
     WHERE a.mailbox_id = p_mailbox_id AND a.action_kind = 'send'
       AND a.status IN ('pending','enqueued')
       AND a.payload @> jsonb_build_object('message_id', p_message_id)
       AND CASE WHEN pg_input_is_valid(a.payload->>'received_at','timestamptz')
                THEN (a.payload->>'received_at')::timestamptz END = v_received_at;
    GET DIAGNOSTICS v_cancelled = ROW_COUNT;
    IF v_cancelled = 0 THEN
        RETURN jsonb_build_object('cancelled', false, 'messageId', p_message_id::text);
    END IF;

    -- Multiple schedules can refer to the same copy. Removing a remaining
    -- action never retracts a handoff that already committed.
    SELECT m.is_draft, m.scheduled_at, m.submission_handed_off INTO v_msg
      FROM public.messages m
     WHERE m.mailbox_id = p_mailbox_id AND m.id = p_message_id AND m.received_at = v_received_at
     FOR UPDATE;
    IF NOT FOUND OR public.rule_replay_eligible(p_mailbox_id, p_message_id, v_received_at,
            v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off, true) THEN
        RETURN jsonb_build_object('cancelled', true, 'messageId', p_message_id::text);
    END IF;

    UPDATE public.messages SET submission_handed_off = false
     WHERE mailbox_id = p_mailbox_id AND id = p_message_id AND received_at = v_received_at
       AND submission_handed_off IS NULL;

    SELECT id INTO v_scheduled_tag FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Scheduled';
    SELECT id INTO v_drafts_tag    FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Drafts';

    -- Remove the Scheduled tag.
    DELETE FROM message_tags
    WHERE message_id = p_message_id
      AND received_at = v_received_at
      AND tag_id = v_scheduled_tag;

    -- Restore the Drafts tag.
    IF v_drafts_tag IS NOT NULL THEN
        INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (p_message_id, v_received_at, v_drafts_tag, 'user', TRUE)
        ON CONFLICT (message_id, received_at, tag_id) DO NOTHING;
    END IF;

    -- The Scheduled→Drafts tag swap is a visibility change. The counter trigger
    -- only bumps the per-tag tags.jmap_state; it does NOT advance
    -- mailboxes.jmap_email_state or push. Route through the single owner so WS/IMAP
    -- consumers on 'tag:{mailbox_id}' see the move without a manual refresh (mirrors
    -- the message_schedule caller in jmap_email_submission.sql).
    PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    RETURN jsonb_build_object(
        'cancelled', true,
        'messageId', p_message_id::TEXT
    );
END;
$$ LANGUAGE plpgsql;

-- undo_send: retract a sent message within the undo window.
-- Moves the message from Sent back to Drafts, cancels any pending `send` action,
-- and deletes any outbound queue entries not yet dispatched.
CREATE OR REPLACE FUNCTION undo_send(
    p_mailbox_id BIGINT,
    p_message_id BIGINT
) RETURNS JSONB AS $$
DECLARE
    v_msg           RECORD;
    v_sent_tag      BIGINT;
    v_drafts_tag    BIGINT;
    v_received_at   TIMESTAMPTZ;
    v_deleted_queue INT;
    v_deleted_tag   INT;
    v_legacy        BOOLEAN;
BEGIN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

    SELECT * INTO v_msg
      FROM public.messages m
     WHERE m.id = p_message_id AND m.mailbox_id = p_mailbox_id
       AND m.received_at = (
           SELECT min(c.received_at) FROM public.messages c
            WHERE c.mailbox_id = p_mailbox_id AND c.id = p_message_id HAVING count(*) = 1
       );

    IF v_msg.id IS NULL THEN
        RAISE EXCEPTION 'Message not found'
            USING ERRCODE = 'BZ021', HINT = jsonb_build_object('type', 'message_not_found', 'message_id', p_message_id)::TEXT;
    END IF;

    v_received_at := v_msg.received_at;

    SELECT id INTO v_sent_tag   FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Sent';
    SELECT id INTO v_drafts_tag FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Drafts';

    IF v_sent_tag IS NULL OR NOT EXISTS (
        SELECT 1 FROM message_tags
        WHERE message_id = p_message_id
          AND received_at = v_received_at
          AND tag_id = v_sent_tag
    ) THEN
        RAISE EXCEPTION 'Message has not been sent'
            USING ERRCODE = 'BZ022', HINT = jsonb_build_object('type', 'not_sent', 'message_id', p_message_id)::TEXT;
    END IF;

    -- Only rows written before the local key was introduced may fall
    -- back to a wire ID, and then only if it identifies a single copy.
    v_legacy := v_msg.submission_handed_off IS NULL AND NOT EXISTS (
        SELECT 1 FROM public.messages m WHERE m.mailbox_id = p_mailbox_id
          AND m.message_id = v_msg.message_id AND (m.id, m.received_at) <> (p_message_id, v_received_at)
    );

    -- Delete the still-undoable row before touching the message. The worker
    -- claims that same queue row first. A concurrent claim makes this DELETE
    -- recheck status and fail closed instead of retracting a released send.
    DELETE FROM public.outbound_queue q
     WHERE q.mailbox_id = p_mailbox_id AND q.message_id = v_msg.message_id
       AND (q.message_pk = p_message_id OR (q.message_pk IS NULL AND v_legacy))
       AND q.status = 'deferred' AND q.attempt_count = 0 AND q.next_attempt_at > now();
    GET DIAGNOSTICS v_deleted_queue = ROW_COUNT;

    DELETE FROM public.scheduled_actions sa
     WHERE sa.mailbox_id = p_mailbox_id AND sa.action_kind = 'send'
       AND sa.status IN ('pending', 'enqueued') AND sa.fire_at > now()
       AND sa.payload @> jsonb_build_object('message_id', p_message_id)
       AND (CASE WHEN pg_input_is_valid(sa.payload->>'received_at','timestamptz')
                 THEN (sa.payload->>'received_at')::timestamptz END = v_received_at
            OR (v_legacy AND v_deleted_queue > 0 AND NOT sa.payload ? 'received_at'));
    IF NOT FOUND AND v_deleted_queue = 0 THEN
        RAISE EXCEPTION 'Undo window has expired'
            USING ERRCODE = 'BZ022', HINT = jsonb_build_object('type', 'undo_expired', 'message_id', p_message_id)::TEXT;
    END IF;

    -- Recheck after the queue/action lock. An earlier worker may have
    -- completed a different action for this very copy while undo waited.
    SELECT m.* INTO v_msg FROM public.messages m
     WHERE m.mailbox_id = p_mailbox_id AND m.id = p_message_id AND m.received_at = v_received_at
     FOR UPDATE;
    IF NOT FOUND OR public.rule_replay_eligible(p_mailbox_id, p_message_id, v_received_at,
            v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off, true) THEN
        RAISE EXCEPTION 'Undo window has expired'
            USING ERRCODE = 'BZ022', HINT = jsonb_build_object('type', 'undo_expired', 'message_id', p_message_id)::TEXT;
    END IF;

    WITH deleted AS (
        DELETE FROM public.outbound_queue_hot q
         WHERE q.mailbox_id = p_mailbox_id AND q.message_id = v_msg.message_id
           AND (q.message_pk = p_message_id OR (q.message_pk IS NULL AND v_legacy))
           AND q.status = 'pending' AND q.attempt_count = 0
        RETURNING 1
    )
    SELECT count(*) + v_deleted_queue INTO v_deleted_queue FROM deleted;

    -- Remove Sent tag.
    WITH deleted AS (
        DELETE FROM message_tags
        WHERE message_id = p_message_id
          AND received_at = v_received_at
          AND tag_id = v_sent_tag
        RETURNING 1
    )
    SELECT count(*) INTO v_deleted_tag FROM deleted;

    -- Restore Drafts tag.
    IF v_drafts_tag IS NOT NULL THEN
        INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (p_message_id, v_received_at, v_drafts_tag, 'user', TRUE)
        ON CONFLICT (message_id, received_at, tag_id) DO NOTHING;
    END IF;

    UPDATE public.messages SET submission_handed_off = false
     WHERE mailbox_id = p_mailbox_id AND id = p_message_id AND received_at = v_received_at;

    -- The Sent→Drafts tag swap is a visibility change. The counter trigger only
    -- bumps the per-tag tags.jmap_state; it does NOT advance
    -- mailboxes.jmap_email_state or push. Route through the single owner so WS/IMAP
    -- consumers on 'tag:{mailbox_id}' see the retraction without a manual refresh.
    PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    RETURN jsonb_build_object(
        'undone', v_deleted_tag > 0,
        'messageId', p_message_id::TEXT,
        'queueItemsCleared', v_deleted_queue
    );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/send.sql (send)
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
  v_message_id    BIGINT;
  v_rcpts         TEXT[];
  v_rcpt          TEXT;
  v_domain        TEXT;
  v_is_local      BOOL;
  v_sending_quota INT;
  v_parent_id     BIGINT;
  v_parent_at     TIMESTAMPTZ;
  v_parent_thread TEXT;
  v_is_owner      BOOL;
  v_can_send_as   BOOL;
  v_can_on_behalf BOOL;
BEGIN
  -- Canonical lock order: users -> mailboxes.
  IF p_user_id IS NOT NULL THEN
    PERFORM 1 FROM users WHERE id = p_user_id FOR KEY SHARE;
  END IF;

  -- 1. Verify user is authorized to send from this mailbox
  SELECT mb.* INTO v_mailbox FROM mailboxes mb
  WHERE mb.id = p_mailbox_id AND mb.enabled = TRUE
  FOR UPDATE;

  IF v_mailbox.id IS NULL THEN
    RAISE EXCEPTION 'Mailbox not found or disabled'
      USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'user_id', p_user_id)::TEXT;
  END IF;

  v_is_owner := p_user_id IS NOT NULL AND v_mailbox.user_id IS NOT DISTINCT FROM p_user_id;
  SELECT
    COALESCE(bool_or(permission IN ('send_as','full_access')), FALSE),
    COALESCE(bool_or(permission = 'send_on_behalf'), FALSE)
    INTO v_can_send_as, v_can_on_behalf
    FROM mailbox_delegates
   WHERE mailbox_id = p_mailbox_id
     AND user_id = p_user_id;

  -- NULL p_user_id is reserved for internal system paths. Every real caller
  -- must own the mailbox or hold an explicit send grant. Shared mailboxes have
  -- user_id NULL, so v_is_owner is deliberately false for them.
  IF p_user_id IS NOT NULL
     AND NOT v_is_owner
     AND NOT v_can_send_as
     AND NOT v_can_on_behalf THEN
    RAISE EXCEPTION 'User cannot send from this mailbox'
    USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'user_id', p_user_id, 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- 1.5 Validate p_from_addr against the exact grant semantics:
  --   owner/system: selected mailbox primary or alias;
  --   send_as/full_access: selected shared primary or alias;
  --   send_on_behalf only: the delegate's own primary address or alias.
  -- The legacy personal-account picker may also name a directly delegated
  -- mailbox primary, but only while the selected account is caller-owned.
  IF p_from_addr IS NULL OR btrim(p_from_addr) = '' THEN
    RAISE EXCEPTION 'From address is required'
    USING ERRCODE = 'BZ003', HINT = jsonb_build_object('type', 'send_as_unauthorized', 'from_addr', p_from_addr)::TEXT;
  END IF;

  IF lower(p_from_addr) = lower(v_mailbox.email) THEN
    IF p_user_id IS NOT NULL AND NOT v_is_owner AND NOT v_can_send_as THEN
      RAISE EXCEPTION 'Not authorized to send from this address'
      USING ERRCODE = 'BZ003', HINT = jsonb_build_object('type', 'send_as_unauthorized', 'from_addr', p_from_addr)::TEXT;
    END IF;
  ELSIF NOT (
    (
      (p_user_id IS NULL OR v_is_owner OR v_can_send_as)
      AND EXISTS (
        SELECT 1 FROM aliases
         WHERE mailbox_id = p_mailbox_id
           AND lower(email) = lower(p_from_addr)
      )
    )
    OR (
      v_is_owner
      AND EXISTS (
        SELECT 1 FROM mailboxes m
        JOIN mailbox_delegates md ON md.mailbox_id = m.id
        WHERE md.user_id = p_user_id
          AND md.permission IN ('send_as','full_access')
          AND lower(m.email) = lower(p_from_addr)
      )
    )
    OR (
      v_can_on_behalf
      AND (
        EXISTS (
          SELECT 1 FROM users u
           WHERE u.id = p_user_id
             AND lower(u.email) = lower(p_from_addr)
        )
        OR EXISTS (
          SELECT 1 FROM aliases a
          JOIN mailboxes m ON m.id = a.mailbox_id
           WHERE m.user_id = p_user_id
             AND m.is_primary = TRUE
             AND m.enabled = TRUE
             AND lower(a.email) = lower(p_from_addr)
        )
      )
    )
  ) THEN
    RAISE EXCEPTION 'Not authorized to send from this address'
    USING ERRCODE = 'BZ003', HINT = jsonb_build_object('type', 'send_as_unauthorized', 'from_addr', p_from_addr)::TEXT;
  END IF;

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
                'p_body_text',       p_body_text,
                'p_body_html',       p_body_html,
                'p_size_bytes',      p_size_bytes,
                'p_has_attachments', p_has_attachments,
                'p_send_at',         p_send_at,
                'p_is_encrypted',    p_is_encrypted,
                'p_source_message_id',  p_source_message_id,
                'p_source_received_at', p_source_received_at,
                -- Private replay metadata, never a send() argument.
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
              ),
              v_match.winner_policy_id,
              v_akind,
              v_aref,
              v_ttl
            );
            RETURN NULL;   -- held: no Sent, no quota, no queue (the Go send-handler treats NULL as pending-approval)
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
      IF NOT p_is_encrypted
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
  RETURNING id INTO v_message_id;

  -- 4a. Add Sent tag (trigger handles location exclusivity and counters)
  PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Sent', p_mailbox_id, 'send', TRUE);

  -- 5. Run outbound admin transport rules (DLP, disclaimers, BCC archive).
  -- Runs AFTER the Sent insert but within the same transaction. A DLP RAISE
  -- EXCEPTION rolls back the entire submission (Sent insert + quota bump +
  -- queue insert) — the user never sees a sent copy that never actually went out.
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    PERFORM apply_rules(v_message_id, now()::TIMESTAMPTZ, p_mailbox_id, 'outbound');

    -- 5.2 Re-read rule-mutated recipient/body columns. apply_action has no
    -- return channel back into this function's locals — a bcc/append_footer/
    -- redirect rule action (rule_engine.sql) UPDATEs the Sent-copy `messages`
    -- row directly. The recipient/content resolution below (steps 6-9) must
    -- see those mutations, not the stale pre-rule parameters, so the effect
    -- actually reaches the SMTP envelope / local deliver() fan-out. When no
    -- such action fired this is a no-op (re-reads back the same values).
    SELECT to_addrs, cc_addrs, bcc_addrs, body_text, body_html
    INTO p_to_addrs, p_cc_addrs, p_bcc_addrs, p_body_text, p_body_html
    FROM messages WHERE id = v_message_id AND received_at = now() AND mailbox_id = p_mailbox_id;
  END IF;

  -- 5a. DLP check (skip if feature.dlp disabled)
  IF current_setting('app.skip_dlp', true) IS DISTINCT FROM 'true' THEN
    -- Set statement timeout to prevent catastrophic regex backtracking
    PERFORM set_config('statement_timeout', '500ms', true);
    DECLARE
      v_violation   RECORD;
      v_attachments JSONB;
    BEGIN
    -- BUG FIX: this used to hardcode NULL, so blocked_file_types/
    -- max_attachment_size policies were dead at enforcement. The draft's real
    -- attachment metadata already exists via p_source_message_id/received_at —
    -- the SAME lookup deliver_group_vacation.sql uses (~line 304) to copy
    -- message_attachments onto a local-delivery copy. NULL when there's
    -- nothing to copy from (mirrors that same p_source_message_id gate).
    IF p_has_attachments AND p_source_message_id IS NOT NULL THEN
      SELECT jsonb_agg(jsonb_build_object('filename', filename, 'size_bytes', size_bytes))
        INTO v_attachments
      FROM message_attachments
      WHERE message_id = p_source_message_id AND received_at = p_source_received_at
        AND EXISTS (SELECT 1 FROM public.messages src WHERE src.id = p_source_message_id
          AND src.received_at = p_source_received_at AND src.mailbox_id = p_mailbox_id);
    END IF;

    SELECT * INTO v_violation FROM dlp_check(
      p_mailbox_id, v_mailbox.domain_id,
      p_subject, p_body_text, p_body_html, v_attachments
    ) LIMIT 1;

    IF v_violation.violated THEN
      INSERT INTO dlp_violations (policy_id, message_id, mailbox_id, violation_type, matched_text, action_taken)
      VALUES (v_violation.policy_id, v_message_id, p_mailbox_id, 'content_match', v_violation.reason, v_violation.action);

      CASE v_violation.action
        WHEN 'block' THEN
          RAISE EXCEPTION 'Message blocked by DLP policy'
            USING ERRCODE = 'BZ005', HINT = jsonb_build_object('type', 'dlp_blocked', 'policy_id', v_violation.policy_id, 'reason', v_violation.reason)::TEXT;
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
  END;
  -- The 500ms cap guards regex backtracking inside the DLP check only;
  -- restore the default so the rest of delivery (retention, journaling,
  -- deliver() fan-out) does not inherit a per-statement budget it can
  -- exceed under load.
  PERFORM set_config('statement_timeout', '0', true);
  END IF; -- app.skip_dlp

  -- 5b. Tag retention + enqueue journal copy per policy (no-op if none configured).
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true' THEN
    PERFORM tag_retention(v_message_id, now()::TIMESTAMPTZ, p_mailbox_id);
  END IF;
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    PERFORM journal_if_policy_matches(
      p_message_id, p_from_addr,
      -- Envelope recipient: use the first recipient if any, else the sender.
      coalesce((p_to_addrs->0->>'email'), p_from_addr),
      p_raw_ref, v_mailbox.domain_id, 'outbound'
    );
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

  -- 7. For local recipients, deliver directly via deliver() (avoids SMTP round-trip).
  --    We build a separate array of external recipients for the outbound queue.
  DECLARE
    v_external_rcpts TEXT[] := ARRAY[]::TEXT[];
  BEGIN
    FOREACH v_rcpt IN ARRAY v_rcpts
    LOOP
      v_domain := split_part(v_rcpt, '@', 2);
      SELECT EXISTS(SELECT 1 FROM domains WHERE lower(name) = lower(v_domain) AND is_local)
      INTO v_is_local;

      IF v_is_local THEN
        -- p_body_text/p_body_html are passed as the CLEARTEXT for the recipient's
        -- in-deliver scanning; deliver() nulls them for storage when p_is_encrypted.
        PERFORM deliver(
          p_raw_ref, p_message_id,
          p_from_addr, (SELECT display_name FROM users WHERE id = p_user_id),
          v_rcpt,
          p_to_addrs, p_cc_addrs, p_bcc_addrs,
          p_subject, p_in_reply_to, p_references_hdr,
          p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, now(),
          'pass', NULL, NULL,
          0.0, NULL,
          p_is_encrypted => p_is_encrypted,
          p_source_message_id => p_source_message_id,
          p_source_received_at => p_source_received_at
        );
      ELSE
        v_external_rcpts := array_append(v_external_rcpts, v_rcpt);
      END IF;
    END LOOP;

    -- 8. Queue only external recipients for outbound SMTP delivery
    IF array_length(v_external_rcpts, 1) > 0 THEN
      IF p_send_at IS NULL OR p_send_at <= now() THEN
        INSERT INTO outbound_queue_hot
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk)
        VALUES
          (p_message_id, p_from_addr, v_external_rcpts, p_raw_ref, 'pending', now(), p_mailbox_id, v_message_id);
      ELSE
        INSERT INTO outbound_queue
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk)
        VALUES
          (p_message_id, p_from_addr, v_external_rcpts, p_raw_ref, 'deferred', p_send_at, p_mailbox_id, v_message_id);
      END IF;
    END IF;
    -- The Sent copy is provisional until every recipient is handed off.
    -- A local-only send has no undoable queue row, even with a future date.
    IF cardinality(v_rcpts) > 0 AND
       (p_send_at IS NULL OR p_send_at <= now() OR cardinality(v_external_rcpts) = 0) THEN
      UPDATE public.messages SET submission_handed_off = true
       WHERE mailbox_id = p_mailbox_id AND id = v_message_id AND received_at = now();
      IF v_parent_id IS NOT NULL THEN
        PERFORM public.rule_rescue(p_mailbox_id, v_parent_id, v_parent_at, 'reply', p_user_id);
      END IF;
    END IF;
  END;

  -- 9. Increment daily sending quota counter
  UPDATE mailboxes SET sending_sent_today = sending_sent_today + 1 WHERE id = p_mailbox_id;

  -- 10. Notify clients: precise 'created' journal row for the Sent copy
  --     (offline #3, T8) + tag state bump + push on tag:{mailbox_id}.
  PERFORM notify_state_change(p_mailbox_id, v_sent_folder, v_message_id, 'created');

  RETURN v_message_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/scheduled_action_send.sql
-- scheduled_action_send.sql: the `send` handler — exactly-once SMTP egress for a
-- scheduled-send / undo-send action. Moves the draft to Sent and enqueues it on
-- outbound_queue_hot keyed by the action's dedup_key (= the action id). A
-- post-crash reclaim re-runs this handler; the dedup_key UNIQUE on
-- outbound_queue_hot is the hard backstop against a double-transmit, and the
-- explicit "already enqueued?" guard avoids even attempting it.
--
-- payload = {message_id, received_at, undo?}; mailbox_id is the owner column.
-- Returns the dispatcher status JSON: ok | retry | permanent_fail (+ note).
CREATE OR REPLACE FUNCTION scheduled_action_send(p_action scheduled_actions)
RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_message_id  BIGINT;
    v_received_at TIMESTAMPTZ;
    v_mailbox_id  BIGINT  := p_action.mailbox_id;
    v_dedup       TEXT    := p_action.dedup_key;
    v_msg         RECORD;
    v_recipient   JSONB;
    v_ordinal     BIGINT;
    v_webhook_rcpts JSONB;
    v_webhook_from TEXT;
BEGIN
    IF NOT public.rls_caller_is_privileged() THEN
        RAISE EXCEPTION 'Scheduled send requires a worker'
            USING ERRCODE = 'BZ003', HINT = '{"type":"worker_privilege_required"}';
    END IF;
    v_message_id  := (p_action.payload->>'message_id')::BIGINT;
    v_received_at := (p_action.payload->>'received_at')::TIMESTAMPTZ;

    IF v_message_id IS NULL OR v_received_at IS NULL OR v_mailbox_id IS NULL THEN
        RETURN jsonb_build_object('status', 'permanent_fail', 'note', 'send action missing message reference');
    END IF;

    -- Cancellation and worker claim serialize on the durable action, not
    -- on a mutable user tag. Reject stale payloads and premature handoffs.
    PERFORM 1 FROM public.scheduled_actions a
     WHERE a.id = p_action.id AND a.mailbox_id = v_mailbox_id AND a.action_kind = 'send'
       AND a.status IN ('pending','enqueued','processing') AND a.fire_at <= now()
       AND a.payload = p_action.payload AND a.dedup_key IS NOT DISTINCT FROM v_dedup
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('status', 'permanent_fail', 'note', 'send action is no longer current');
    END IF;

    PERFORM 1 FROM mailboxes WHERE id = v_mailbox_id FOR KEY SHARE;

    -- Idempotency guard: if this action's egress is already enqueued (same
    -- dedup_key), this is a reclaim after a crash — do nothing, report ok.
    IF v_dedup IS NOT NULL AND EXISTS (
        SELECT 1 FROM outbound_queue_hot WHERE mailbox_id = v_mailbox_id AND dedup_key = v_dedup
    ) THEN
        RETURN jsonb_build_object('status', 'ok', 'note', 'already enqueued (dedup)');
    END IF;

    -- Load the draft AND verify ownership in the same statement (R1).
    SELECT * INTO v_msg
    FROM messages
    WHERE id = v_message_id AND received_at = v_received_at AND mailbox_id = v_mailbox_id
    FOR UPDATE;

    IF v_msg.id IS NULL THEN
        RETURN jsonb_build_object('status', 'permanent_fail', 'note', 'scheduled message not found');
    END IF;

    IF public.rule_replay_eligible(v_mailbox_id, v_message_id, v_received_at,
            v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off, true) THEN
        RETURN jsonb_build_object('status', 'ok', 'note', 'already handed off');
    END IF;

    -- Move Scheduled → Sent (the exclusive 'snooze'/'location' triggers maintain
    -- exclusivity + counters). state bump + push routed through the single owner.
    IF NOT EXISTS (
        SELECT 1 FROM public.message_tags mt
        JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = v_mailbox_id
         WHERE mt.message_id = v_message_id AND mt.received_at = v_received_at AND t.name = 'Sent'
    ) THEN
        PERFORM tag_message(v_message_id, v_received_at, 'Sent', v_mailbox_id, 'schedule', TRUE);
    END IF;

    -- Enqueue for outbound delivery, keyed by dedup_key. The recipients come from
    -- the message's to_addrs envelope. The draft's raw_ref already carries any
    -- signed wire artifact (S/MIME signing happens at submission, Phase D).
    INSERT INTO outbound_queue_hot (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, dedup_key)
    SELECT v_msg.message_id, v_msg.from_addr,
           COALESCE(array_agg(r->>'email'), ARRAY[]::TEXT[]),
           v_msg.raw_ref, 'pending', now(), v_mailbox_id, v_dedup
    FROM jsonb_array_elements(v_msg.to_addrs) AS r;

    -- JMAP keywords and labels remain editable. Only an accepted queue
    -- handoff can turn the exact scheduled copy into replayable traffic.
    UPDATE public.messages SET submission_handed_off = true
     WHERE mailbox_id = v_mailbox_id AND id = v_message_id AND received_at = v_received_at;

    PERFORM notify_state_change(v_mailbox_id, get_tag_id('Sent', v_mailbox_id), v_message_id, 'created');
    PERFORM mail_work_record_first_response(v_mailbox_id,
      NULLIF(p_action.payload->>'actor_user_id','')::bigint,v_msg.thread_id,v_message_id);

    v_webhook_rcpts := COALESCE(p_action.payload->'webhook_envelope_rcpts',v_msg.to_addrs);
    v_webhook_from := COALESCE(p_action.payload->>'webhook_envelope_from',v_msg.from_addr);
    FOR v_recipient,v_ordinal IN
      SELECT value,ordinality FROM jsonb_array_elements(v_webhook_rcpts) WITH ORDINALITY
    LOOP
      PERFORM webhook_mail_committed_publish(
        v_message_id,'mail.sent','scheduled_send',v_webhook_from,
        CASE WHEN jsonb_typeof(v_recipient)='string' THEN v_recipient #>> '{}'
             ELSE v_recipient->>'email' END,
        v_ordinal::integer);
    END LOOP;

    -- Count at successful handoff, never on draft creation or scheduling.
    IF v_msg.reply_parent_id IS NOT NULL AND jsonb_array_length(v_msg.to_addrs) > 0 THEN
        PERFORM public.rule_rescue(v_mailbox_id, parent.id, parent.received_at,
            'reply', NULLIF(p_action.payload->>'actor_user_id','')::bigint)
          FROM public.verified_reply_parent(v_mailbox_id, v_msg.reply_parent_id,
                  v_msg.reply_parent_received_at, v_msg.in_reply_to) parent;
    END IF;

    RETURN jsonb_build_object('status', 'ok', 'note', 'sent');
EXCEPTION
    WHEN unique_violation THEN
        -- Only a proven duplicate is success. Other write failures must
        -- propagate so that the dispatcher retries the whole transaction.
        IF v_dedup IS NOT NULL AND EXISTS (
            SELECT 1 FROM public.outbound_queue_hot q
             WHERE q.mailbox_id = v_mailbox_id AND q.dedup_key = v_dedup
        ) THEN
            RETURN jsonb_build_object('status', 'ok', 'note', 'dedup race; already enqueued');
        END IF;
        RAISE;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_rescue_deferred_reply.sql
-- An undo window leaves a deferred queue row and removes the original draft.
-- Only the submitted Sent copy carries a trusted local parent. Never join on
-- the RFC Message-ID alone, or guess if the local id itself is ambiguous.
CREATE OR REPLACE FUNCTION public.rule_rescue_deferred_reply()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_sent record;
BEGIN
    IF NOT public.rls_caller_is_privileged() THEN
        RETURN NEW;
    END IF;
    -- The queue has no partition timestamp. Require one unambiguous local
    -- copy before recording its first release, even for non-replies.
    UPDATE public.messages m SET submission_handed_off = true
     WHERE m.mailbox_id = NEW.mailbox_id AND m.id = NEW.message_pk
       AND m.message_id = NEW.message_id AND m.scheduled_at IS NOT NULL
       AND m.submission_handed_off IS DISTINCT FROM true
       AND m.received_at = (
           SELECT min(c.received_at) FROM public.messages c
            WHERE c.mailbox_id = NEW.mailbox_id AND c.id = NEW.message_pk
              AND c.message_id = NEW.message_id
           HAVING count(*) = 1
       )
    RETURNING m.reply_parent_id AS parent_id, m.reply_parent_received_at AS parent_at,
              m.in_reply_to AS header INTO v_sent;
    IF FOUND AND v_sent.parent_id IS NOT NULL THEN
        PERFORM public.rule_rescue(NEW.mailbox_id, parent.id, parent.received_at,
            'reply', (SELECT user_id FROM public.account_scope(NEW.mailbox_id)))
          FROM public.verified_reply_parent(NEW.mailbox_id, v_sent.parent_id,
                  v_sent.parent_at, v_sent.header) parent;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.rule_rescue_deferred_reply() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.rule_rescue_deferred_reply() TO setjoin_worker;

-- The first deferred-to-live transition closes undo, including ForceRetry
-- before the original deadline. Later delivery retries are not submissions.
DROP TRIGGER IF EXISTS trg_outbound_queue_rule_reply ON public.outbound_queue;
CREATE TRIGGER trg_outbound_queue_rule_reply
    AFTER UPDATE OF status ON public.outbound_queue
    FOR EACH ROW WHEN (OLD.status = 'deferred' AND OLD.attempt_count = 0
        AND NEW.status IN ('pending', 'sending')
        AND NEW.message_pk IS NOT NULL AND NEW.mailbox_id IS NOT NULL)
    EXECUTE FUNCTION public.rule_rescue_deferred_reply();

-- Source: sql/reducers/rule_replay_eligible.sql
-- Apply the server's submission outcome before consulting legacy metadata.
-- Ordinary mail takes the fast path without probing labels or the queue.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_replay_eligible(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_is_draft boolean, p_scheduled_at timestamptz, p_submission_handed_off boolean,
    p_require_sent boolean DEFAULT false
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p_submission_handed_off IS NOT NULL THEN
        RETURN p_submission_handed_off;
    END IF;
    IF NOT p_is_draft AND p_scheduled_at IS NULL AND NOT p_require_sent THEN
        RETURN true;
    END IF;

    -- V322 and older: completion alone could also mean a dedup no-op.
    -- Require the worker's actual handoff for this exact scheduled copy.
    RETURN EXISTS (
        SELECT 1 FROM public.scheduled_actions a
        JOIN public.scheduled_action_log l ON l.action_id = a.id
         WHERE a.mailbox_id = p_mailbox_id AND a.action_kind = 'send' AND a.status = 'done'
           AND length(a.payload->>'message_id') <= 19 AND a.payload->>'message_id' = p_message_id::text
           AND CASE WHEN pg_input_is_valid(a.payload->>'received_at','timestamptz')
                    THEN (a.payload->>'received_at')::timestamptz END = p_received_at
           AND l.from_status = 'processing' AND l.to_status = 'done'
           AND l.outcome = 'done' AND l.note = 'sent'
    ) OR EXISTS (
        SELECT 1 FROM public.outbound_queue q
        JOIN public.messages m ON m.mailbox_id = q.mailbox_id
            AND m.id = q.message_pk AND m.message_id = q.message_id
         WHERE q.mailbox_id = p_mailbox_id AND q.message_pk = p_message_id
           AND m.received_at = p_received_at
           AND NOT EXISTS (
               SELECT 1 FROM public.messages c WHERE c.mailbox_id = p_mailbox_id
                 AND c.id = p_message_id AND c.message_id = q.message_id AND c.received_at <> p_received_at
           )
           AND (q.status IN ('pending','sending','delivered') OR q.attempt_count > 0)
    );
END;
$$;

REVOKE ALL ON FUNCTION public.rule_replay_eligible(bigint,bigint,timestamptz,boolean,timestamptz,boolean,boolean)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_replay_eligible(bigint,bigint,timestamptz,boolean,timestamptz,boolean,boolean)
    TO setjoin_app, setjoin_worker;

-- Before V323 a pending in-place schedule could have no scheduled_at and
-- a client could already have cleared $draft. Resolve only live actions
-- once, using the full server key. Never inspect labels or rewrite history
-- with a confirmed handoff. Ordinary replay needs no per-row action lookup.
DO $initialize$
DECLARE
    v_owner name := current_user;
BEGIN
    IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = 323) THEN
        RETURN;
    END IF;
    -- Schema apply runs on the dedicated owner connection. Use the same
    -- transaction-local worker visibility as the V320 preflight under FORCE RLS.
    SET LOCAL ROLE setjoin_worker;
    IF pg_catalog.row_security_active('public.messages'::regclass)
       OR pg_catalog.row_security_active('public.scheduled_actions'::regclass)
       OR pg_catalog.row_security_active('public.scheduled_action_log'::regclass)
       OR pg_catalog.row_security_active('public.outbound_queue'::regclass) THEN
        RAISE EXCEPTION 'V323 requires worker visibility to resolve pending sends';
    END IF;

    WITH live AS MATERIALIZED (
        SELECT DISTINCT a.mailbox_id,
               CASE WHEN pg_input_is_valid(a.payload->>'message_id','bigint')
                    THEN (a.payload->>'message_id')::bigint END AS message_id,
               CASE WHEN pg_input_is_valid(a.payload->>'received_at','timestamptz')
                    THEN (a.payload->>'received_at')::timestamptz END AS received_at
          FROM public.scheduled_actions a
         WHERE a.mailbox_id IS NOT NULL AND a.action_kind = 'send'
           AND a.status IN ('pending','enqueued','processing')
           AND jsonb_typeof(a.payload->'message_id') = 'number'
           AND jsonb_typeof(a.payload->'received_at') = 'string'
    )
    UPDATE public.messages m SET submission_handed_off = false
      FROM live a
     WHERE m.mailbox_id = a.mailbox_id AND m.id = a.message_id AND m.received_at = a.received_at
       AND m.submission_handed_off IS NULL
       AND NOT public.rule_replay_eligible(m.mailbox_id, m.id, m.received_at,
               m.is_draft, m.scheduled_at, m.submission_handed_off, true);

    EXECUTE format('SET LOCAL ROLE %I', v_owner);
END
$initialize$;

-- Source: sql/reducers/rule_protection.sql
-- A bounded key keeps malformed imported addresses from exceeding the GIN
-- entry size. The candidate is checked again in full before granting trust.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_contact_addresses(p_emails jsonb)
RETURNS text[] LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT ARRAY(
        SELECT left(lower(btrim(e->>'address')),320)
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_emails) = 'array'
                                       THEN p_emails ELSE '[]'::jsonb END) e
         WHERE NULLIF(btrim(e->>'address'),'') IS NOT NULL
    );
$$;

REVOKE ALL ON FUNCTION public.rule_contact_addresses(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_contact_addresses(jsonb) TO setjoin_app, setjoin_worker;

-- One address-book scan per mailbox, including under FORCE RLS. Only
-- senders in the caller's bounded, already-scoped candidate set are returned.
-- account_scope is installed by the reducer loader after schema migrations.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_trusted_senders(p_mailbox_id bigint, p_from_addrs text[])
RETURNS TABLE(sender text) LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF cardinality(p_from_addrs) > 1000 THEN
        RAISE invalid_parameter_value USING MESSAGE = 'too many rule candidates';
    END IF;
    RETURN QUERY
    WITH wanted AS MATERIALIZED (
        SELECT DISTINCT lower(btrim(addr)) AS address
          FROM unnest(p_from_addrs) addr WHERE NULLIF(btrim(addr),'') IS NOT NULL
    )
    SELECT w.address FROM wanted w
    JOIN public.user_sender_list s ON s.list_type = 'safe' AND lower(btrim(s.sender)) = w.address
    JOIN public.account_scope(p_mailbox_id) owner ON owner.user_id = s.user_id
    UNION
    SELECT w.address FROM public.addressbooks ab
    JOIN public.contacts c ON c.addressbook_id = ab.id
    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(c.emails) = 'array'
                                               THEN c.emails ELSE '[]'::jsonb END) e
    JOIN wanted w ON w.address = lower(btrim(e->>'address'))
     WHERE ab.mailbox_id = p_mailbox_id
       AND public.rule_contact_addresses(c.emails) && ARRAY(SELECT left(address,320) FROM wanted);
END;
$$;

REVOKE ALL ON FUNCTION public.rule_trusted_senders(bigint,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_trusted_senders(bigint,text[]) TO setjoin_app, setjoin_worker;

-- One result per candidate. Accept the caller's already-scoped message metadata
-- so delivery, sweeps and replay never have to fetch the body a second time.
-- p_trusted comes exclusively from rule_trusted_senders for the candidate mailbox.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_protection(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_thread_id text, p_from_addr text, p_is_flagged boolean, p_pinned_at timestamptz,
    p_trusted boolean
) RETURNS TABLE (replied boolean, marked boolean, trusted boolean, rescued boolean)
LANGUAGE plpgsql STABLE SECURITY INVOKER ROWS 1
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN QUERY SELECT EXISTS (
        SELECT 1 FROM public.messages r
         WHERE r.mailbox_id = p_mailbox_id AND r.thread_id = NULLIF(p_thread_id, '')
           AND NOT r.is_deleted
           AND (r.is_answered OR (r.in_reply_to IS NOT NULL
                AND (r.submission_handed_off OR r.is_draft OR r.scheduled_at IS NOT NULL OR r.sent_at <= now())))
           -- Without a local parent, a header alone can be an inbound reply.
           AND public.rule_replay_eligible(r.mailbox_id, r.id, r.received_at, r.is_draft,
                   r.scheduled_at, r.submission_handed_off, NOT r.is_answered AND r.reply_parent_id IS NULL)
    ),
    COALESCE(p_is_flagged, false) OR p_pinned_at IS NOT NULL,
    COALESCE(p_trusted, false),
    public.rule_was_rescued(p_mailbox_id, p_message_id, p_received_at, p_from_addr);
END;
$$;

REVOKE ALL ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz,boolean)
    TO setjoin_app, setjoin_worker;


-- Single-message callers use the same lookup without having to build a batch.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_protection(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_thread_id text, p_from_addr text, p_is_flagged boolean, p_pinned_at timestamptz
) RETURNS TABLE (replied boolean, marked boolean, trusted boolean, rescued boolean)
LANGUAGE sql STABLE SECURITY INVOKER ROWS 1
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT * FROM public.rule_protection(p_mailbox_id, p_message_id, p_received_at,
        p_thread_id, p_from_addr, p_is_flagged, p_pinned_at,
        EXISTS (SELECT 1 FROM public.rule_trusted_senders(p_mailbox_id, ARRAY[p_from_addr])));
$$;

REVOKE ALL ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz)
    TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/rule_hides_message.sql
-- Compare the exact same folder/role names as apply_action.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_hides_message(p_actions jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM jsonb_array_elements(p_actions) a
         WHERE a->>'type' IN ('archive','delete','discard','mute_thread')
            OR (a->>'type' = 'move_to'
                AND (a->'params'->>'folder' <> 'Inbox' OR a->'params'->>'role' <> 'Inbox'))
    );
$$;

REVOKE ALL ON FUNCTION public.rule_hides_message(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_hides_message(jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/dlp_candidate_reason.sql
-- dlp_check's first-hit precedence and PostgreSQL POSIX / LIKE semantics,
-- without its persisted policy loop, timeout override or diagnostic text.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.dlp_candidate_reason(
    p_regex_patterns text[], p_keywords text[], p_min_confidence real,
    p_blocked_file_types text[], p_max_attachment_size bigint,
    p_subject text, p_body_text text, p_body_html text, p_attachments jsonb
) RETURNS text LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_content text;
    v_pattern text;
    v_hits integer;
    v_file jsonb;
BEGIN
    IF cardinality(p_regex_patterns) > 0 OR cardinality(p_keywords) > 0 THEN
        v_content := lower(COALESCE(p_subject,'') || ' ' || COALESCE(p_body_text,'')
            || ' ' || COALESCE(p_body_html,''));
        FOREACH v_pattern IN ARRAY p_regex_patterns LOOP
            IF v_content ~* v_pattern THEN
                RETURN 'regex';
            END IF;
        END LOOP;
        IF cardinality(p_keywords) > 0 THEN
            SELECT count(*) INTO v_hits FROM unnest(p_keywords) k
             WHERE v_content LIKE '%' || lower(k) || '%';
            IF v_hits::real / cardinality(p_keywords) >= p_min_confidence THEN
                RETURN 'keywords';
            END IF;
        END IF;
    END IF;
    FOR v_file IN SELECT value FROM jsonb_array_elements(p_attachments) LOOP
        IF EXISTS (SELECT 1 FROM unnest(p_blocked_file_types) ext
                    WHERE lower(v_file->>'filename') LIKE '%.' || lower(ext)) THEN
            RETURN 'attachment_type';
        END IF;
        IF p_max_attachment_size > 0 AND (v_file->>'size_bytes')::bigint > p_max_attachment_size THEN
            RETURN 'attachment_size';
        END IF;
    END LOOP;
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.dlp_candidate_reason(text[],text[],real,text[],bigint,text,text,text,jsonb)
    FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.dlp_candidate_reason(text[],text[],real,text[],bigint,text,text,text,jsonb)
    TO setjoin_worker;

-- Source: sql/reducers/admin_transport_replay.sql
-- Org scope requires the audited AdminRead transaction on the worker credential.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.admin_transport_replay(p_conditions jsonb, p_actions jsonb)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_summary jsonb;
    v_hiding boolean;
BEGIN
    PERFORM public.rule_validate_conditions(p_conditions, false);
    PERFORM public.rule_validate_actions(p_actions, false);

    v_hiding := public.rule_hides_message(p_actions);
    WITH recent AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr,
               m.is_flagged, m.pinned_at, m.subject, m.body_text, m.list_id, m.to_addrs,
               m.cc_addrs, m.spam_score, m.size_bytes, m.has_attachments
          FROM public.messages m
         WHERE m.received_at BETWEEN now() - interval '90 days' AND now()
           AND NOT m.is_deleted
           AND public.rule_replay_eligible(m.mailbox_id, m.id, m.received_at, m.is_draft, m.scheduled_at, m.submission_handed_off)
         ORDER BY m.received_at DESC, m.id DESC LIMIT 1000
    ), matched AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr,
               m.is_flagged, m.pinned_at, m.subject
          FROM recent m WHERE public.rule_conditions_match(m, p_conditions)
    ), trusted AS MATERIALIZED (
        SELECT b.mailbox_id, t.sender
          FROM (SELECT mailbox_id, array_agg(DISTINCT from_addr) AS senders
                  FROM matched WHERE v_hiding
                 GROUP BY mailbox_id) b
         CROSS JOIN LATERAL public.rule_trusted_senders(b.mailbox_id, b.senders) t
    ), hits AS MATERIALIZED (
        SELECT m.id, m.received_at, s.*,
               jsonb_build_object('messageId', m.id,
                   'receivedAt', to_char(m.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
                   'fromAddr', left(m.from_addr, 320), 'subject', left(COALESCE(m.subject,''), 998)) AS header,
               s.replied OR s.marked OR s.trusted OR s.rescued AS hurt
          FROM matched m
          LEFT JOIN trusted t ON t.mailbox_id = m.mailbox_id AND t.sender = lower(btrim(m.from_addr))
          LEFT JOIN LATERAL public.rule_protection(m.mailbox_id, m.id, m.received_at,
              m.thread_id, m.from_addr, m.is_flagged, m.pinned_at, t.sender IS NOT NULL) s ON v_hiding
    )
    SELECT jsonb_build_object(
        'totalScanned', (SELECT count(*) FROM recent),
        'matchCount', count(*),
        'sampleMatches', (SELECT COALESCE(jsonb_agg(h.header ORDER BY h.received_at DESC, h.id DESC), '[]')
            FROM (SELECT * FROM hits ORDER BY received_at DESC, id DESC LIMIT 25) h),
        'hurtMatches', (SELECT COALESCE(jsonb_agg(h.header ORDER BY h.received_at DESC, h.id DESC), '[]')
            FROM (SELECT * FROM hits WHERE hurt ORDER BY received_at DESC, id DESC LIMIT 25) h),
        'hurtCount', count(*) FILTER (WHERE hurt),
        'hurtBreakdown', jsonb_build_object(
            'replied', count(*) FILTER (WHERE replied),
            'marked', count(*) FILTER (WHERE marked),
            'trusted', count(*) FILTER (WHERE trusted),
            'rescued', count(*) FILTER (WHERE rescued)))
      INTO v_summary FROM hits;
    RETURN v_summary;
END;
$$;

REVOKE ALL ON FUNCTION public.admin_transport_replay(jsonb,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.admin_transport_replay(jsonb,jsonb) TO setjoin_worker;

-- Source: sql/reducers/admin_dlp_replay.sql
-- A single statement under the audited org-wide read deadline. Only counts
-- and a closed vocabulary of reasons cross the SQL boundary.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.admin_dlp_replay(
    p_regex_patterns text[], p_keywords text[], p_min_confidence real,
    p_blocked_file_types text[], p_max_attachment_size bigint, p_action text
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_summary jsonb;
    v_pattern text;
    v_files boolean := cardinality(p_blocked_file_types) > 0 OR p_max_attachment_size > 0;
BEGIN
    IF p_action IS NULL OR p_action NOT IN ('block','quarantine','warn','notify_admin')
       OR p_min_confidence IS NULL OR NOT (p_min_confidence BETWEEN 0 AND 1)
       OR p_max_attachment_size IS NULL OR p_max_attachment_size < 0
       OR p_keywords IS NULL OR p_regex_patterns IS NULL OR p_blocked_file_types IS NULL
       OR cardinality(p_keywords) > 100 OR cardinality(p_regex_patterns) > 20
       OR cardinality(p_blocked_file_types) > 100
       OR (NOT v_files AND cardinality(p_keywords) + cardinality(p_regex_patterns) = 0)
       OR EXISTS (SELECT 1 FROM unnest(p_regex_patterns || p_keywords || p_blocked_file_types) term
                   WHERE term IS NULL OR btrim(term) = '' OR length(term) > 1000) THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid DLP policy';
    END IF;
    -- Validate every expression even with no history or an earlier match.
    BEGIN
        FOREACH v_pattern IN ARRAY p_regex_patterns LOOP
            PERFORM '' ~* v_pattern;
        END LOOP;
    EXCEPTION WHEN invalid_regular_expression THEN
        RAISE invalid_regular_expression USING MESSAGE = 'invalid DLP regular expression';
    END;

    WITH recent AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr, m.is_flagged,
               m.pinned_at, m.subject, m.body_text, m.body_html
          FROM public.messages m
         WHERE m.received_at BETWEEN now() - interval '90 days' AND now()
           AND NOT m.is_deleted
           AND public.rule_replay_eligible(m.mailbox_id, m.id, m.received_at, m.is_draft, m.scheduled_at, m.submission_handed_off)
         ORDER BY m.received_at DESC, m.id DESC LIMIT 1000
    ), files AS (
        SELECT m.id, m.received_at,
               jsonb_agg(jsonb_build_object('filename', a.filename, 'size_bytes', a.size_bytes)
                         ORDER BY a.id) AS items
          FROM recent m JOIN public.message_attachments a ON a.message_id = m.id AND a.received_at = m.received_at
         WHERE v_files
         GROUP BY m.id, m.received_at
    ), scored AS MATERIALIZED (
        SELECT m.id, m.mailbox_id, m.received_at, m.thread_id, m.from_addr, m.is_flagged, m.pinned_at,
               public.dlp_candidate_reason(p_regex_patterns, p_keywords, p_min_confidence,
                   p_blocked_file_types, p_max_attachment_size, m.subject, m.body_text,
                   m.body_html, f.items) AS kind
          FROM recent m LEFT JOIN files f ON f.id = m.id AND f.received_at = m.received_at
    ), matched AS MATERIALIZED (
        SELECT * FROM scored WHERE kind IS NOT NULL
    ), trusted AS MATERIALIZED (
        SELECT b.mailbox_id, t.sender
          FROM (SELECT mailbox_id, array_agg(DISTINCT from_addr) AS senders
                  FROM matched WHERE p_action IN ('block','quarantine')
                 GROUP BY mailbox_id) b
         CROSS JOIN LATERAL public.rule_trusted_senders(b.mailbox_id, b.senders) t
    ), hits AS MATERIALIZED (
        SELECT m.kind, s.*, s.replied OR s.marked OR s.trusted OR s.rescued AS hurt
          FROM matched m
          LEFT JOIN trusted t ON t.mailbox_id = m.mailbox_id AND t.sender = lower(btrim(m.from_addr))
          LEFT JOIN LATERAL public.rule_protection(m.mailbox_id, m.id, m.received_at,
              m.thread_id, m.from_addr, m.is_flagged, m.pinned_at, t.sender IS NOT NULL) s ON p_action IN ('block','quarantine')
    ), reasons AS (
        SELECT kind, count(*) AS matches, count(*) FILTER (WHERE hurt) AS collisions
          FROM hits GROUP BY kind
    )
    SELECT jsonb_build_object(
        'totalScanned', (SELECT count(*) FROM recent),
        'matchCount', count(*),
        'hurtCount', count(*) FILTER (WHERE hurt),
        'hurtBreakdown', jsonb_build_object(
            'replied', count(*) FILTER (WHERE replied),
            'marked', count(*) FILTER (WHERE marked),
            'trusted', count(*) FILTER (WHERE trusted),
            'rescued', count(*) FILTER (WHERE rescued)),
        'reasons', (SELECT COALESCE(jsonb_agg(jsonb_build_object('reasonKind', kind,
            'matchCount', matches, 'hurtCount', collisions)
            ORDER BY array_position(ARRAY['regex','keywords','attachment_type','attachment_size'],kind)), '[]')
            FROM reasons))
      INTO v_summary FROM hits;
    RETURN v_summary;
END;
$$;

REVOKE ALL ON FUNCTION public.admin_dlp_replay(text[],text[],real,text[],bigint,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.admin_dlp_replay(text[],text[],real,text[],bigint,text) TO setjoin_worker;

-- Cover the per-sender lookups used by both personal and admin rules.
CREATE INDEX IF NOT EXISTS contacts_rule_addresses_idx ON public.contacts
    USING gin (public.rule_contact_addresses(emails));
CREATE INDEX IF NOT EXISTS user_sender_list_safe_idx ON public.user_sender_list
    (user_id, lower(btrim(sender))) WHERE list_type = 'safe';

INSERT INTO public.schema_migrations(version, applied_at) VALUES (323, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;

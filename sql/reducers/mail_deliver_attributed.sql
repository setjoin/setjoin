-- Evidence is local to this call, including nested groups and duplicate
-- destinations. Only the rule evaluator can supply a discard rule ID.
-- The transport supplies the reverse path separately from From and Sender.
CREATE OR REPLACE FUNCTION public.mail_deliver_attributed_v3(
  p_held_group       BIGINT,
  p_expected_member  BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_from_name       TEXT,
  p_rcpt_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs       JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_sent_at         TIMESTAMPTZ,
  p_spf_result      TEXT,
  p_dkim_result     TEXT,
  p_dmarc_result    TEXT,
  p_spam_score      REAL,
  p_spam_headers    JSONB,
  p_vote_response   TEXT,
  p_crypto_type     TEXT,
  p_is_external       BOOL,
  p_sender_display_name TEXT,
  p_is_name_spoof     BOOL,
  p_depth           INT,
  p_list_id         TEXT,
  p_smime_status        TEXT,
  p_smime_signer_email  TEXT,
  p_smime_signer_cn     TEXT,
  p_smime_issuer_cn     TEXT,
  p_is_encrypted        BOOLEAN, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  -- Attachment-metadata source: the sender's own message (draft id + its
  -- received_at) to copy message_attachments rows FROM, onto THIS delivered
  -- copy's own (message_id, received_at) key. NULL for callers with no such
  -- source (genuine external-inbound SMTP — no prior message_attachments rows
  -- exist to copy from; vacation auto-reply / NDR / DSN system messages).
  p_source_message_id   BIGINT,
  p_source_received_at  TIMESTAMPTZ,
  p_source_mailbox_id bigint,
  p_sender_addr text,
  p_reverse_path text
) RETURNS jsonb SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_mailbox         RECORD;
  v_folder_id       BIGINT;
  v_inbox_tag_id    BIGINT;
  v_spam_tag_id     BIGINT;
  v_message_id      BIGINT;
  v_received_at     TIMESTAMPTZ;
  v_thread_id       TEXT;
  v_imap_uid        BIGINT;
  v_spam_threshold  REAL := 5.0;
  v_member          RECORD;
  v_vacation        jsonb;
  v_domain          TEXT;
  v_is_muted        BOOL := FALSE;
  v_muted_tag_id    BIGINT;
  v_is_first_time   BOOL := TRUE;
  v_group_id        BIGINT;
  v_member_copy     jsonb;
  v_leaves          jsonb[] := '{}';
  v_discard_rule_id bigint;
  v_smtp boolean := NULLIF(current_setting('app.smtp_submission_phase',true),'') IS NOT NULL;
  v_transfer jsonb;
BEGIN
  IF current_user <> 'setjoin_worker' AND NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='Delivery worker required';
  END IF;
  -- 1. Resolve the target mailbox (alias → mailbox, or direct mailbox email)
  SELECT mb.* INTO v_mailbox
  FROM mailboxes mb
  JOIN aliases a ON a.mailbox_id = mb.id
  WHERE lower(a.email) = lower(p_rcpt_addr)
    AND mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';

  IF v_mailbox.id IS NULL THEN
    -- lower(email) match, index-backed by mailboxes_email_lower_idx: a mailbox
    -- stored with any uppercase (the unique index is on lower(email), so mixed
    -- case is allowed) must still be deliverable — case-sensitive '=' left such
    -- addresses silently undeliverable.
    SELECT * INTO v_mailbox FROM mailboxes
    WHERE lower(email) = lower(p_rcpt_addr)
      AND mailbox_lifecycle_delivery_mode(id) <> 'rejecting';
  END IF;

  IF v_mailbox.id IS NULL THEN
    v_domain := split_part(p_rcpt_addr, '@', 2);
    SELECT mb.* INTO v_mailbox
    FROM mailboxes mb
    JOIN domains d ON d.catch_all_mailbox_id = mb.id
    WHERE lower(d.name) = lower(v_domain)
      AND mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';
  END IF;

  IF v_mailbox.id IS NULL THEN
    RAISE EXCEPTION 'no mailbox for %', p_rcpt_addr
      USING ERRCODE = 'BZ007', HINT = jsonb_build_object('type', 'no_mailbox', 'rcpt', p_rcpt_addr)::TEXT;
  END IF;

  -- Check group roots as well as leaves, before recursion or a row lock.
  -- A changed binding is a transaction retry, never a skippable BZ007.
  IF v_smtp THEN
    PERFORM public.smtp_submission_assert_target(v_mailbox.domain_id,v_mailbox.id);
    IF NOT EXISTS (
      SELECT 1 FROM jsonb_array_elements(
        current_setting('app.smtp_submission_reservation')::jsonb->'routes') r
       WHERE (r->>'mailbox_id')::bigint=v_mailbox.id
         AND lower(r->>'addr')=lower(p_rcpt_addr) AND r->>'sender'=lower(p_from_addr)
         AND (r->>'member')::bigint IS NOT DISTINCT FROM p_expected_member
    ) THEN
      RAISE serialization_failure USING MESSAGE='SMTP delivery route changed';
    END IF;
  END IF;

  -- Cycle guard: abort if recursion depth exceeds 10 (max nested groups).
  IF p_depth IS NULL OR p_depth NOT BETWEEN 0 AND 10 THEN
    RAISE EXCEPTION 'delivery_loop: distribution group nesting exceeded max depth';
  END IF;

  -- 1a. Distribution group expansion (detected via satellite table, not type enum)
  SELECT id INTO v_group_id FROM distribution_groups WHERE mailbox_id = v_mailbox.id;

  IF p_expected_member IS NOT NULL AND v_mailbox.id IS DISTINCT FROM p_expected_member THEN
    RAISE serialization_failure USING MESSAGE='Group member binding changed';
  END IF;
  IF p_held_group IS NOT NULL AND p_expected_member IS NULL
     AND v_group_id IS DISTINCT FROM p_held_group THEN
    RAISE EXCEPTION 'held group delivery target changed' USING ERRCODE = 'BZ108';
  END IF;

  IF v_group_id IS NOT NULL THEN
    FOR v_member IN
      SELECT m.mailbox_id AS id FROM expand_group(v_group_id) m ORDER BY m.mailbox_id
    LOOP
      -- Skip only a missing or over-quota mailbox. Journal failures and other
      -- unexpected errors must roll back the entire group delivery.
      BEGIN
        -- Deliver individually to each member's primary email
        v_member_copy := public.mail_deliver_attributed_v3(
          p_held_group, v_member.id,
          p_raw_ref, p_message_id, p_from_addr, p_from_name,
          (SELECT email FROM mailboxes WHERE id = v_member.id),
          p_to_addrs, p_cc_addrs, '[]'::JSONB, p_subject,
          p_in_reply_to, p_references_hdr, p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, p_sent_at,
          p_spf_result, p_dkim_result, p_dmarc_result,
          p_spam_score, p_spam_headers,
          p_vote_response, p_crypto_type,
          p_is_external, p_sender_display_name, p_is_name_spoof,
          p_depth + 1, p_list_id,
          p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn,
          -- SP1: thread encrypted-at-rest flag through to each member copy. Omitting it
          -- defaulted FALSE → members kept CLEARTEXT body cols even when the send was
          -- encrypted (raw_ref ciphertext but plaintext-at-rest body cache leak).
          p_is_encrypted => p_is_encrypted,
          -- Thread the attachment-metadata source through group fan-out too, so a
          -- distribution-group send with attachments doesn't regress the same way.
          p_source_message_id => p_source_message_id,
          p_source_received_at => p_source_received_at,
          p_source_mailbox_id => p_source_mailbox_id, p_sender_addr => p_sender_addr,
          p_reverse_path => p_reverse_path
        );
        IF v_member_copy->>'outcome' = 'expanded' THEN
          v_leaves := v_leaves || ARRAY(SELECT jsonb_array_elements(v_member_copy->'leaves'));
        ELSE
          v_leaves := array_append(v_leaves, v_member_copy);
        END IF;
      EXCEPTION WHEN SQLSTATE 'BZ001' OR SQLSTATE 'BZ007' THEN
        RAISE WARNING 'distribution group % fan-out: delivery to member % skipped: %',
          v_group_id, v_member.id, SQLERRM;
      END;
    END LOOP;
    RETURN jsonb_build_object('outcome','expanded', 'group_id',v_group_id,
                              'envelope_to',p_rcpt_addr, 'leaves',v_leaves);
  END IF;

  -- A later moderation decision has no live SMTP verifier. Never mutate a
  -- protected member or nested vacation destination without its journal.
  -- The approval row is already locked, so this reservation must not wait.
  IF p_held_group IS NOT NULL OR current_setting('app.smtp_moderation_replay',true)='true' THEN
    IF NOT pg_try_advisory_xact_lock(hashtextextended(
         'ews-cutover:'||v_mailbox.domain_id||':'||v_mailbox.id,0)) THEN
      RAISE lock_not_available USING MESSAGE='Moderation cutover reservation busy';
    END IF;
    IF EXISTS (SELECT 1 FROM public.migration_jobs j
                WHERE j.target_mailbox_id=v_mailbox.id AND j.progress ? 'ewsFenceV2')
       OR EXISTS (SELECT 1 FROM public.ews_cutover_heads h WHERE h.mailbox_id=v_mailbox.id) THEN
      RAISE serialization_failure USING MESSAGE='Moderation release requires EWS verification';
    END IF;
  END IF;

  -- Canonical lock order: mailboxes FOR UPDATE before check_quota()/tags/messages/journal.
  PERFORM 1 FROM mailboxes WHERE id = v_mailbox.id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE serialization_failure USING MESSAGE='Delivery mailbox disappeared';
  END IF;
  SELECT mb.* INTO STRICT v_mailbox FROM public.mailboxes mb
   WHERE mb.id=v_mailbox.id AND mb.domain_id=v_mailbox.domain_id
     AND mb.user_id IS NOT DISTINCT FROM v_mailbox.user_id
     AND public.mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';

  -- 2. Quota check (advisory early-exit; atomic enforcement at step 7b)
  IF NOT check_quota(v_mailbox.id, p_size_bytes) THEN
    RAISE EXCEPTION 'mailbox % is over quota', v_mailbox.id
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  -- 3. Spam threshold
  SELECT (value #>> '{}')::REAL INTO v_spam_threshold
  FROM system_config WHERE key = 'spam_threshold';
  v_spam_threshold := coalesce(v_spam_threshold, 5.0);

  -- 4. Target tag (Inbox or Spam) — tag system with exclusivity
  v_inbox_tag_id := get_tag_id('Inbox', v_mailbox.id);
  v_spam_tag_id  := get_tag_id('Spam', v_mailbox.id);

  IF v_inbox_tag_id IS NULL THEN
    RAISE EXCEPTION 'mailbox % has no Inbox tag', v_mailbox.id
      USING ERRCODE = 'BZ008', HINT = jsonb_build_object('type', 'missing_inbox', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  IF v_mailbox.spam_folder_enabled
    AND p_spam_score IS NOT NULL
    AND p_spam_score >= v_spam_threshold THEN
    v_folder_id := COALESCE(v_spam_tag_id, v_inbox_tag_id);
  ELSE
    v_folder_id := v_inbox_tag_id;
  END IF;

  -- 5. Thread ID
  v_thread_id := compute_thread_id(p_message_id, p_in_reply_to, p_references_hdr, v_mailbox.id);

  -- 5b. First-time sender check (skip if feature toggle disabled)
  -- is_first_time defaults to TRUE; set to FALSE if a prior message from
  -- the same from_addr exists in this mailbox.
  IF current_setting('app.skip_external_sender_first_time', true) IS DISTINCT FROM 'true' THEN
    -- messages.from_addr is stored case-preserved (the gateway does not lowercase it),
    -- so compare case-insensitively. Comparing stored case vs lower(p_from_addr) made
    -- every message from a mixed-case sender (e.g. John.Doe@Example.com) look first-time,
    -- firing the external-sender banner every time and defeating its purpose.
    v_is_first_time := NOT EXISTS(
      SELECT 1 FROM messages
      WHERE mailbox_id = v_mailbox.id
        AND lower(from_addr) = lower(p_from_addr)
      LIMIT 1
    );
  END IF;

  -- 5a. Mute / Ignore Conversation (Gmail "Mute"): a muted thread carries the
  -- Muted tag on ≥1 of its messages, applied via Email/set or the mute_thread
  -- rule action in rule_engine.sql. A reply to such a thread skips the Inbox
  -- (auto-archived — step 7 tags it Muted only, no Inbox location), so the
  -- conversation stays quiet but remains in All Mail / search.
  v_muted_tag_id := get_tag_id('Muted', v_mailbox.id);
  IF v_muted_tag_id IS NOT NULL THEN
    v_is_muted := EXISTS(
      SELECT 1 FROM message_tags mt
      JOIN tags t ON t.id = mt.tag_id
      JOIN messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
      WHERE m.thread_id = v_thread_id
        AND m.mailbox_id = v_mailbox.id
        AND t.name = 'Muted'
    );

    -- Breakout: an explicit To/Cc recipient overrides the mute (the reply is
    -- directed at this user, so it should reach the Inbox).
    IF v_is_muted AND EXISTS (
      SELECT 1 FROM jsonb_array_elements(COALESCE(p_to_addrs, '[]'::jsonb)) AS elem
      WHERE lower(btrim(elem->>'email')) = lower(btrim(p_rcpt_addr))
      UNION ALL
      SELECT 1 FROM jsonb_array_elements(COALESCE(p_cc_addrs, '[]'::jsonb)) AS elem
      WHERE lower(btrim(elem->>'email')) = lower(btrim(p_rcpt_addr))
    ) THEN
      v_is_muted := FALSE;
    END IF;
  END IF;

  -- 6. IMAP UID
  v_imap_uid := next_imap_uid_for_tag(v_folder_id);

  -- 7. Insert message (folder_id kept for backward compat, synced by primary tag trigger)
  INSERT INTO messages (
    mailbox_id, folder_id,
    message_id, subject, from_addr, from_name,
    to_addrs, cc_addrs, bcc_addrs,
    in_reply_to, references_hdr,
    body_text, body_html,
    size_bytes, has_attachments,
    thread_id, raw_ref, sent_at,
    spf_result, dkim_result, dmarc_result,
    spam_score, spam_headers,
    vote_response, crypto_type,
    is_external, sender_display_name, sender_addr, is_name_spoof, is_first_time,
    imap_uid, imap_modseq,
    held, received_at,
    list_id,
    smime_status, smime_signer_email, smime_signer_cn, smime_issuer_cn
  ) VALUES (
    v_mailbox.id, v_folder_id,
    p_message_id, p_subject, p_from_addr, p_from_name,
    p_to_addrs, p_cc_addrs, '[]'::JSONB,
    p_in_reply_to, p_references_hdr,
    -- SP1 encrypted-at-rest: store NO cleartext for the encrypted recipient copy.
    -- raw_ref carries the ciphertext; the FTS trigger blanks body_tsv from a NULL
    -- body_text. subject stays (S/MIME headers are unencrypted).
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_text END,
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_html END,
    p_size_bytes, p_has_attachments,
    v_thread_id, p_raw_ref, p_sent_at,
    p_spf_result, p_dkim_result, p_dmarc_result,
    p_spam_score, p_spam_headers,
    -- SP1: tie the at-rest crypto discriminator to the SAME flag that nulls the
    -- body cols (p_is_encrypted) so they can never diverge. Without this the
    -- encrypted recipient copy stored body=NULL but crypto_type=NULL, and the
    -- decrypt-on-read gate (mail_decrypt.go: cryptoType=='smime-encrypted') +
    -- the V029 FTS guard both silently skipped it → blank, unreadable mail.
    -- When NOT encrypted, preserve the inbound-detected p_crypto_type.
    p_vote_response, CASE WHEN p_is_encrypted THEN 'smime-encrypted' ELSE p_crypto_type END,
    p_is_external, p_sender_display_name, p_sender_addr, p_is_name_spoof, v_is_first_time,
    v_imap_uid, COALESCE(v_mailbox.jmap_email_state, 0) + 2,
    v_mailbox.litigation_hold, now(),
    normalize_list_id(p_list_id),
    p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn
  ) RETURNING id, received_at INTO v_message_id, v_received_at;

  -- 7a. Add tag (trigger enforces location exclusivity and updates counters)
  IF v_is_muted THEN
    -- No location tag → All Mail only; add Muted label for tracking
    PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Muted', v_mailbox.id, 'deliver', FALSE);
  ELSE
    PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ,
      CASE WHEN v_folder_id = v_spam_tag_id THEN 'Spam' ELSE 'Inbox' END,
      v_mailbox.id, 'deliver', TRUE);

    -- Focused/Other split: only for a message that actually landed in Inbox
    -- (not Spam). classify_focus (deterministic, first-match-wins) decides; a
    -- TRUE verdict adds the 'Other' tag (absence = Focused). The Other tag's
    -- counters come free from the message_tags counter trigger.
    IF v_folder_id = v_inbox_tag_id
       AND classify_focus(v_mailbox.id, p_from_addr, p_is_external, v_is_first_time, p_list_id) THEN
      PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Other', v_mailbox.id, 'deliver', FALSE);
    END IF;
  END IF;

  -- 7a2. Copy attachment metadata (message_attachments rows) from the source
  -- message (the sender's own draft) onto THIS delivered copy's own (message_id,
  -- received_at) key. jmap_email_get / message_to_jmap_email project attachments
  -- and inlineImages by joining message_attachments on (message_id, received_at)
  -- per copy — without this, a locally-delivered copy (send() → deliver() for a
  -- local recipient) carried has_attachments=TRUE but zero message_attachments
  -- rows: Email/get showed attachments:[] / inlineImages:null and cid: images
  -- rendered as raw text. Mirrors the copy jmap_email_submission_set already does
  -- onto the SENT copy. p_source_message_id is NULL for callers with nothing to
  -- copy from (see the parameter's doc comment above).
  IF p_source_message_id IS NOT NULL AND p_has_attachments THEN
    INSERT INTO message_attachments
      (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
    SELECT v_message_id, v_received_at, ma.blob_sha256, ma.content_type, ma.filename,
           ma.content_id, ma.disposition, ma.size_bytes
    FROM message_attachments ma
    WHERE ma.message_id = p_source_message_id AND ma.received_at = p_source_received_at
      AND EXISTS (SELECT 1 FROM public.messages src WHERE src.id=ma.message_id
        AND src.received_at=ma.received_at AND src.mailbox_id=p_source_mailbox_id);
  END IF;

  -- 7b. Atomic quota enforcement (serialized via row lock, prevents TOCTOU race)
  UPDATE mailboxes
  SET used_bytes = used_bytes + p_size_bytes
  WHERE id = v_mailbox.id
    AND used_bytes + p_size_bytes <= quota_bytes;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'mailbox % is over quota (needed % bytes, available %)',
      v_mailbox.id, p_size_bytes,
      (SELECT quota_bytes - used_bytes FROM mailboxes WHERE id = v_mailbox.id)
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  -- 7c. The domain sum already includes the charge from step 7b.
  DECLARE
    v_domain_quota BIGINT;
    v_domain_used  BIGINT;
  BEGIN
    SELECT d.quota_bytes, COALESCE(SUM(mb.used_bytes), 0)
    INTO v_domain_quota, v_domain_used
    FROM domains d
    LEFT JOIN mailboxes mb ON mb.domain_id = d.id
    WHERE d.id = v_mailbox.domain_id
    GROUP BY d.id, d.quota_bytes;

    IF v_domain_quota IS NOT NULL AND v_domain_used > v_domain_quota THEN
      RAISE EXCEPTION 'domain % is over quota (needed % bytes, available %)',
        v_mailbox.domain_id, p_size_bytes,
        v_domain_quota - v_domain_used + p_size_bytes
        USING ERRCODE = 'BZ009', HINT = jsonb_build_object('type', 'domain_over_quota', 'domain_id', v_mailbox.domain_id)::TEXT;
    END IF;
  END;

  -- 8. Rules (test-isolation GUC only; feature.rules_engine retired in V311)
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    -- Each local leaf gets its own locator before a rule can discard it.
    IF v_smtp AND NULLIF(current_setting('app.smtp_vacation_creates',true),'') IS NULL THEN
      v_transfer := NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb;
    END IF;
    IF v_transfer->'requires_binarymime'='true'::jsonb THEN
      PERFORM set_config('app.smtp_submission_transfer',(v_transfer || jsonb_build_object(
        'rule_target',jsonb_build_array(v_mailbox.id,v_message_id,v_received_at)))::text,true);
    END IF;
    v_discard_rule_id := public.apply_rules_result(
      v_message_id, v_received_at, v_mailbox.id, 'server', FALSE, NULL, NULL, NULL);
    IF v_transfer->'requires_binarymime'='true'::jsonb THEN
      PERFORM set_config('app.smtp_submission_transfer',v_transfer::text,true);
    END IF;
  END IF;

  -- 10. Skip retention tagging for discarded mail. Journal the envelope
  -- even on discard and let enqueue failures abort the transaction.
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true'
     AND v_discard_rule_id IS NULL THEN
    PERFORM tag_retention(v_message_id, v_received_at, v_mailbox.id);
  END IF;
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    PERFORM public.journal_if_policy_matches(
      p_message_id, p_from_addr, p_rcpt_addr, p_raw_ref,
      v_mailbox.domain_id, 'inbound'
    );
  END IF;

  -- 11. Only the transport can supply an eligible return address. Also
  -- suppress rule-discarded or spam-filed mail and high scores on accounts
  -- with the Spam folder disabled.
  IF current_setting('app.skip_vacation', true) IS DISTINCT FROM 'true'
     AND NULLIF(p_reverse_path, '') IS NOT NULL AND p_list_id IS NULL
     AND v_discard_rule_id IS NULL AND v_folder_id IS DISTINCT FROM v_spam_tag_id
     AND (p_spam_score IS NULL OR p_spam_score < v_spam_threshold)
     AND NOT EXISTS (
       SELECT 1 FROM public.message_tags mt JOIN public.tags t ON t.id=mt.tag_id
       WHERE t.mailbox_id=v_mailbox.id AND t.name IN ('Spam','Quarantined')
         AND mt.message_id=v_message_id AND mt.received_at=v_received_at
     ) THEN
    v_vacation := public.mail_vacation_reply(v_mailbox.id,p_reverse_path,p_message_id);
  END IF;

  -- 12. Trace
  PERFORM trace(p_message_id, 'received', p_from_addr, p_rcpt_addr,
    NULL, jsonb_build_object('mailbox_id', v_mailbox.id, 'spam_score', p_spam_score));

  -- 13. Notify & 14. Push intent: skip if an inbound rule 'discard'ed the message
  --     at step 8 (delete_draft_message already emitted the precise 'destroyed' delta).
  IF EXISTS (
    SELECT 1 FROM messages
     WHERE id = v_message_id
       AND received_at = v_received_at
       AND mailbox_id = v_mailbox.id
  ) IS DISTINCT FROM (v_discard_rule_id IS NULL) THEN
    RAISE serialization_failure USING MESSAGE='Delivery result and message presence disagree';
  END IF;
  IF v_discard_rule_id IS NULL THEN
    IF v_smtp THEN
      PERFORM set_config('app.smtp_submission_creates',
        (current_setting('app.smtp_submission_creates')::jsonb || jsonb_build_object(
          'mailbox_id',v_mailbox.id,'message_id',v_message_id,'received_at',v_received_at))::text,true);
    END IF;
    PERFORM notify_state_change(v_mailbox.id, v_folder_id, v_message_id, 'created');

    -- 14. Push intent (QoL #9): enqueue for the mail-push worker when the feature is
    -- ON, the message did not land in Spam, and the thread isn't muted. The worker
    -- (pushjobs) re-checks push_should_notify (prefs / VIP / DND) before dispatching
    -- — this is only the cheap in-txn enqueue. Idempotent per delivered row via
    -- UNIQUE (mailbox_id, message_id).
    IF v_folder_id IS DISTINCT FROM v_spam_tag_id
       AND NOT v_is_muted THEN
      INSERT INTO push_intents (mailbox_id, message_id, received_at)
      VALUES (v_mailbox.id, v_message_id, v_received_at)
      ON CONFLICT (mailbox_id, message_id) DO NOTHING;
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'outcome', CASE WHEN v_discard_rule_id IS NULL THEN 'delivered' ELSE 'discarded' END,
    'envelope_to', p_rcpt_addr,
    'subject_user_id', v_mailbox.user_id, 'subject_mailbox_id', v_mailbox.id,
    'message_id', CASE WHEN v_discard_rule_id IS NULL THEN v_message_id END,
    'received_at', CASE WHEN v_discard_rule_id IS NULL THEN v_received_at END,
    'discard', CASE WHEN v_discard_rule_id IS NOT NULL THEN jsonb_build_object(
      'rule_id', v_discard_rule_id, 'message_id', v_message_id, 'received_at', v_received_at) END)
    || CASE WHEN v_vacation IS NULL THEN '{}'::jsonb
            ELSE jsonb_build_object('vacation',v_vacation) END;
END;
$$ LANGUAGE plpgsql;

ALTER FUNCTION public.mail_deliver_attributed_v3(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_deliver_attributed_v3(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.mail_deliver_attributed_v3(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text,text) TO setjoin_worker;

-- Legacy callers, including local system notices, carry no reverse path.
-- A visible From or Sender header never authorizes an automatic reply.
CREATE OR REPLACE FUNCTION public.mail_deliver_attributed_v2(
  p_held_group       BIGINT,
  p_expected_member  BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_from_name       TEXT,
  p_rcpt_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs       JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_sent_at         TIMESTAMPTZ,
  p_spf_result      TEXT,
  p_dkim_result     TEXT,
  p_dmarc_result    TEXT,
  p_spam_score      REAL,
  p_spam_headers    JSONB,
  p_vote_response   TEXT,
  p_crypto_type     TEXT,
  p_is_external       BOOL,
  p_sender_display_name TEXT,
  p_is_name_spoof     BOOL,
  p_depth           INT,
  p_list_id         TEXT,
  p_smime_status        TEXT,
  p_smime_signer_email  TEXT,
  p_smime_signer_cn     TEXT,
  p_smime_issuer_cn     TEXT,
  p_is_encrypted        BOOLEAN, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  p_source_message_id   BIGINT,
  p_source_received_at  TIMESTAMPTZ,
  p_source_mailbox_id bigint,
  p_sender_addr text
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN public.mail_deliver_attributed_v3(
    p_held_group, p_expected_member, p_raw_ref, p_message_id,
    p_from_addr, p_from_name, p_rcpt_addr, p_to_addrs,
    p_cc_addrs, p_bcc_addrs, p_subject, p_in_reply_to,
    p_references_hdr, p_body_text, p_body_html, p_size_bytes,
    p_has_attachments, p_sent_at, p_spf_result, p_dkim_result,
    p_dmarc_result, p_spam_score, p_spam_headers, p_vote_response,
    p_crypto_type, p_is_external, p_sender_display_name, p_is_name_spoof,
    p_depth, p_list_id, p_smime_status, p_smime_signer_email,
    p_smime_signer_cn, p_smime_issuer_cn, p_is_encrypted, p_source_message_id,
    p_source_received_at, p_source_mailbox_id, p_sender_addr, NULL);
END;
$$;
ALTER FUNCTION public.mail_deliver_attributed_v2(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_deliver_attributed_v2(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.mail_deliver_attributed_v2(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) TO setjoin_worker;

-- Keep legacy scalar callers on the same delivery path.
-- Held replay requires a surviving copy. Other callers can correlate a destroyed delta by ID.
CREATE OR REPLACE FUNCTION public.mail_deliver_attributed(
  p_held_group       BIGINT,
  p_expected_member  BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_from_name       TEXT,
  p_rcpt_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs       JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_sent_at         TIMESTAMPTZ,
  p_spf_result      TEXT,
  p_dkim_result     TEXT,
  p_dmarc_result    TEXT,
  p_spam_score      REAL,
  p_spam_headers    JSONB,
  p_vote_response   TEXT,
  p_crypto_type     TEXT,
  p_is_external       BOOL,
  p_sender_display_name TEXT,
  p_is_name_spoof     BOOL,
  p_depth           INT,
  p_list_id         TEXT,
  p_smime_status        TEXT,
  p_smime_signer_email  TEXT,
  p_smime_signer_cn     TEXT,
  p_smime_issuer_cn     TEXT,
  p_is_encrypted        BOOLEAN, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  p_source_message_id   BIGINT,
  p_source_received_at  TIMESTAMPTZ,
  p_source_mailbox_id bigint,
  p_sender_addr text
) RETURNS BIGINT SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
  v_survivor bigint;
BEGIN
  v_result := public.mail_deliver_attributed_v2(
    p_held_group, p_expected_member, p_raw_ref, p_message_id,
    p_from_addr, p_from_name, p_rcpt_addr, p_to_addrs,
    p_cc_addrs, p_bcc_addrs, p_subject, p_in_reply_to,
    p_references_hdr, p_body_text, p_body_html, p_size_bytes,
    p_has_attachments, p_sent_at, p_spf_result, p_dkim_result,
    p_dmarc_result, p_spam_score, p_spam_headers, p_vote_response,
    p_crypto_type, p_is_external, p_sender_display_name, p_is_name_spoof,
    COALESCE(p_depth,0), p_list_id, p_smime_status, p_smime_signer_email,
    p_smime_signer_cn, p_smime_issuer_cn, p_is_encrypted, p_source_message_id,
    p_source_received_at, p_source_mailbox_id, p_sender_addr);
  IF v_result->>'outcome' = 'expanded' THEN
    IF p_held_group IS NOT NULL THEN
      SELECT (leaf->>'message_id')::bigint INTO v_survivor
        FROM jsonb_array_elements(v_result->'leaves') WITH ORDINALITY AS l(leaf, ord)
       WHERE leaf->>'outcome' = 'delivered' ORDER BY ord DESC LIMIT 1;
    END IF;
    RETURN v_survivor;
  END IF;
  RETURN CASE WHEN p_held_group IS NOT NULL THEN (v_result->>'message_id')::bigint
              ELSE COALESCE(v_result->>'message_id', v_result#>>'{discard,message_id}')::bigint END;
END;
$$ LANGUAGE plpgsql;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text) TO setjoin_worker;

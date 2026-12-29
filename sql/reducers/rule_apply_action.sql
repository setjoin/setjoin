-- TRUE means the action was admitted, including an idempotent repeat.
-- Suppression is decided here, beside each action, for every caller.
CREATE OR REPLACE FUNCTION public.rule_apply_action(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_action      JSONB,
  p_rule_id     BIGINT,
  p_organize_only BOOLEAN
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_type      TEXT := p_action->>'type';
  v_params    JSONB := p_action->'params';
  v_folder_id      BIGINT;
  v_forward_to     TEXT;
  v_smtp_transfer  JSONB;
  v_was_primary    BOOLEAN;
  v_location_count BIGINT;
  v_muted_tag_id   BIGINT;
  v_muted_added    BOOLEAN := FALSE;
  v_email_state    BIGINT;
BEGIN
  -- Retro sweep (organize_only) must NOT re-fire send-time actions: forward_to /
  -- redirect / bcc queue or mutate the outbound recipient set, add_header /
  -- append_footer inject into outbound MIME — replaying any of them over
  -- historical mail would mass re-send. Organize actions (move_to / flag /
  -- mark_read / categorize / archive / mute_thread / delete / discard) reshape only
  -- the local mailbox and still run. Single root-cause guard in the shared reducer
  -- (all callers route through here), not a fork.
  IF p_organize_only AND v_type IN ('forward_to','redirect','bcc','append_footer','add_header') THEN
    RETURN FALSE;
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  CASE v_type

    WHEN 'move_to' THEN
      SELECT id INTO v_folder_id FROM tags
      WHERE mailbox_id = p_mailbox_id
        AND name = COALESCE(NULLIF(v_params->>'folder', ''), NULLIF(v_params->>'role', ''))
      LIMIT 1;
      IF v_folder_id IS NULL THEN
        RETURN FALSE;
      END IF;
      PERFORM transition_message_location(
        p_message_id, p_received_at,
        (SELECT name FROM tags WHERE id = v_folder_id AND mailbox_id = p_mailbox_id),
        p_mailbox_id, 'rule');

    WHEN 'archive', 'mute_thread' THEN
      -- Check target tag existence before locking/removing the location tag so a
      -- missing Muted tag fails closed without partial archival.
      IF v_type = 'mute_thread' THEN
        SELECT id INTO v_muted_tag_id FROM tags
        WHERE mailbox_id = p_mailbox_id AND name = 'Muted';
        IF v_muted_tag_id IS NULL THEN
          RETURN FALSE;
        END IF;
      END IF;

      -- The shared KEY SHARE above remains compatible with a second archiver.
      -- Serialize membership changes before locking the exact message.
      PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;
      PERFORM 1 FROM messages
       WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id
       FOR NO KEY UPDATE;
      IF NOT FOUND THEN
        RETURN FALSE;
      END IF;

      WITH removed AS (
        DELETE FROM message_tags mt USING tags t, messages m
         WHERE mt.tag_id = t.id AND t.mailbox_id = p_mailbox_id AND t.exclusive_group = 'location'
           AND m.id = p_message_id AND m.received_at = p_received_at AND m.mailbox_id = p_mailbox_id
           AND mt.message_id = m.id AND mt.received_at = m.received_at
        RETURNING mt.tag_id, mt.is_primary
      )
      SELECT count(*), min(tag_id), bool_or(is_primary)
        INTO v_location_count, v_folder_id, v_was_primary FROM removed;
      IF v_location_count > 1 THEN
        RAISE EXCEPTION 'message % carries % location tags (expected <=1)', p_message_id, v_location_count
          USING ERRCODE = 'BZ035',
                HINT = jsonb_build_object('type', 'location_invariant_violation',
                                          'message_id', p_message_id, 'count', v_location_count)::text;
      END IF;

      IF v_type = 'mute_thread' THEN
        -- Skip INSERT when Muted already exists under the mailbox lock so the
        -- BEFORE INSERT UID trigger never creates an orphan UID ledger row.
        IF NOT EXISTS (
          SELECT 1 FROM message_tags mt
           WHERE mt.message_id = p_message_id
             AND mt.received_at = p_received_at
             AND mt.tag_id = v_muted_tag_id
        ) THEN
          INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
          VALUES (p_message_id, p_received_at, v_muted_tag_id, 'rule', FALSE)
          ON CONFLICT (message_id, received_at, tag_id) DO NOTHING;
          v_muted_added := FOUND;
        END IF;
        IF v_location_count = 0 AND NOT v_muted_added THEN
          RETURN TRUE;
        END IF;
      ELSIF v_location_count = 0 THEN
        RETURN TRUE;
      END IF;

      -- Match Email/set's choice among surviving labels without reallocating
      -- their IMAP membership UIDs or replacing snooze and provenance fields.
      IF v_was_primary THEN
        UPDATE message_tags mt SET is_primary = TRUE
         WHERE (mt.message_id, mt.received_at, mt.tag_id) = (
           SELECT s.message_id, s.received_at, s.tag_id
             FROM message_tags s
             JOIN tags t ON t.id = s.tag_id AND t.mailbox_id = p_mailbox_id
             JOIN messages m ON m.id = s.message_id AND m.received_at = s.received_at
            WHERE m.id = p_message_id AND m.received_at = p_received_at AND m.mailbox_id = p_mailbox_id
            ORDER BY s.is_primary DESC, s.tag_id LIMIT 1
         ) AND NOT mt.is_primary;
      END IF;
      v_email_state := notify_state_change(
        p_mailbox_id, COALESCE(v_folder_id, v_muted_tag_id), p_message_id, 'updated');
      IF v_folder_id IS NOT NULL AND v_muted_added AND v_email_state IS NOT NULL THEN
        UPDATE tags
           SET imap_modseq = GREATEST(COALESCE(imap_modseq, 0), GREATEST(v_email_state, 0) + 1)
         WHERE id = v_muted_tag_id
           AND mailbox_id = p_mailbox_id;
      END IF;

    WHEN 'flag' THEN
      UPDATE messages SET is_flagged = TRUE
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;
      -- Mailbox-wide change (no single tag) → bump email state and push.
      PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    WHEN 'mark_read' THEN
      DECLARE
        v_already_read BOOL;
      BEGIN
        SELECT is_read INTO v_already_read FROM messages
        WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
        UPDATE messages SET is_read = TRUE
        WHERE id = p_message_id AND received_at = p_received_at
          AND mailbox_id = p_mailbox_id;
        -- Adjust tag unread counts for all tags on this message. The per-tag
        -- jmap_state bump here is the counter side (orthogonal to the
        -- mailbox-level email-state bump done by notify_state_change below).
        IF NOT v_already_read THEN
          UPDATE tags SET
            unread_count = GREATEST(0, unread_count - 1),
            jmap_state = jmap_state + 1
          WHERE mailbox_id = p_mailbox_id AND id IN (
            SELECT tag_id FROM message_tags
            WHERE message_id = p_message_id AND received_at = p_received_at
          );
        END IF;
      END;
      -- Mailbox-wide change (read flag) → bump email state and push.
      PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    WHEN 'categorize' THEN
      UPDATE messages SET
        categories = array_append(categories, v_params->>'category')
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND NOT (v_params->>'category' = ANY(categories));
      -- Mailbox-wide change → bump email state and push only if row changed.
      IF FOUND THEN
        PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');
      END IF;

    WHEN 'delete' THEN
      -- Move to Trash + notify consolidated into the single location seam (it
      -- resolves the Trash tag id and emits the one notify_state_change).
      PERFORM transition_message_location(p_message_id, p_received_at, 'Trash', p_mailbox_id, 'rule');

    WHEN 'discard' THEN
      IF NOT (SELECT litigation_hold FROM mailboxes WHERE id = p_mailbox_id) THEN
        BEGIN
          PERFORM delete_draft_message(p_message_id, p_received_at, p_mailbox_id);
        EXCEPTION WHEN SQLSTATE 'BZ015' THEN
          -- A hold can veto deletion after tag removal. Roll back only the
          -- discard so an accepted forward survives, as for a mailbox hold.
          RETURN FALSE;
        END;
      ELSE
        RETURN FALSE;
      END IF;

    WHEN 'forward_to' THEN
      v_forward_to := v_params->>'address';
      IF NOT rule_forwarding_address_valid(v_params->'address') THEN
        RAISE invalid_parameter_value USING MESSAGE = 'invalid forwarding recipient';
      END IF;

      -- Rules run before the surviving-copy list is recorded. Only a new
      -- matching object in this dispatch can inherit the transfer requirement.
      IF current_setting('app.smtp_submission_phase',true) IN ('dispatch','replay')
         AND NULLIF(current_setting('app.smtp_vacation_creates',true),'') IS NULL
         AND p_received_at=transaction_timestamp() AND public.rls_caller_is_privileged() THEN
        v_smtp_transfer := NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb;
        IF v_smtp_transfer IS NOT NULL THEN
          PERFORM public.smtp_submission_assert_target(m.domain_id,m.id)
            FROM public.mailboxes m WHERE m.id=p_mailbox_id;
        END IF;
      END IF;

      -- Queue a copy for forwarding via the outbound SMTP pipeline.
      -- LINK-PROTECT rail (security correctness): the stored raw_ref body of an
      -- inbound message has had external URLs rewritten to the RECIPIENT's
      -- /link-protect?token=… redirects, which (a) are broken for the forward
      -- target and (b) leak the recipient mailbox_id + message_id encoded in the
      -- HMAC token. forward_unwrap_links=TRUE makes SMTP egress un-rewrite those
      -- tokens back to the original URLs before signing/transmission, so the
      -- forwarded copy never re-emits the recipient's protected redirects.
      INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status, forward_unwrap_links,
                                  requires_binarymime)
      SELECT message_id,
             'noreply-forward@' || COALESCE(
               (SELECT name FROM domains WHERE is_primary = TRUE LIMIT 1),
               (SELECT name FROM domains WHERE is_local = TRUE LIMIT 1),
               'localhost'
             ),
             ARRAY[v_forward_to],
             raw_ref,
             'pending',
             TRUE,
             CASE WHEN v_smtp_transfer IS NULL THEN false ELSE
               v_smtp_transfer = jsonb_build_object(
                 'xid',pg_current_xact_id_if_assigned()::text,'raw_ref',raw_ref,
                 'message_id',message_id,'requires_binarymime',true,
                 'rule_target',jsonb_build_array(p_mailbox_id,p_message_id,p_received_at)) END
      FROM messages
      WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id
        AND raw_ref ~ '[^[:space:]]';
      IF NOT FOUND THEN
        RAISE no_data_found USING MESSAGE = 'forwarding source message or raw data unavailable';
      END IF;

    WHEN 'add_header' THEN
      -- Stored as metadata; Go SMTP layer injects into outbound messages.
      UPDATE messages SET spam_headers =
        coalesce(spam_headers,'{}') || jsonb_build_object(
          'X-Rule-' || p_rule_id::TEXT, v_params->>'value')
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;

    WHEN 'bcc' THEN
      -- Silent copy: appended to bcc_addrs — never a visible header (that's the
      -- definition of BCC). Mirrors the existing per-identity auto-BCC in
      -- send.sql (the "Auto-BCC" step); send() re-reads bcc_addrs from this row
      -- right after apply_rules() so a rule-added BCC reaches the real outbound
      -- recipient set (SMTP envelope RCPT TO / local deliver() fan-out), not
      -- just this row. Deduped so a stacked/repeated bcc action targeting the
      -- same address doesn't add it twice.
      UPDATE messages SET bcc_addrs =
        COALESCE(bcc_addrs, '[]'::JSONB) || jsonb_build_array(
          jsonb_build_object('email', lower(v_params->>'address')))
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND NOT COALESCE(bcc_addrs, '[]'::JSONB) @> jsonb_build_array(
          jsonb_build_object('email', lower(v_params->>'address')));

    WHEN 'append_footer' THEN
      -- Disclaimer/footer append. Idempotent (skips if the exact text is
      -- already present, so stacked footer actions append once) — same guard
      -- style as the identity-signature append in send.sql. Reaches the Sent
      -- copy, any local recipient's stored copy, and JMAP body rendering
      -- (message_to_jmap_email reads body_text/body_html directly). KNOWN
      -- CEILING (ponytail): this does NOT rewrite the wire raw_ref MIME blob,
      -- so an externally-SMTP-relayed recipient's own mail client (or this
      -- server's IMAP FETCH, which serves raw_ref verbatim) will not see it —
      -- the same pre-existing gap the identity-signature append already has.
      -- Upgrade path if wire-level disclaimer injection becomes a real need:
      -- Go-side raw_ref MIME rewrite in the outbound worker, mirroring the
      -- existing link-protect-unwrap/DKIM-sign step (internal/smtp/outbound.go).
      -- SP1: skipped entirely on the encrypted-at-rest path (crypto_type =
      -- 'smime-encrypted') — body_text/body_html are NULL by design there
      -- (raw_ref carries the ciphertext); appending would inject a cleartext
      -- footer into a column that must stay NULL.
      UPDATE messages SET
        body_text = CASE
          WHEN COALESCE(body_text,'') LIKE '%' || (v_params->>'text') || '%' THEN body_text
          ELSE COALESCE(body_text,'') || E'\n\n' || (v_params->>'text')
        END,
        body_html = CASE
          WHEN body_html IS NULL THEN NULL
          WHEN body_html LIKE '%' || replace(v_params->>'text', E'\n', '<br>') || '%' THEN body_html
          ELSE body_html || '<br><br>' || replace(v_params->>'text', E'\n', '<br>')
        END
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND crypto_type IS DISTINCT FROM 'smime-encrypted';
      RETURN FOUND;

    WHEN 'redirect' THEN
      -- Exchange-parity semantics: REDIRECT REPLACES the recipient set (to/cc/
      -- bcc all become just the redirect target) — the original addressee is
      -- never notified (no bounce, no forward-marker; their copy is simply
      -- never queued/delivered). This differs deliberately from forward_to,
      -- which ADDS a copy alongside normal delivery. send() re-reads to/cc/
      -- bcc_addrs from this row right after apply_rules() so the replacement
      -- reaches the real outbound recipient set.
      -- Loop protection: no new primitive is needed. Unlike distribution-group
      -- expansion (deliver()'s p_depth recursion guard, capped at 10), redirect
      -- fires once per send() call and does not re-invoke apply_rules against
      -- the new target — there is nothing here that can recurse within a
      -- single send.
      UPDATE messages SET
        to_addrs = jsonb_build_array(jsonb_build_object('email', lower(v_params->>'address'))),
        cc_addrs = '[]'::JSONB,
        bcc_addrs = '[]'::JSONB
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;

    ELSE
      RAISE WARNING 'rule_engine: unknown action type % for rule_id=%', p_action, p_rule_id;
      RETURN FALSE;
  END CASE;
  RETURN TRUE;
END;
$$;
REVOKE ALL ON FUNCTION public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean)
  TO setjoin_app, setjoin_worker;

-- deliver_group_vacation.sql: Phase 6 patches for deliver().
-- Adds distribution group expansion and vacation auto-reply.

-- Preserve the installed signature, defaults and scalar result for live delivery.
-- audit: EXEMPT delegates to the inbound transport reducer
CREATE OR REPLACE FUNCTION deliver(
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
  p_vote_response   TEXT DEFAULT NULL,
  p_crypto_type     TEXT DEFAULT NULL,
  p_is_external       BOOL DEFAULT FALSE,
  p_sender_display_name TEXT DEFAULT NULL,
  p_is_name_spoof     BOOL DEFAULT FALSE,
  p_depth           INT DEFAULT 0,
  p_list_id         TEXT DEFAULT NULL,
  p_smime_status        TEXT DEFAULT NULL,
  p_smime_signer_email  TEXT DEFAULT NULL,
  p_smime_signer_cn     TEXT DEFAULT NULL,
  p_smime_issuer_cn     TEXT DEFAULT NULL,
  p_is_encrypted        BOOLEAN DEFAULT FALSE, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  -- Attachment-metadata source: the sender's own message (draft id + its
  -- received_at) to copy message_attachments rows FROM, onto THIS delivered
  -- copy's own (message_id, received_at) key. NULL for callers with no such
  -- source (genuine external-inbound SMTP — no prior message_attachments rows
  -- exist to copy from; vacation auto-reply / NDR / DSN system messages).
  p_source_message_id   BIGINT DEFAULT NULL,
  p_source_received_at  TIMESTAMPTZ DEFAULT NULL
) RETURNS BIGINT AS $$
BEGIN
  RETURN public.deliver_internal(NULL, NULL,
    p_raw_ref, p_message_id, p_from_addr, p_from_name,
    p_rcpt_addr, p_to_addrs, p_cc_addrs, p_bcc_addrs,
    p_subject, p_in_reply_to, p_references_hdr, p_body_text,
    p_body_html, p_size_bytes, p_has_attachments, p_sent_at,
    p_spf_result, p_dkim_result, p_dmarc_result, p_spam_score,
    p_spam_headers, p_vote_response, p_crypto_type, p_is_external,
    p_sender_display_name, p_is_name_spoof, p_depth, p_list_id,
    p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn,
    p_is_encrypted, p_source_message_id, p_source_received_at);
END;
$$ LANGUAGE plpgsql;

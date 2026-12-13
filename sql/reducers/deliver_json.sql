-- Shared mapping for SMTP delivery and held-message replay. The held group
-- is supplied by the decision reducer, never by the JSON envelope.
CREATE OR REPLACE FUNCTION public.deliver_json_internal(p_params JSONB, p_held_group bigint)
RETURNS BIGINT LANGUAGE sql SECURITY INVOKER AS $$
  SELECT public.deliver_internal(p_held_group, NULL,
    p_params->>'p_raw_ref',
    p_params->>'p_message_id',
    p_params->>'p_from_addr',
    p_params->>'p_from_name',
    p_params->>'p_rcpt_addr',
    p_params->'p_to_addrs',
    p_params->'p_cc_addrs',
    p_params->'p_bcc_addrs',
    p_params->>'p_subject',
    p_params->>'p_in_reply_to',
    p_params->>'p_references_hdr',
    p_params->>'p_body_text',
    p_params->>'p_body_html',
    (p_params->>'p_size_bytes')::bigint,
    (p_params->>'p_has_attachments')::boolean,
    (p_params->>'p_sent_at')::timestamptz,
    p_params->>'p_spf_result',
    p_params->>'p_dkim_result',
    p_params->>'p_dmarc_result',
    (p_params->>'p_spam_score')::real,
    p_params->'p_spam_headers',
    p_params->>'p_vote_response',
    p_params->>'p_crypto_type',
    (p_params->>'p_is_external')::boolean,
    p_params->>'p_sender_display_name',
    (p_params->>'p_is_name_spoof')::boolean,
    CASE WHEN p_held_group IS NOT NULL THEN 0 ELSE (p_params->>'p_depth')::int END,
    p_params->>'p_list_id',
    p_params->>'p_smime_status',
    p_params->>'p_smime_signer_email',
    p_params->>'p_smime_signer_cn',
    p_params->>'p_smime_issuer_cn'
  );
$$;

CREATE OR REPLACE FUNCTION deliver_json(p_params JSONB) RETURNS BIGINT
LANGUAGE sql AS $$
  SELECT public.deliver_json_internal(p_params, NULL);
$$;

CREATE OR REPLACE FUNCTION public.mail_source_fingerprint(
  p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz, p_reply_header text
) RETURNS text LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
SELECT encode(sha256(convert_to(jsonb_build_array(m.id,extract(epoch FROM m.received_at),
  m.mailbox_id,m.message_id,m.from_addr,m.subject,m.to_addrs,m.cc_addrs,m.bcc_addrs,
  p_reply_header,m.references_hdr,m.body_text,m.body_html,m.crypto_type,m.raw_ref,m.has_attachments,
  (SELECT jsonb_agg(jsonb_build_array(a.blob_sha256,a.filename,a.content_type,
     a.content_id,a.disposition,a.size_bytes) ORDER BY a.id)
     FROM public.message_attachments a WHERE a.message_id=m.id AND a.received_at=m.received_at)
)::text,'UTF8')),'hex')
FROM public.messages m WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id
  AND m.received_at=p_received_at AND NOT m.is_deleted
$$;

CREATE OR REPLACE FUNCTION public.mail_source_fingerprint(
  p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz
) RETURNS text LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
SELECT public.mail_source_fingerprint(m.mailbox_id,m.id,m.received_at,m.in_reply_to)
FROM public.messages m WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id
  AND m.received_at=p_received_at AND NOT m.is_deleted
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_source_fingerprint(bigint,bigint,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_source_fingerprint(bigint,bigint,timestamptz) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_source_fingerprint(bigint,bigint,timestamptz) TO setjoin_worker;
ALTER FUNCTION public.mail_source_fingerprint(bigint,bigint,timestamptz,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_source_fingerprint(bigint,bigint,timestamptz,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_source_fingerprint(bigint,bigint,timestamptz,text) TO setjoin_worker;

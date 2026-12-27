CREATE OR REPLACE FUNCTION public.mail_inline_prepare(
  p_mailbox_id bigint, p_user_id bigint, p_creation jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_email jsonb := p_creation->'inlineEmail';
  v_identity jsonb;
  v_part jsonb;
  v_parts jsonb := '[]';
  v_size bigint;
  v_raw text;
  v_text text := COALESCE(v_email#>>'{bodyValues,text,value}','');
  v_html text := v_email#>>'{bodyValues,html,value}';
  v_boundary text := 'sj-'||gen_random_uuid()::text;
  v_mid text := '<'||gen_random_uuid()::text||'@mailserver>';
  v_to text;
  v_cc text;
BEGIN
  IF jsonb_typeof(v_email) IS DISTINCT FROM 'object'
     OR p_creation-ARRAY['inlineEmail','delegateMode','sendAt','onSendUndoWindowSeconds'] <> '{}'
     OR v_email-ARRAY['from','to','cc','bcc','subject','bodyValues','attachments'] <> '{}'
     OR COALESCE(p_creation->>'delegateMode','') NOT IN ('send_as','send_on_behalf')
     OR jsonb_array_length(v_email->'from') IS DISTINCT FROM 1
     OR jsonb_array_length(v_email->'attachments')>100 THEN
    RAISE EXCEPTION 'Invalid inline submission' USING ERRCODE='BZ301';
  END IF;
  IF (p_creation ? 'sendAt' AND (
        jsonb_typeof(p_creation->'sendAt') <> 'string'
        OR p_creation->>'sendAt' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$'
        OR NOT pg_input_is_valid(p_creation->>'sendAt','timestamptz')))
     OR (p_creation ? 'onSendUndoWindowSeconds' AND (
        jsonb_typeof(p_creation->'onSendUndoWindowSeconds') <> 'number'
        OR p_creation->>'onSendUndoWindowSeconds' !~ '^[0-9]+$'
        OR NOT pg_input_is_valid(p_creation->>'onSendUndoWindowSeconds','integer'))) THEN
    RAISE EXCEPTION 'Invalid scheduling fields' USING ERRCODE='BZ301';
  END IF;
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,
    v_email#>>'{from,0,email}',p_creation->>'delegateMode',false);
  FOR v_part IN SELECT value FROM jsonb_array_elements(v_email->'attachments') LOOP
    IF jsonb_typeof(v_part->'size') IS DISTINCT FROM 'number'
       OR v_part->>'size' !~ '^[0-9]+$' OR NOT pg_input_is_valid(v_part->>'size','bigint')
       OR (v_part ?| ARRAY['sourceMessageId','sourceReceivedAt'] AND (
         COALESCE(v_part->>'sourceMessageId','') !~ '^[1-9][0-9]*$'
         OR NOT pg_input_is_valid(v_part->>'sourceMessageId','bigint')
         OR COALESCE(v_part->>'sourceReceivedAt','') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$'
         OR NOT pg_input_is_valid(v_part->>'sourceReceivedAt','timestamptz'))) THEN
      RAISE EXCEPTION 'Invalid attachment size or source key' USING ERRCODE='BZ301';
    END IF;
    SELECT b.size_bytes INTO v_size FROM public.blobs b WHERE b.sha256=v_part->>'blobId'
      AND (public.blob_uploaded_by(p_user_id,b.sha256) OR (
        public.mail_attachment_readable(b.sha256,p_user_id,p_mailbox_id)
        AND EXISTS (SELECT 1 FROM public.messages src
          JOIN public.message_attachments ma ON (ma.message_id,ma.received_at)=(src.id,src.received_at)
          WHERE src.mailbox_id=p_mailbox_id AND NOT src.is_deleted AND ma.blob_sha256=b.sha256
            AND src.id=(v_part->>'sourceMessageId')::bigint
            AND src.received_at=(v_part->>'sourceReceivedAt')::timestamptz)));
    IF NOT FOUND OR v_size IS DISTINCT FROM (v_part->>'size')::bigint THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    IF COALESCE(v_part->>'disposition','attachment') NOT IN ('attachment','inline')
       OR COALESCE(v_part->>'type','') ~ '[[:cntrl:]]' OR COALESCE(v_part->>'cid','') ~ '[[:cntrl:]]'
       OR COALESCE(v_part->>'name','') ~ '[[:cntrl:]]' THEN
      RAISE EXCEPTION 'Invalid MIME metadata' USING ERRCODE='BZ301';
    END IF;
    v_parts := v_parts||jsonb_build_object('blob_sha256',v_part->>'blobId','size_bytes',v_size,
      'content_type',COALESCE(v_part->>'type','application/octet-stream'),
      'filename',COALESCE(v_part->>'name','attachment'),'content_id',COALESCE(v_part->>'cid',''),
      'disposition',COALESCE(v_part->>'disposition','attachment'));
  END LOOP;
  SELECT string_agg(public.email_header_value(value->>'email'),', ') INTO v_to FROM jsonb_array_elements(v_email->'to');
  SELECT string_agg(public.email_header_value(value->>'email'),', ') INTO v_cc FROM jsonb_array_elements(v_email->'cc');
  v_raw := 'Message-ID: '||v_mid||E'\r\nDate: '||to_char(now() AT TIME ZONE 'UTC','Dy, DD Mon YYYY HH24:MI:SS +0000')||E'\r\n'
    ||'Subject: '||public.email_header_value(COALESCE(v_email->>'subject',''))||E'\r\n'
    ||COALESCE('To: '||v_to||E'\r\n','')||COALESCE('Cc: '||v_cc||E'\r\n','')||E'MIME-Version: 1.0\r\n';
  IF v_html IS NULL THEN
    v_raw := v_raw||E'Content-Type: text/plain; charset=utf-8\r\n\r\n'||v_text;
  ELSE
    v_raw := v_raw||'Content-Type: multipart/alternative; boundary="'||v_boundary||E'"\r\n\r\n--'
      ||v_boundary||E'\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'||v_text||E'\r\n--'
      ||v_boundary||E'\r\nContent-Type: text/html; charset=utf-8\r\n\r\n'||v_html||E'\r\n--'||v_boundary||'--';
  END IF;
  RETURN jsonb_build_object('authority',v_identity,'attachments',v_parts,'message_id',v_mid,
    'raw_ref',public.mail_render_wire(v_raw,v_identity),'input',encode(sha256(convert_to(p_creation::text,'UTF8')),'hex'));
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_inline_prepare(bigint,bigint,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_inline_prepare(bigint,bigint,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_inline_prepare(bigint,bigint,jsonb) TO setjoin_worker;

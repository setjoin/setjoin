-- Called after the recipient mailbox FOR UPDATE and the delivery verdict.
-- The function-local setting carries only surviving locators back from send().
-- SET LOCAL changes inside the call unwind on return, also on an exception.
CREATE OR REPLACE FUNCTION public.mail_vacation_reply(
  p_mailbox_id bigint, p_reverse_path text, p_message_id text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public SET app.smtp_vacation_creates = '[]' AS $$
DECLARE
  v_vacation public.vacation_settings%ROWTYPE;
  v_from text;
  v_internal boolean;
  v_subject text;
  v_encoded_subject text;
  v_text text;
  v_html text;
  v_parent text;
  v_id text;
  v_boundary text;
  v_raw text;
  v_sent bigint;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='Delivery worker required';
  END IF;

  -- The same lock also serializes the rolling window across a change of
  -- start date or midnight. The key includes vacation_start for retention.
  SELECT m.email INTO v_from FROM public.mailboxes m
   WHERE m.id=p_mailbox_id AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
   FOR UPDATE;
  IF NOT FOUND OR NULLIF(p_reverse_path,'') IS NULL
     OR octet_length(p_reverse_path)>254 OR octet_length(v_from)>254
     OR public.rule_forwarding_address_valid(to_jsonb(p_reverse_path)) IS NOT TRUE
     OR public.rule_forwarding_address_valid(to_jsonb(v_from)) IS NOT TRUE
     -- send() routes by the one @ separator. A quoted @ is ambiguous there.
     OR p_reverse_path LIKE '%@%@%' OR v_from LIKE '%@%@%' THEN
    RETURN NULL;
  END IF;
  SELECT * INTO v_vacation FROM public.vacation_settings v
   WHERE v.mailbox_id=p_mailbox_id AND v.enabled
     AND (v.start_date IS NULL OR v.start_date<=CURRENT_DATE)
     AND (v.end_date IS NULL OR v.end_date>=CURRENT_DATE)
   FOR SHARE;
  IF NOT FOUND OR EXISTS (
    SELECT 1 FROM public.vacation_replies r
     WHERE r.mailbox_id=p_mailbox_id AND r.sender_email=lower(p_reverse_path)
       AND r.replied_at>now()-interval '24 hours'
  ) THEN
    RETURN NULL;
  END IF;

  -- Locality must match send()'s delivery path. An external domain can
  -- never receive the internal-only body by matching a display address.
  v_internal := EXISTS (SELECT 1 FROM public.domains d
    WHERE d.is_local AND lower(d.name)=lower(split_part(p_reverse_path,'@',2)));
  IF NOT v_internal THEN
    IF v_vacation.only_contacts OR v_vacation.external_audience='none'
       OR (v_vacation.external_audience='contacts' AND NOT EXISTS (
         SELECT 1 FROM public.contacts c
           JOIN public.addressbooks ab ON ab.id=c.addressbook_id
           CROSS JOIN LATERAL jsonb_array_elements(c.emails) e
         WHERE ab.mailbox_id=p_mailbox_id AND lower(e->>'address')=lower(p_reverse_path)
       )) THEN
      RETURN NULL;
    END IF;
  END IF;
  IF v_internal OR (v_vacation.body_external IS NULL AND v_vacation.body_external_html IS NULL) THEN
    v_text := v_vacation.body_text;
    v_html := v_vacation.body_html;
  ELSE
    v_text := COALESCE(v_vacation.body_external,'');
    v_html := v_vacation.body_external_html;
  END IF;
  -- Oversize settings suppress this optional response without blocking mail
  -- or reserving a reply. Bound both representations before any encoding.
  IF octet_length(v_text)::bigint+COALESCE(octet_length(v_html),0)>262144 THEN
    RETURN NULL;
  END IF;
  v_subject := regexp_replace(left(v_vacation.subject,256), U&'[[:cntrl:]\2028\2029]+',' ','g');
  IF octet_length(v_subject)<=68 AND v_subject COLLATE "C" !~ '[^[:print:]]'
     AND position('=?' IN v_subject)=0 THEN
    v_encoded_subject := v_subject;
  ELSE
    -- Ten characters are at most 40 UTF-8 octets, so each RFC 2047 word
    -- fits on one 78-column line even with the first field label.
    SELECT string_agg('=?UTF-8?B?' ||
      encode(convert_to(substr(v_subject,i,10),'UTF8'),'base64') || '?=',E'\r\n ' ORDER BY i)
      INTO v_encoded_subject FROM generate_series(1,length(v_subject),10) i;
  END IF;
  -- Echo only a bounded, single, syntactically simple Message-ID.
  IF octet_length(p_message_id)<=256 AND p_message_id COLLATE "C" ~
     '^<[A-Za-z0-9!#$%&''*+/=?^_~-]+([.][A-Za-z0-9!#$%&''*+/=?^_~-]+)*@[A-Za-z0-9-]+([.][A-Za-z0-9-]+)*>$' THEN
    v_parent := p_message_id;
  END IF;
  v_id := '<vacation-'||gen_random_uuid()||'@'||split_part(v_from,'@',2)||'>';
  v_boundary := '=_vacation_'||gen_random_uuid();
  v_raw := 'From: '||v_from||E'\r\nTo: '||p_reverse_path||
    E'\r\nDate: '||to_char(now() AT TIME ZONE 'UTC','Dy, DD Mon YYYY HH24:MI:SS +0000')||
    E'\r\nMessage-ID: '||v_id||
    COALESCE(E'\r\nIn-Reply-To: '||v_parent,'')||
    E'\r\nSubject: '||v_encoded_subject||
    E'\r\nAuto-Submitted: auto-replied\r\nX-Auto-Response-Suppress: All\r\nMIME-Version: 1.0\r\n';
  IF v_html IS NOT NULL THEN
    v_raw := v_raw||'Content-Type: multipart/alternative;'||E'\r\n boundary="'||v_boundary||
      E'"\r\n\r\n--'||v_boundary||E'\r\n';
  END IF;
  -- PostgreSQL base64 wraps at 76 columns with LF. Normalize the MIME
  -- source before encoding, and the encoded lines again for SMTP DATA.
  v_raw := v_raw||E'Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n'||
    replace(rtrim(encode(convert_to(regexp_replace(v_text,E'\r\n?|\n',E'\r\n','g'),'UTF8'),'base64'),E'\n'),
            E'\n',E'\r\n')||E'\r\n';
  IF v_html IS NOT NULL THEN
    v_raw := v_raw||'--'||v_boundary||
      E'\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n'||
      replace(rtrim(encode(convert_to(regexp_replace(v_html,E'\r\n?|\n',E'\r\n','g'),'UTF8'),'base64'),E'\n'),
              E'\n',E'\r\n')||E'\r\n--'||v_boundary||E'--\r\n';
  END IF;

  -- Claim before recursion. A failed handoff rolls back the claim, Sent
  -- copy, quota, notifications and all local or queued deliveries together.
  INSERT INTO public.vacation_replies AS r (sender_email,mailbox_id,vacation_start,replied_at)
  VALUES (lower(p_reverse_path),p_mailbox_id,COALESCE(v_vacation.start_date,CURRENT_DATE),now())
  ON CONFLICT (sender_email,mailbox_id,vacation_start) DO UPDATE SET replied_at=EXCLUDED.replied_at
   WHERE r.mailbox_id=p_mailbox_id AND r.replied_at<=EXCLUDED.replied_at-interval '24 hours';
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  v_sent := public.send(NULL,p_mailbox_id,v_raw,v_id,v_from,
    jsonb_build_array(jsonb_build_object('email',p_reverse_path)),'[]','[]',
    v_subject,v_parent,'',v_text,v_html,octet_length(v_raw),false,NULL);
  IF v_sent IS NULL THEN
    RAISE serialization_failure USING MESSAGE='Vacation response handoff failed';
  END IF;
  RETURN jsonb_build_object('raw_sha256',encode(sha256(convert_to(v_raw,'UTF8')),'hex'),
    'creates',current_setting('app.smtp_vacation_creates')::jsonb);
END;
$$;
ALTER FUNCTION public.mail_vacation_reply(bigint,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_vacation_reply(bigint,text,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.mail_vacation_reply(bigint,text,text) TO setjoin_worker;

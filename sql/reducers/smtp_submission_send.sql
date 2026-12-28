-- SMTP-submission transaction wrapper.  The nullable send() result is
-- load-bearing: NULL means accepted-and-held, so neither durable enrollment nor
-- the post-commit legacy compatibility path may emit mail.sent.
CREATE OR REPLACE FUNCTION smtp_submission_send(
  p_user_id bigint,
  p_mailbox_id bigint,
  p_raw_ref text,
  p_message_id text,
  p_from_addr text,
  p_to_addrs jsonb,
  p_cc_addrs jsonb,
  p_bcc_addrs jsonb,
  p_subject text,
  p_in_reply_to text,
  p_references_hdr text,
  p_body_text text,
  p_body_html text,
  p_size_bytes bigint,
  p_has_attachments boolean,
  p_send_at timestamptz,
  p_envelope_rcpts jsonb
) RETURNS TABLE(
  message_id bigint,
  subject_user_id bigint,
  subject_mailbox_id bigint,
  publication_enrolled boolean
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_message_id bigint;
  v_to jsonb;
  v_cc jsonb;
  v_bcc jsonb;
  v_domain_id bigint;
  v_recipient text;
  v_ordinal bigint;
  v_publication record;
  v_subject_user_id bigint;
  v_subject_mailbox_id bigint;
  v_enrolled boolean := false;
BEGIN
  IF jsonb_typeof(p_envelope_rcpts) IS DISTINCT FROM 'array' OR p_envelope_rcpts='[]'::jsonb THEN
    RAISE EXCEPTION 'SMTP submission requires envelope recipients'
      USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;
  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_envelope_rcpts) AS r(addr)
    WHERE jsonb_typeof(addr)<>'string' OR btrim(addr #>> '{}') !~ '^[^@[:space:]]+@[^@[:space:]]+$'
  ) THEN
    RAISE EXCEPTION 'Invalid recipients'
      USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;

  -- Only RCPT TO authorizes delivery. Keep the first envelope spelling and
  -- use headers for display names and visibility, preferring To over Cc.
  WITH recipients AS (
    SELECT DISTINCT ON (lower(btrim(addr))) btrim(addr) AS email, n AS ord
    FROM jsonb_array_elements_text(p_envelope_rcpts) WITH ORDINALITY AS r(addr,n)
    ORDER BY lower(btrim(addr)), n
  ), headers AS (
    SELECT DISTINCT ON (lower(btrim(item->>'email')))
      lower(btrim(item->>'email')) AS email, priority, item
    FROM (VALUES (1,p_to_addrs),(2,p_cc_addrs),(3,p_bcc_addrs)) AS h(priority,addrs)
    CROSS JOIN LATERAL jsonb_array_elements(addrs) WITH ORDINALITY AS a(item,n)
    ORDER BY lower(btrim(item->>'email')), priority, n
  ), resolved AS (
    SELECT r.ord, COALESCE(h.priority,3) AS priority,
           COALESCE(h.item,'{}'::jsonb) || jsonb_build_object('email',r.email) AS recipient
    FROM recipients r LEFT JOIN headers h ON h.email=lower(r.email)
  )
  SELECT COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER (WHERE priority=1),'[]'),
         COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER (WHERE priority=2),'[]'),
         COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER (WHERE priority=3),'[]')
    INTO v_to,v_cc,v_bcc FROM resolved;

  PERFORM set_config('app.webhook_origin','smtp_submission',true);
  PERFORM set_config('app.webhook_envelope_rcpts',p_envelope_rcpts::text,true);
  v_message_id := public.send(
    p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_from_addr,
    v_to,v_cc,v_bcc,p_subject,p_in_reply_to,p_references_hdr,
    p_body_text,p_body_html,p_size_bytes,p_has_attachments,p_send_at);

  IF v_message_id IS NULL THEN
    RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false;
    RETURN;
  END IF;

  SELECT s.user_id,s.domain_id INTO STRICT v_subject_user_id,v_domain_id
    FROM public.account_scope(p_mailbox_id) s;
  IF v_subject_user_id IS DISTINCT FROM p_user_id THEN
    -- The extended dispatch has already published against the submitting mailbox.
    RETURN QUERY SELECT v_message_id,v_subject_user_id,p_mailbox_id,v_subject_user_id IS NOT NULL;
    RETURN;
  END IF;

  -- send() journals the first To (or the sender). Journal the remaining
  -- destinations from the Sent copy so transport redirects are respected.
  IF current_setting('app.skip_journaling',true) IS DISTINCT FROM 'true' THEN
    PERFORM public.journal_if_policy_matches(
      p_message_id,p_from_addr,r.email,p_raw_ref,v_domain_id,'outbound')
    FROM (
      SELECT DISTINCT a.item->>'email' AS email
      FROM public.messages m
      CROSS JOIN LATERAL jsonb_array_elements(m.to_addrs || m.cc_addrs || m.bcc_addrs) AS a(item)
      WHERE m.mailbox_id=p_mailbox_id AND m.id=v_message_id AND m.received_at=now()
        AND a.item->>'email' <> COALESCE(m.to_addrs->0->>'email',p_from_addr)
    ) r;
  END IF;

  FOR v_recipient,v_ordinal IN
    SELECT value,ordinality
      FROM jsonb_array_elements_text(p_envelope_rcpts) WITH ORDINALITY
  LOOP
    SELECT * INTO v_publication
      FROM webhook_mail_committed_publish(
        v_message_id,'mail.sent','smtp_submission',p_from_addr,v_recipient,v_ordinal::integer);
    v_subject_user_id := v_publication.subject_user_id;
    v_subject_mailbox_id := v_publication.subject_mailbox_id;
    v_enrolled := v_enrolled OR v_publication.publication_enrolled;
  END LOOP;

  RETURN QUERY SELECT v_message_id,v_subject_user_id,v_subject_mailbox_id,v_enrolled;
END $$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb) TO setjoin_worker;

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
SET search_path = pg_catalog, public, pg_temp SET app.smtp_submission_phase = 'dispatch' AS $$
DECLARE
  v_plan jsonb;
  v_transfer jsonb;
  v_message_id bigint;
  v_to jsonb;
  v_cc jsonb;
  v_bcc jsonb;
  v_recipient text;
  v_ordinal bigint;
  v_publication record;
  v_subject_user_id bigint;
  v_subject_mailbox_id bigint;
  v_enrolled boolean := false;
BEGIN
  -- NULL retains the short overload's existing owner/delegation selection.
  v_plan := public.smtp_submission_reserve(
    p_user_id,p_mailbox_id,p_from_addr,NULL,p_envelope_rcpts,p_raw_ref);
  v_transfer := NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb;
  IF v_transfer IS NOT NULL AND v_transfer->>'message_id' IS DISTINCT FROM p_message_id THEN
    RAISE serialization_failure USING MESSAGE='SMTP transfer Message-ID changed';
  END IF;

  -- Only RCPT TO authorizes delivery. Keep the first local spelling and
  -- use headers for display names and visibility, preferring To over Cc.
  WITH headers AS (
    SELECT btrim(item->>'email') AS email, priority, item, n
    FROM (VALUES (1,p_to_addrs),(2,p_cc_addrs),(3,p_bcc_addrs)) AS h(priority,addrs)
    CROSS JOIN LATERAL jsonb_array_elements(
      CASE WHEN jsonb_typeof(addrs) = 'array' THEN addrs ELSE '[]'::jsonb END
    ) WITH ORDINALITY AS a(item,n)
  ), resolved AS (
    SELECT DISTINCT ON (r.ord) r.ord, COALESCE(h.priority,3) AS priority,
           COALESCE(h.item,'{}'::jsonb) || jsonb_build_object('email',
             CASE WHEN r.is_local THEN btrim(p_envelope_rcpts->>(r.ord-1)) ELSE r.email END) AS recipient
    FROM jsonb_to_recordset(v_plan->'recipients') r(email text,is_local boolean,ord integer)
    LEFT JOIN headers h ON lower(h.email)=lower(r.email)
      AND (r.is_local OR split_part(h.email,'@',1)=split_part(r.email,'@',1))
    ORDER BY r.ord,h.priority,h.n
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
  PERFORM set_config('app.smtp_submission_transfer','',true);

  IF public.smtp_submission_plan(p_user_id,p_mailbox_id,p_from_addr,NULL,p_envelope_rcpts)
     IS DISTINCT FROM v_plan THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission routing changed';
  END IF;
  PERFORM set_config('app.smtp_submission_reservation','',true);
  IF v_message_id IS NULL THEN
    RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false;
    RETURN;
  END IF;

  SELECT s.user_id INTO STRICT v_subject_user_id
    FROM public.account_scope(p_mailbox_id) s;
  IF v_subject_user_id IS DISTINCT FROM p_user_id THEN
    -- The extended dispatch has already published against the submitting mailbox.
    RETURN QUERY SELECT v_message_id,v_subject_user_id,p_mailbox_id,v_subject_user_id IS NOT NULL;
    RETURN;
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

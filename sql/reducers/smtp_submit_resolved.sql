CREATE OR REPLACE FUNCTION public.smtp_submit_resolved(
  p_user_id bigint, p_mailbox_id bigint, p_raw_ref text, p_message_id text, p_selector text,
  p_to jsonb, p_cc jsonb, p_subject text, p_in_reply_to text, p_references text,
  p_body_text text, p_body_html text, p_size bigint, p_has_attachments boolean,
  p_envelope jsonb, p_mode text, p_header_from text, p_actor_email text, p_mail_grant text
) RETURNS TABLE(message_id bigint, subject_user_id bigint, subject_mailbox_id bigint, publication_enrolled boolean) LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET app.smtp_submission_phase = 'dispatch' AS $$
DECLARE
  v_plan jsonb;
  v_transfer jsonb;
  v_identity jsonb;
  v_sent bigint;
  v_to jsonb;
  v_cc jsonb;
  v_bcc jsonb;
BEGIN
  v_plan := public.smtp_submission_reserve(
    p_user_id,p_mailbox_id,p_selector,p_mode,p_envelope,p_raw_ref);
  v_transfer := NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb;
  IF v_transfer IS NOT NULL AND v_transfer->>'message_id' IS DISTINCT FROM p_message_id THEN
    RAISE serialization_failure USING MESSAGE='SMTP transfer Message-ID changed';
  END IF;
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,p_selector,p_mode,true);
  IF p_mode IS NULL OR p_mode NOT IN ('send_as','send_on_behalf')
      OR lower(v_identity->>'wire_from') IS DISTINCT FROM lower(p_header_from)
      OR (p_mode='send_as' AND v_identity->>'grant_instance' IS DISTINCT FROM p_mail_grant)
      OR (p_mode='send_on_behalf' AND v_identity->>'sender_addr' IS DISTINCT FROM p_actor_email) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  -- SMTP RCPT TO is authoritative. Preserve recipient display names only for
  -- addresses that were actually present on the corresponding visible header.
  WITH headers AS (
    SELECT btrim(item->>'email') AS email,priority,item,n
    FROM (VALUES (1,p_to),(2,p_cc)) AS h(priority,addrs)
    CROSS JOIN LATERAL jsonb_array_elements(
      COALESCE(NULLIF(addrs,'null'::jsonb),'[]'::jsonb)
    ) WITH ORDINALITY AS a(item,n)
  ), resolved AS (
    SELECT DISTINCT ON (r.ord) r.ord,COALESCE(h.priority,3) AS priority,
           CASE WHEN r.is_local AND h.item IS NOT NULL THEN h.item
                ELSE COALESCE(h.item,'{}'::jsonb)||jsonb_build_object('email',r.email) END AS recipient
      FROM jsonb_to_recordset(v_plan->'recipients') r(email text,is_local boolean,ord integer)
      LEFT JOIN headers h ON lower(h.email)=lower(r.email)
        AND (r.is_local OR split_part(h.email,'@',1)=split_part(r.email,'@',1))
     ORDER BY r.ord,h.priority,h.n
  )
  SELECT COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER(WHERE priority=1),'[]'::jsonb),
         COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER(WHERE priority=2),'[]'::jsonb),
         COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER(WHERE priority=3),'[]'::jsonb)
    INTO v_to,v_cc,v_bcc FROM resolved;
  PERFORM set_config('app.webhook_origin','smtp_submission',true);
  PERFORM set_config('app.webhook_envelope_rcpts',p_envelope::text,true);
  v_sent := public.send(p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_selector,
    v_to,v_cc,v_bcc,p_subject,p_in_reply_to,p_references,p_body_text,p_body_html,
    p_size,p_has_attachments,NULL,false,false,NULL,NULL,p_mode,jsonb_build_object('authority',v_identity,
      'prepared_wire',encode(sha256(convert_to(p_raw_ref,'UTF8')),'hex')));
  PERFORM set_config('app.smtp_submission_transfer','',true);
  IF public.smtp_submission_plan(p_user_id,p_mailbox_id,p_selector,p_mode,p_envelope)
     IS DISTINCT FROM v_plan THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission routing changed';
  END IF;
  PERFORM set_config('app.smtp_submission_reservation','',true);
  IF v_sent IS NULL THEN
    RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false;
  ELSE
    RETURN QUERY SELECT v_sent,mb.user_id,mb.id,mb.user_id IS NOT NULL
      FROM public.mailboxes mb WHERE mb.id=p_mailbox_id;
  END IF;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.smtp_submit_resolved(bigint,bigint,text,text,text,jsonb,jsonb,text,text,text,text,text,bigint,boolean,jsonb,text,text,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.smtp_submit_resolved(bigint,bigint,text,text,text,jsonb,jsonb,text,text,text,text,text,bigint,boolean,jsonb,text,text,text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.smtp_submit_resolved(bigint,bigint,text,text,text,jsonb,jsonb,text,text,text,text,text,bigint,boolean,jsonb,text,text,text,text) TO setjoin_worker;

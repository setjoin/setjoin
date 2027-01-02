-- SMTP DATA: moderation + delivery + condemnation in one call.
-- Worker-only, cross-tenant transport: recipient and each copy's mailbox are
-- resolved by reducers, never supplied as a client-owned identity.
CREATE OR REPLACE FUNCTION public.rust_smtp_inbound_security_v2(
  p_params jsonb,
  p_envelope_from text,
  p_envelope_to text,
  p_moderation boolean,
  p_condemned text
) RETURNS TABLE(
  message_id bigint,
  subject_user_id bigint,
  subject_mailbox_id bigint,
  publication_enrolled boolean,
  outcome text,
  received_at timestamptz,
  delivery_evidence jsonb
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_group_id bigint;
  v_sender_domain text;
  v_external boolean := true;
  v_verdict text;
  v_result record;
  v_copy record;
  v_received_at timestamptz;
  v_reason text;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='SMTP worker required';
  END IF;
  IF nullif(p_envelope_to,'') IS NULL OR p_params->>'p_rcpt_addr' IS DISTINCT FROM p_envelope_to THEN
    RAISE EXCEPTION 'SMTP recipient mismatch' USING ERRCODE='BZ301';
  END IF;
  IF p_moderation THEN
    SELECT dg.id INTO v_group_id
      FROM distribution_groups dg
      JOIN mailboxes mb ON mb.id=dg.mailbox_id
      LEFT JOIN aliases a ON a.mailbox_id=mb.id
     WHERE mailbox_lifecycle_delivery_mode(mb.id)<>'rejecting'
       AND (lower(mb.email)=lower(p_envelope_to) OR lower(a.email)=lower(p_envelope_to))
     LIMIT 1;
    IF v_group_id IS NOT NULL THEN
      IF position('@' IN p_envelope_from)>0 THEN
        v_sender_domain := reverse(split_part(reverse(p_envelope_from),'@',1));
        IF v_sender_domain<>'' THEN
          SELECT NOT EXISTS(SELECT 1 FROM domains d WHERE d.is_local=TRUE AND lower(d.name)=lower(v_sender_domain)) INTO v_external;
        END IF;
      END IF;
      SELECT group_moderation_check(v_group_id,v_external) INTO v_verdict;
      IF v_verdict='reject' THEN
        RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false,'rejected'::text,
          NULL::timestamptz,jsonb_build_object('group_id',v_group_id,'envelope_to',p_envelope_to,'leaves','[]'::jsonb);
        RETURN;
      ELSIF v_verdict='hold' THEN
        IF coalesce(p_condemned,'')<>'' THEN
          RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false,'deferred'::text,
            NULL::timestamptz,jsonb_build_object('group_id',v_group_id,'envelope_to',p_envelope_to,'leaves','[]'::jsonb);
          RETURN;
        END IF;
        PERFORM group_moderation_hold(v_group_id,p_envelope_from,p_params->>'p_raw_ref',
          jsonb_build_object('mail_from',p_envelope_from,'rcpt_to',p_envelope_to),p_params);
        RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false,'held'::text,
          NULL::timestamptz,jsonb_build_object('group_id',v_group_id,'envelope_to',p_envelope_to,'leaves','[]'::jsonb);
        RETURN;
      END IF;
    END IF;
  END IF;

  -- A condemned message will be quarantined after delivery. Suppress
  -- backscatter before any member can generate a response.
  IF coalesce(p_condemned,'')<>'' THEN
    p_params := p_params || '{"p_suppress_vacation":true}'::jsonb;
  END IF;
  SELECT * INTO STRICT v_result FROM public.smtp_inbound_deliver_v2(p_params,p_envelope_from,p_envelope_to);
  IF p_moderation AND (v_result.delivery_evidence->>'group_id')::bigint IS DISTINCT FROM v_group_id THEN
    RAISE serialization_failure USING MESSAGE='Moderated delivery target changed';
  END IF;
  IF coalesce(p_condemned,'')<>'' AND v_result.outcome IN ('delivered','expanded') THEN
    v_reason := CASE p_condemned
      WHEN 'ClamAV:unavailable' THEN 'Malware scan unavailable — quarantined fail-closed (message never verified clean)'
      WHEN 'MIME:unparseable' THEN 'MIME structure failed safe parsing — quarantined fail-closed (body never link-protect rewritten)'
      ELSE 'Virus detected: '||p_condemned END;
    -- A discarded direct copy never enters this loop. A discarded member
    -- cannot accidentally quarantine a sibling with the same MIME identity.
    FOR v_copy IN
      SELECT l.* FROM jsonb_to_recordset(v_result.delivery_evidence->'leaves')
        AS l(outcome text, subject_mailbox_id bigint, message_id bigint, received_at timestamptz)
       ORDER BY l.subject_mailbox_id,l.message_id,l.received_at
    LOOP
      CONTINUE WHEN v_copy.outcome='discarded';
      -- quarantine_message resolves by mailbox and ID. Fail on ambiguity
      -- across partitions or if the resolved locator differs from our insert.
      SELECT m.received_at INTO STRICT v_received_at FROM public.messages m
       WHERE m.mailbox_id=v_copy.subject_mailbox_id AND m.id=v_copy.message_id;
      IF v_copy.outcome IS DISTINCT FROM 'delivered' OR v_received_at IS DISTINCT FROM v_copy.received_at THEN
        RAISE EXCEPTION 'Invalid SMTP quarantine locator' USING ERRCODE='BZ074';
      END IF;
      PERFORM public.quarantine_message(v_copy.message_id,v_copy.subject_mailbox_id,v_reason,'virus',p_condemned);
    END LOOP;
  END IF;
  RETURN QUERY SELECT v_result.message_id,v_result.subject_user_id,
    v_result.subject_mailbox_id,v_result.publication_enrolled,v_result.outcome,
    v_result.received_at,v_result.delivery_evidence;
END $$;
ALTER FUNCTION public.rust_smtp_inbound_security_v2(jsonb,text,text,boolean,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.rust_smtp_inbound_security_v2(jsonb,text,text,boolean,text) FROM PUBLIC, setjoin_app, setjoin_owner;
GRANT EXECUTE ON FUNCTION public.rust_smtp_inbound_security_v2(jsonb,text,text,boolean,text) TO setjoin_worker;

-- Preserve the installed five-column ABI. Legacy callers treat successful
-- group expansion as delivered. Discard always has its own terminal outcome.
CREATE OR REPLACE FUNCTION public.rust_smtp_inbound_security(
  p_params jsonb, p_envelope_from text, p_envelope_to text, p_moderation boolean, p_condemned text
) RETURNS TABLE(
  message_id bigint, subject_user_id bigint, subject_mailbox_id bigint,
  publication_enrolled boolean, outcome text
) LANGUAGE sql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT d.message_id,d.subject_user_id,d.subject_mailbox_id,d.publication_enrolled,
         CASE WHEN d.outcome='expanded' THEN 'delivered' ELSE d.outcome END
    FROM public.rust_smtp_inbound_security_v2(
      p_params,p_envelope_from,p_envelope_to,p_moderation,p_condemned) d;
$$;
ALTER FUNCTION rust_smtp_inbound_security(jsonb,text,text,boolean,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION rust_smtp_inbound_security(jsonb,text,text,boolean,text) FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION rust_smtp_inbound_security(jsonb,text,text,boolean,text) TO setjoin_worker;

CREATE OR REPLACE FUNCTION public.mail_outbound_evaluate(
  p_user_id bigint, p_mailbox_id bigint, p_snapshot jsonb, p_phase text
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_msg public.messages%ROWTYPE;
  v_rule public.rules%ROWTYPE;
  v_action jsonb;
  v_params jsonb;
  v_addr text;
  v_forward jsonb := '[]';
  v_headers jsonb := '{}';
  v_footer text;
  v_deadline timestamptz := clock_timestamp() + interval '500 milliseconds';
BEGIN
  IF p_snapshot#>>'{authority,actor_user_id}' IS DISTINCT FROM p_user_id::text
     OR p_snapshot#>>'{authority,submission_mailbox_id}' IS DISTINCT FROM p_mailbox_id::text
     OR p_phase NOT IN ('prepare','schedule','dispatch','approval_replay') THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  v_msg := jsonb_populate_record(NULL::public.messages,p_snapshot);
  v_msg.mailbox_id := p_mailbox_id;
  v_msg.is_draft := false;
  v_msg.is_deleted := false;
  v_msg.received_at := now();
  IF jsonb_typeof(v_msg.to_addrs) IS DISTINCT FROM 'array'
     OR jsonb_typeof(v_msg.cc_addrs) IS DISTINCT FROM 'array'
     OR jsonb_typeof(v_msg.bcc_addrs) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'Invalid envelope' USING ERRCODE='BZ301';
  END IF;
  FOR v_rule IN SELECT r.* FROM public.rules r WHERE r.enabled AND r.is_transport_rule
    AND r.run_on IN ('server','both') ORDER BY r.priority,r.id
  LOOP
    IF clock_timestamp()>v_deadline THEN
      RAISE EXCEPTION 'Rule evaluation timed out' USING ERRCODE='57014';
    END IF;
    CONTINUE WHEN public.rule_conditions_match(v_msg,v_rule.conditions,NULL) IS NOT TRUE;
    FOR v_action IN SELECT value FROM jsonb_array_elements(v_rule.actions) LOOP
      v_params := v_action->'params';
      v_addr := lower(btrim(v_params->>'address'));
      IF v_action->>'type' IN ('bcc','redirect','forward_to')
         AND public.rule_forwarding_address_valid(v_params->'address') IS NOT TRUE THEN
        RAISE EXCEPTION 'Invalid transport recipient' USING ERRCODE='BZ005';
      END IF;
      CASE v_action->>'type'
        WHEN 'bcc' THEN
          IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(v_msg.to_addrs||v_msg.cc_addrs||v_msg.bcc_addrs)
              WHERE lower(btrim(value->>'email'))=v_addr) THEN
            v_msg.bcc_addrs := v_msg.bcc_addrs || jsonb_build_object('email',v_addr);
          END IF;
        WHEN 'redirect' THEN
          v_msg.to_addrs := jsonb_build_array(jsonb_build_object('email',v_addr));
          v_msg.cc_addrs := '[]';
          v_msg.bcc_addrs := '[]';
        WHEN 'forward_to' THEN
          v_forward := v_forward || jsonb_build_array(v_addr);
        WHEN 'add_header' THEN
          v_headers := v_headers || jsonb_build_object('X-Rule-'||v_rule.id,
            public.email_header_value(v_params->>'value'));
        WHEN 'append_footer' THEN
          v_footer := v_params->>'text';
          IF v_footer IS NULL OR v_msg.has_attachments OR v_msg.body_html IS NOT NULL THEN
            RAISE EXCEPTION 'Cannot rewrite prepared MIME' USING ERRCODE='BZ005';
          END IF;
          IF strpos(COALESCE(v_msg.body_text,''),v_footer)=0 THEN
            v_msg.body_text := COALESCE(v_msg.body_text,'')||E'\r\n\r\n'||v_footer;
          END IF;
        ELSE
          RAISE EXCEPTION 'Unsupported outbound action' USING ERRCODE='BZ005';
      END CASE;
    END LOOP;
    EXIT WHEN v_rule.stop_processing;
  END LOOP;
  IF (v_headers <> '{}' OR v_msg.body_text IS DISTINCT FROM p_snapshot->>'body_text')
     AND (v_msg.crypto_type IS NOT NULL OR strpos(v_msg.raw_ref,E'\r\n\r\n')=0) THEN
    RAISE EXCEPTION 'Cannot rewrite sealed MIME' USING ERRCODE='BZ005';
  END IF;
  IF v_msg.body_text IS DISTINCT FROM p_snapshot->>'body_text' THEN
    v_msg.raw_ref := split_part(v_msg.raw_ref,E'\r\n\r\n',1)||E'\r\n\r\n'||v_msg.body_text;
  END IF;
  FOR v_addr,v_footer IN SELECT key,value FROM jsonb_each_text(v_headers) LOOP
    v_msg.raw_ref := v_addr||': '||v_footer||E'\r\n'||v_msg.raw_ref;
  END LOOP;
  RETURN p_snapshot || jsonb_build_object('to_addrs',v_msg.to_addrs,'cc_addrs',v_msg.cc_addrs,
    'bcc_addrs',v_msg.bcc_addrs,'body_text',v_msg.body_text,'raw_ref',v_msg.raw_ref,
    'forward',v_forward,'spam_headers',v_headers);
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_outbound_evaluate(bigint,bigint,jsonb,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_outbound_evaluate(bigint,bigint,jsonb,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_outbound_evaluate(bigint,bigint,jsonb,text) TO setjoin_worker;

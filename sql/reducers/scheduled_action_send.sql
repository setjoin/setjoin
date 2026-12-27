-- Lock and fence the durable action before any mailbox or message effects.
CREATE OR REPLACE FUNCTION scheduled_action_send(p_action scheduled_actions)
RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_message_id  BIGINT;
    v_received_at TIMESTAMPTZ;
    v_mailbox_id  BIGINT  := p_action.mailbox_id;
    v_dedup       TEXT    := p_action.dedup_key;
  v_action public.scheduled_actions%ROWTYPE;
  v_msg public.messages%ROWTYPE;
  v_actor bigint;
  v_owner bigint;
  v_context jsonb;
  v_to jsonb;
  v_cc jsonb;
  v_bcc jsonb;
  v_envelope jsonb;
  v_sent bigint;
BEGIN
    IF NOT public.rls_caller_is_privileged() THEN
        RAISE EXCEPTION 'Scheduled send requires a worker'
            USING ERRCODE = 'BZ003', HINT = '{"type":"worker_privilege_required"}';
    END IF;
    v_message_id  := (p_action.payload->>'message_id')::BIGINT;
    v_received_at := (p_action.payload->>'received_at')::TIMESTAMPTZ;

    IF v_message_id IS NULL OR v_received_at IS NULL OR v_mailbox_id IS NULL THEN
        RETURN jsonb_build_object('status', 'permanent_fail', 'note', 'send action missing message reference');
    END IF;
  SELECT * INTO v_action FROM public.scheduled_actions a
  WHERE a.id=p_action.id AND a.mailbox_id=v_mailbox_id AND a.action_kind='send'
    AND a.status IN ('pending','enqueued','processing') AND a.fire_at<=now()
    AND a.payload=p_action.payload AND a.dedup_key IS NOT DISTINCT FROM v_dedup FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('status','permanent_fail','note','send action is no longer current');
  END IF;
  IF v_action.send_handed_off_at IS NOT NULL THEN
    RETURN jsonb_build_object('status','ok','note','already handed off');
  END IF;
  SELECT user_id INTO v_owner FROM public.mailboxes WHERE id=v_mailbox_id AND enabled;
  v_context := v_action.payload;
  v_actor := (v_context->>'actor_user_id')::bigint;
  IF v_context ? 'version' THEN
    IF v_context->>'version' IS DISTINCT FROM '17' OR v_actor IS NULL
       OR v_context->>'submission_mailbox_id' IS DISTINCT FROM v_mailbox_id::text
       OR jsonb_typeof(v_context->'authority') IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
  ELSE
    -- Legacy metadata cannot establish delegation or an approval exemption.
    IF v_owner IS NULL OR COALESCE(v_actor,v_owner)<>v_owner THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    v_actor := v_owner;
    v_envelope := v_context->'webhook_envelope_rcpts';
    v_context := '{}';
  END IF;
  PERFORM 1 FROM public.users WHERE id=v_actor AND enabled FOR SHARE;
  PERFORM 1 FROM public.mailboxes WHERE id=v_mailbox_id OR (user_id=v_actor AND is_primary)
    ORDER BY id FOR UPDATE;
  SELECT * INTO v_msg FROM public.messages WHERE mailbox_id=v_mailbox_id
    AND id=v_message_id AND received_at=v_received_at AND NOT is_deleted FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('status','permanent_fail','note','scheduled message not found');
  END IF;
  IF public.rule_replay_eligible(v_mailbox_id,v_message_id,v_received_at,v_msg.is_draft,
      v_msg.scheduled_at,v_msg.submission_handed_off,true) OR EXISTS (SELECT 1 FROM public.outbound_queue_hot
      WHERE mailbox_id=v_mailbox_id AND dedup_key=v_dedup) THEN
    RETURN jsonb_build_object('status','ok','note','already handed off');
  END IF;
  IF NOT (v_context ? 'version') AND v_owner IS DISTINCT FROM
       (SELECT user_id FROM public.mailboxes WHERE id=v_mailbox_id) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  v_to := COALESCE(v_context->'to_addrs',v_msg.to_addrs);
  v_cc := COALESCE(v_context->'cc_addrs',v_msg.cc_addrs);
  v_bcc := COALESCE(v_context->'bcc_addrs',v_msg.bcc_addrs);
  IF v_envelope IS NOT NULL THEN
    -- Keep legacy subsets and never promote blind addresses to visible headers.
    WITH recipients AS (
      SELECT lower(btrim(CASE WHEN jsonb_typeof(e)='string' THEN e#>>'{}' ELSE e->>'email' END)) addr,n
        FROM jsonb_array_elements(v_envelope) WITH ORDINALITY t(e,n)
    ), classified AS (
      SELECT jsonb_build_object('email',addr) item,min(n) ord,
        CASE WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(v_to) WHERE lower(btrim(value->>'email'))=addr) THEN 1
             WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(v_cc) WHERE lower(btrim(value->>'email'))=addr) THEN 2
             ELSE 3 END bucket
      FROM recipients GROUP BY addr
    )
    SELECT COALESCE(jsonb_agg(item ORDER BY ord) FILTER (WHERE bucket=1),'[]'),
           COALESCE(jsonb_agg(item ORDER BY ord) FILTER (WHERE bucket=2),'[]'),
           COALESCE(jsonb_agg(item ORDER BY ord) FILTER (WHERE bucket=3),'[]')
      INTO v_to,v_cc,v_bcc FROM classified;
  END IF;
  UPDATE public.scheduled_actions a SET send_handed_off_at=now()
   WHERE a.id=v_action.id AND a.mailbox_id=v_mailbox_id AND a.action_kind='send'
     AND a.status IN ('pending','enqueued','processing') AND a.fire_at<=now()
     AND a.payload=v_action.payload AND a.dedup_key IS NOT DISTINCT FROM v_dedup
     AND a.send_handed_off_at IS NULL;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('status','permanent_fail','note','stale action');
  END IF;
  v_sent := public.send(v_actor,v_mailbox_id,COALESCE(v_context->>'prepared_raw_ref',v_msg.raw_ref),v_msg.message_id,v_msg.from_addr,
    v_to,v_cc,v_bcc,v_msg.subject,v_msg.in_reply_to,v_msg.references_hdr,v_msg.body_text,
    v_msg.body_html,COALESCE((v_context->>'prepared_size')::bigint,v_msg.size_bytes),v_msg.has_attachments,NULL,
    COALESCE(v_msg.crypto_type='smime-encrypted',false),COALESCE((v_context->>'approved')::boolean,false),
    v_message_id,v_received_at,v_context#>>'{authority,mode}',
    v_context||jsonb_build_object('action_id',v_action.id,'dedup_key',v_dedup));
  IF v_sent IS NULL THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  RETURN jsonb_build_object('status','ok','note','sent');
EXCEPTION
  WHEN SQLSTATE 'BZ002' OR SQLSTATE 'BZ003' OR SQLSTATE 'BZ005' OR SQLSTATE 'BZ301'
       OR invalid_text_representation OR invalid_datetime_format OR datetime_field_overflow
       OR invalid_parameter_value OR numeric_value_out_of_range THEN
    IF NOT public.rls_caller_is_privileged() THEN RAISE; END IF;
    RETURN jsonb_build_object('status','permanent_fail','note','send authority unavailable');
END;
$$ LANGUAGE plpgsql;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.scheduled_action_send(public.scheduled_actions) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.scheduled_action_send(public.scheduled_actions) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.scheduled_action_send(public.scheduled_actions) TO setjoin_app, setjoin_worker;

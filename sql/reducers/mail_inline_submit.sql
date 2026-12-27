CREATE OR REPLACE FUNCTION public.mail_inline_submit(
  p_mailbox_id bigint, p_user_id bigint, p_creation_id text, p_creation jsonb, p_prepared jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public SET timezone = 'UTC' AS $$
DECLARE
  v_email jsonb := p_creation->'inlineEmail';
  v_live jsonb;
  v_identity jsonb;
  v_at timestamptz;
  v_undo int;
  v_use_undo boolean;
  v_private boolean;
  v_sent bigint;
  v_size bigint;
BEGIN
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,v_email#>>'{from,0,email}',
    p_creation->>'delegateMode',true);
  -- Validate types before the lock query casts any client field.
  PERFORM public.mail_inline_prepare(p_mailbox_id,p_user_id,p_creation);
  v_at := (p_creation->>'sendAt')::timestamptz;
  v_undo := (p_creation->>'onSendUndoWindowSeconds')::int;
  PERFORM 1 FROM jsonb_array_elements(v_email->'attachments') part
    JOIN public.messages m ON m.id=(part->>'sourceMessageId')::bigint
      AND m.received_at=(part->>'sourceReceivedAt')::timestamptz
    JOIN public.message_attachments a ON (m.id,m.received_at)=(a.message_id,a.received_at)
    WHERE m.mailbox_id=p_mailbox_id AND a.blob_sha256=part->>'blobId'
    ORDER BY m.id,m.received_at,a.id FOR SHARE OF m,a;
  v_live := public.mail_inline_prepare(p_mailbox_id,p_user_id,p_creation);
  IF p_prepared IS NULL THEN
    IF v_live->'attachments'<>'[]' THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    p_prepared := v_live;
  END IF;
  IF p_prepared->'authority' IS DISTINCT FROM v_identity
     OR p_prepared->'input' IS DISTINCT FROM v_live->'input'
     OR p_prepared->'attachments' IS DISTINCT FROM v_live->'attachments' THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  v_use_undo := COALESCE(v_undo>0,false) AND (v_at IS NULL OR v_at<=now());
  IF v_use_undo THEN v_at := now()+make_interval(secs=>v_undo); END IF;
  v_size := COALESCE((p_prepared->>'size')::bigint,octet_length(p_prepared->>'raw_ref'));
  PERFORM set_config('app.webhook_origin','jmap_submission',true);
  PERFORM set_config('app.webhook_envelope_rcpts','',true);
  v_sent := public.send(p_user_id,p_mailbox_id,p_prepared->>'raw_ref',p_prepared->>'message_id',
    v_identity->>'authorized_from',COALESCE(v_email->'to','[]'),COALESCE(v_email->'cc','[]'),
    COALESCE(v_email->'bcc','[]'),v_email->>'subject',NULL,NULL,v_email#>>'{bodyValues,text,value}',
    v_email#>>'{bodyValues,html,value}',v_size,v_live->'attachments'<>'[]',v_at,false,false,NULL,NULL,
    v_identity->>'mode',jsonb_build_object('inline',true,'submit_only',true,'attachments',v_live->'attachments',
      'undo',v_use_undo,
      'authority',v_identity,'prepared_wire',encode(sha256(convert_to(p_prepared->>'raw_ref','UTF8')),'hex')));
  SELECT public.mail_sent_policy(mb,v_identity->>'mode')='delegate_only' AND NOT COALESCE(v_at>now(),false)
    INTO v_private FROM public.mailboxes mb WHERE mb.id=p_mailbox_id;
  RETURN jsonb_build_object(p_creation_id,jsonb_build_object(
    'id',CASE WHEN v_private THEN p_prepared->>'message_id' ELSE COALESCE(v_sent::text,p_prepared->>'message_id') END,
    'emailId',CASE WHEN NOT v_private THEN v_sent::text END,
    'undoStatus',CASE WHEN v_at>now() AND v_sent IS NOT NULL THEN 'pending' ELSE 'final' END,
    'sendAt',v_at,'heldForApproval',v_sent IS NULL));
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_inline_submit(bigint,bigint,text,jsonb,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_inline_submit(bigint,bigint,text,jsonb,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_inline_submit(bigint,bigint,text,jsonb,jsonb) TO setjoin_worker;

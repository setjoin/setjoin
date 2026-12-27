CREATE OR REPLACE FUNCTION public.mail_sent_finalize(
  p_user_id bigint, p_mailbox_id bigint, p_submission jsonb, p_handoff_at timestamptz
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_msg public.messages%ROWTYPE := jsonb_populate_record(NULL::public.messages,p_submission);
  v_identity jsonb := p_submission->'authority';
  v_personal bigint := (v_identity->>'personal_mailbox_id')::bigint;
  v_policy text;
  v_dest bigint;
  v_tag bigint;
  v_id bigint;
  v_shared bigint;
  v_personal_copy bigint;
  v_held boolean;
  v_source_id bigint := (p_submission->>'source_id')::bigint;
  v_source_at timestamptz := (p_submission->>'source_at')::timestamptz;
BEGIN
  IF public.mail_submit_identity(p_user_id,p_mailbox_id,v_identity->>'authorized_from',
      v_identity->>'mode',true) IS DISTINCT FROM v_identity THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  SELECT CASE WHEN v_identity->>'mode'='owner' THEN 'shared_only' ELSE delegated_sent_policy END
    INTO STRICT v_policy FROM public.mailboxes WHERE id=p_mailbox_id;
  IF v_policy='delegate_only' AND public.mail_submission_held(p_mailbox_id,v_source_id,v_source_at) THEN
    RAISE EXCEPTION 'Shared copy required by hold' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  FOR v_dest IN SELECT id FROM public.mailboxes
    WHERE (id=p_mailbox_id AND v_policy<>'delegate_only')
       OR (id=v_personal AND user_id=p_user_id AND v_policy<>'shared_only')
    ORDER BY id
  LOOP
    UPDATE public.mailboxes SET used_bytes=used_bytes+v_msg.size_bytes
      WHERE id=v_dest AND enabled AND (id=p_mailbox_id OR user_id=p_user_id)
        AND v_msg.size_bytes>=0 AND used_bytes+v_msg.size_bytes<=quota_bytes
      RETURNING litigation_hold INTO v_held;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Destination quota exceeded' USING ERRCODE='BZ004';
    END IF;
    v_tag := public.get_tag_id('Sent',v_dest);
    INSERT INTO public.messages(mailbox_id,folder_id,message_id,subject,from_addr,from_name,sender_addr,
      to_addrs,cc_addrs,bcc_addrs,in_reply_to,references_hdr,body_text,body_html,size_bytes,
      has_attachments,thread_id,raw_ref,sent_at,is_read,imap_uid,submission_handed_off,
      crypto_type,held,received_at,spam_headers)
    VALUES(v_dest,v_tag,v_msg.message_id,v_msg.subject,v_msg.from_addr,v_msg.from_name,v_msg.sender_addr,
      v_msg.to_addrs,v_msg.cc_addrs,v_msg.bcc_addrs,v_msg.in_reply_to,v_msg.references_hdr,
      CASE WHEN v_msg.crypto_type IS DISTINCT FROM 'smime-encrypted' THEN v_msg.body_text END,
      CASE WHEN v_msg.crypto_type IS DISTINCT FROM 'smime-encrypted' THEN v_msg.body_html END,
      v_msg.size_bytes,v_msg.has_attachments,
      CASE WHEN v_dest=p_mailbox_id THEN v_msg.thread_id ELSE
        public.compute_thread_id(v_msg.message_id,v_msg.in_reply_to,v_msg.references_hdr,v_dest) END,
      v_msg.raw_ref,p_handoff_at,true,public.next_imap_uid_for_tag(v_tag),true,
      v_msg.crypto_type,v_held,p_handoff_at,v_msg.spam_headers) RETURNING id INTO v_id;
    PERFORM public.tag_message(v_id,p_handoff_at,'Sent',v_dest,'send',true);
    INSERT INTO public.message_attachments(message_id,received_at,blob_sha256,content_type,
      filename,content_id,disposition,size_bytes)
    SELECT v_id,p_handoff_at,a.blob_sha256,a.content_type,a.filename,a.content_id,a.disposition,a.size_bytes
    FROM public.message_attachments a JOIN public.messages src ON (src.id,src.received_at)=(a.message_id,a.received_at)
    WHERE src.mailbox_id=p_mailbox_id AND src.id=v_source_id AND src.received_at=v_source_at;
    IF v_source_id IS NULL AND p_submission ? 'attachments' THEN
      INSERT INTO public.message_attachments(message_id,received_at,blob_sha256,content_type,filename,content_id,disposition,size_bytes)
      SELECT v_id,p_handoff_at,a.blob_sha256,a.content_type,a.filename,a.content_id,a.disposition,a.size_bytes
      FROM jsonb_populate_recordset(NULL::public.message_attachments,p_submission->'attachments') a;
    END IF;
    IF current_setting('app.skip_retention',true) IS DISTINCT FROM 'true' THEN
      PERFORM public.tag_retention(v_id,p_handoff_at,v_dest);
    END IF;
    PERFORM public.notify_state_change(v_dest,v_tag,v_id,'created');
    IF v_dest=p_mailbox_id THEN v_shared := v_id; ELSE v_personal_copy := v_id; END IF;
  END LOOP;
  IF (v_shared IS NULL AND v_policy<>'delegate_only') OR (v_personal_copy IS NULL AND v_policy<>'shared_only') THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  RETURN jsonb_build_object('submission_mailbox_id',p_mailbox_id,'policy',v_policy,
    'canonical_mailbox_id',CASE WHEN v_shared IS NULL THEN v_personal ELSE p_mailbox_id END,
    'canonical_message_id',COALESCE(v_shared,v_personal_copy),'canonical_received_at',p_handoff_at,
    'shared_message_id',v_shared,'delegate_message_id',v_personal_copy,'handoff_id',gen_random_uuid());
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_sent_finalize(bigint,bigint,jsonb,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_sent_finalize(bigint,bigint,jsonb,timestamptz) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_sent_finalize(bigint,bigint,jsonb,timestamptz) TO setjoin_worker;

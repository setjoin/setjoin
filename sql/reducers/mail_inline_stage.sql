CREATE OR REPLACE FUNCTION public.mail_inline_stage(
  p_mailbox_id bigint, p_user_id bigint, p_snapshot jsonb, p_scheduled boolean
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_msg public.messages%ROWTYPE := jsonb_populate_record(NULL::public.messages,p_snapshot);
  v_tag bigint := public.get_tag_id(CASE WHEN p_scheduled THEN 'Scheduled' ELSE 'Drafts' END,p_mailbox_id);
  v_id bigint;
  v_at timestamptz;
BEGIN
  IF p_snapshot#>>'{authority,actor_user_id}' IS DISTINCT FROM p_user_id::text
     OR p_snapshot#>>'{authority,submission_mailbox_id}' IS DISTINCT FROM p_mailbox_id::text THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  INSERT INTO public.messages(mailbox_id,folder_id,message_id,subject,from_addr,from_name,to_addrs,
    cc_addrs,bcc_addrs,body_text,body_html,size_bytes,has_attachments,thread_id,raw_ref,is_draft,
    submission_handed_off,imap_uid,held)
  SELECT mb.id,v_tag,v_msg.message_id,v_msg.subject,p_snapshot#>>'{authority,authorized_from}',
    v_msg.from_name,v_msg.to_addrs,v_msg.cc_addrs,v_msg.bcc_addrs,v_msg.body_text,v_msg.body_html,
    v_msg.size_bytes,v_msg.has_attachments,v_msg.thread_id,v_msg.raw_ref,true,false,
    public.next_imap_uid_for_tag(v_tag),mb.litigation_hold
    FROM public.mailboxes mb WHERE mb.id=p_mailbox_id AND mb.enabled
    RETURNING id,received_at INTO STRICT v_id,v_at;
  INSERT INTO public.message_attachments(message_id,received_at,blob_sha256,content_type,filename,content_id,disposition,size_bytes)
  SELECT v_id,v_at,a.blob_sha256,a.content_type,a.filename,a.content_id,a.disposition,a.size_bytes
    FROM jsonb_populate_recordset(NULL::public.message_attachments,p_snapshot->'attachments') a;
  IF NOT p_scheduled THEN
    PERFORM public.tag_message(v_id,v_at,'Drafts',p_mailbox_id,'approval',true);
    PERFORM public.notify_state_change(p_mailbox_id,v_tag,v_id,'created');
  END IF;
  RETURN jsonb_build_object('id',v_id,'received_at',v_at);
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_inline_stage(bigint,bigint,jsonb,boolean) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_inline_stage(bigint,bigint,jsonb,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_inline_stage(bigint,bigint,jsonb,boolean) TO setjoin_worker;

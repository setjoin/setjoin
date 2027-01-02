-- Atomically replace the mutable JMAP draft row while preserving one stable
-- collaboration session. Send-only delegates may replace the leased draft
-- in Drafts, but cannot use general Email/set creation or change its tags.
-- audit: EXEMPT mailbox-scoped draft collaboration reducer outside WP3 MUST classes
CREATE OR REPLACE FUNCTION mail_draft_replace(
  p_mailbox_id bigint,p_actor_user_id bigint,p_operation_id uuid,p_draft_session_id uuid,
  p_expected_epoch bigint,p_base_revision bigint,p_draft jsonb,p_request_digest text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_existing mail_work_operations%ROWTYPE; v_session mail_draft_collaboration%ROWTYPE;
  v_create jsonb; v_new_id bigint; v_new_received timestamptz; v_content_digest text;
  v_attachment_digest text; v_result jsonb; v_state bigint; v_sender text;
  v_old_imap_uid bigint; v_old_folder_id bigint; v_old_primary_tag bigint; v_email_state bigint;
  v_old_in_reply_to text; v_old_reply_parent_id bigint; v_old_reply_parent_received timestamptz;
  v_old_thread_id text; v_permissions text[];
BEGIN
  IF p_operation_id IS NULL OR p_draft_session_id IS NULL OR (p_expected_epoch>=1) IS NOT TRUE
     OR (p_base_revision>=1) IS NOT TRUE OR jsonb_typeof(p_draft) IS DISTINCT FROM 'object'
     OR octet_length(p_draft::text)>1048576 OR (p_request_digest~'^[0-9a-f]{64}$') IS NOT TRUE THEN
    RAISE EXCEPTION 'invalid shared draft replacement' USING ERRCODE='BZ301';
  END IF;
  IF NOT public.rls_caller_is_privileged() AND (
       public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE OR
       p_actor_user_id IS DISTINCT FROM
         NULLIF(current_setting('app.current_user_id',true),'')::bigint
  ) THEN
    RAISE EXCEPTION 'shared draft send permission required' USING ERRCODE='BZ005';
  END IF;
  -- Lock the actor, shared mailbox and authorizing grants before the lease (#481).
  PERFORM 1 FROM users WHERE id=p_actor_user_id AND enabled FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'shared draft send permission required' USING ERRCODE='BZ005';
  END IF;
  PERFORM 1 FROM mailboxes WHERE id=p_mailbox_id AND user_id IS NULL AND enabled FOR UPDATE;
  IF NOT FOUND OR public.mailbox_lifecycle_access_allowed(p_mailbox_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'shared draft send permission required' USING ERRCODE='BZ005';
  END IF;
  v_permissions:=ARRAY(
    SELECT d.permission FROM mailbox_delegates d
     WHERE d.mailbox_id=p_mailbox_id AND d.user_id=p_actor_user_id
       AND d.permission IN ('read','send_as','send_on_behalf','full_access')
     ORDER BY d.permission FOR SHARE
  );
  IF NOT (v_permissions && ARRAY['send_as','send_on_behalf','full_access'])
     OR mail_work_can_collaborate(p_mailbox_id,p_actor_user_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'shared draft send permission required' USING ERRCODE='BZ005';
  END IF;
  SELECT * INTO v_existing FROM mail_work_operations WHERE operation_id=p_operation_id;
  IF FOUND THEN
    IF v_existing.mailbox_id=p_mailbox_id AND v_existing.actor_user_id=p_actor_user_id
       AND v_existing.operation_kind='draft_save' AND v_existing.request_digest=p_request_digest THEN
      RETURN v_existing.result||jsonb_build_object('replayed',true,'current',
        mail_draft_get(p_mailbox_id,p_actor_user_id,ARRAY[p_draft_session_id])->'list'->0);
    END IF;
    RAISE EXCEPTION 'shared draft idempotency conflict' USING ERRCODE='BZ303';
  END IF;
  SELECT * INTO v_session FROM mail_draft_collaboration
   WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id FOR UPDATE;
  IF NOT FOUND OR v_session.state<>'active'
     OR v_session.lease_holder_user_id IS DISTINCT FROM p_actor_user_id
     OR (v_session.lease_expires_at>statement_timestamp()) IS NOT TRUE
     OR v_session.lease_epoch<>p_expected_epoch
     OR v_session.content_revision<>p_base_revision THEN
    RAISE EXCEPTION 'shared draft revision or lease is stale' USING ERRCODE='BZ304';
  END IF;
  v_sender:=lower(p_draft->'from'->0->>'email');
  IF v_sender IS NULL OR v_sender<>lower(v_session.final_sender_address)
     OR (NOT EXISTS(SELECT 1 FROM mailboxes m WHERE m.id=p_mailbox_id AND lower(m.email)=v_sender)
       AND NOT EXISTS(SELECT 1 FROM aliases a WHERE a.mailbox_id=p_mailbox_id AND lower(a.email)=v_sender)
       AND NOT EXISTS(SELECT 1 FROM users u WHERE u.id=p_actor_user_id AND lower(u.email)=v_sender)
       AND NOT EXISTS(SELECT 1 FROM aliases a JOIN mailboxes m ON m.id=a.mailbox_id
         WHERE m.user_id=p_actor_user_id AND lower(a.email)=v_sender)) THEN
    RAISE EXCEPTION 'final sender is not authorized' USING ERRCODE='BZ005';
  END IF;
  SELECT m.imap_uid, m.folder_id,
         (SELECT mt.tag_id FROM message_tags mt
           WHERE mt.message_id=m.id AND mt.received_at=m.received_at AND mt.is_primary=TRUE LIMIT 1),
         m.in_reply_to, m.reply_parent_id, m.reply_parent_received_at, m.thread_id
    INTO v_old_imap_uid, v_old_folder_id, v_old_primary_tag,
         v_old_in_reply_to, v_old_reply_parent_id, v_old_reply_parent_received, v_old_thread_id
    FROM messages m
   WHERE m.mailbox_id=p_mailbox_id AND m.id=v_session.message_id
     AND m.received_at=v_session.received_at AND m.is_draft AND NOT m.is_deleted
   FOR UPDATE OF m;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'shared draft not found' USING ERRCODE='BZ007';
  END IF;

  IF 'full_access'=ANY(v_permissions) THEN
    v_create:=public.jmap_email_set_create(p_mailbox_id,jsonb_build_object('replacement',p_draft));
    v_new_id:=(v_create->'created'->'replacement'->>'id')::bigint;
    v_email_state:=NULLIF(v_create->>'newState','')::bigint;
    IF v_new_id IS NULL THEN
      RAISE EXCEPTION 'shared draft replacement was rejected' USING ERRCODE='BZ301';
    END IF;
  ELSE
    -- Email/set checks the session principal even inside a definer. A send
    -- grant permits only this single replacement, never arbitrary creation.
    DECLARE
      v_folder bigint;
      v_mid text:='<'||gen_random_uuid()::text||'@mailserver>';
      v_from text:=p_draft#>>'{from,0,email}';
      v_name text:=p_draft#>>'{from,0,name}';
      v_to jsonb:=COALESCE(p_draft->'to','[]');
      v_cc jsonb:=COALESCE(p_draft->'cc','[]');
      v_bcc jsonb:=COALESCE(p_draft->'bcc','[]');
      v_reply text:=p_draft#>>'{replyTo,0,email}';
      v_text text:=p_draft#>>'{bodyValues,text,value}';
      v_html text:=p_draft#>>'{bodyValues,html,value}';
      v_parts jsonb:=COALESCE(p_draft->'attachments','[]');
      v_parent record;
      v_in_reply_to text;
      v_reply_parent_id bigint;
      v_reply_parent_received timestamptz;
      v_thread_id text;
      v_header text;
      v_raw text;
      v_size bigint;
      v_priority integer;
      v_read boolean;
      v_scheduled timestamptz;
    BEGIN
      SELECT id INTO v_folder FROM public.tags
       WHERE mailbox_id=p_mailbox_id AND name='Drafts' AND tag_type='system' FOR UPDATE;
      IF NOT FOUND OR v_old_folder_id<>v_folder OR COALESCE(v_old_primary_tag,v_folder)<>v_folder
         OR p_draft->'mailboxIds' IS DISTINCT FROM jsonb_build_object(v_folder::text,true)
         OR jsonb_array_length(p_draft->'from') IS DISTINCT FROM 1
         OR jsonb_typeof(v_bcc)<>'array' OR jsonb_typeof(COALESCE(p_draft->'replyTo','[]'))<>'array'
         OR jsonb_array_length(v_parts)>100 THEN
        RAISE EXCEPTION 'invalid shared draft replacement' USING ERRCODE='BZ301';
      END IF;

      -- No mailbox-wide attachment read right follows from a send grant.
      -- Allow the actor's uploads or exact references on the locked draft.
      SELECT COALESCE(sum(approved.size_bytes),0) INTO v_size
      FROM (
        SELECT b.size_bytes FROM jsonb_array_elements(v_parts) part
        JOIN public.blobs b ON b.sha256=part->>'blobId' AND b.size_bytes=(part->>'size')::bigint
        WHERE public.blob_uploaded_by(p_actor_user_id,b.sha256) OR EXISTS (
          SELECT 1 FROM public.message_attachments a
           WHERE a.message_id=v_session.message_id AND a.received_at=v_session.received_at
             AND a.blob_sha256=b.sha256 AND a.message_id=(part->>'sourceMessageId')::bigint
             AND a.received_at=(part->>'sourceReceivedAt')::timestamptz)
        ORDER BY b.sha256 FOR SHARE OF b
      ) approved HAVING count(*)=jsonb_array_length(v_parts);
      IF NOT FOUND THEN
        RAISE EXCEPTION 'invalid shared draft attachment' USING ERRCODE='BZ301';
      END IF;

      v_priority:=COALESCE((p_draft->>'priority')::integer,0);
      v_read:=COALESCE((p_draft->>'readReceiptRequested')::boolean,false);
      v_scheduled:=(p_draft->>'scheduledAt')::timestamptz;
      IF 'read'=ANY(v_permissions) THEN
        SELECT * INTO v_parent FROM public.resolve_reply_parent(p_mailbox_id,p_draft->'inReplyTo');
        v_in_reply_to:=v_parent.message_id;
        v_reply_parent_id:=v_parent.id;
        v_reply_parent_received:=v_parent.received_at;
        v_thread_id:=COALESCE(v_parent.thread_id,public.compute_thread_id(
          v_mid,p_draft->>'inReplyTo',p_draft->>'references',p_mailbox_id));
      ELSE
        -- Send-only delegates cannot probe mailbox-wide Message-IDs or threads under BYPASSRLS.
        IF COALESCE(p_draft->'references','null'::jsonb) NOT IN ('null'::jsonb,'""'::jsonb,'[]'::jsonb) THEN
          RAISE EXCEPTION 'shared draft references require read permission' USING ERRCODE='BZ005';
        END IF;
        IF COALESCE(p_draft->'inReplyTo','null'::jsonb) IN ('null'::jsonb,'""'::jsonb,'[]'::jsonb) THEN
          v_in_reply_to:=NULL;
          v_reply_parent_id:=NULL;
          v_reply_parent_received:=NULL;
          v_thread_id:=trim(both '<>' FROM v_mid);
        ELSIF jsonb_typeof(p_draft->'inReplyTo')='string'
           AND p_draft->>'inReplyTo'=v_old_in_reply_to THEN
          v_in_reply_to:=v_old_in_reply_to;
          v_reply_parent_id:=v_old_reply_parent_id;
          v_reply_parent_received:=v_old_reply_parent_received;
          v_thread_id:=COALESCE(v_old_thread_id,trim(both '<>' FROM v_mid));
        ELSE
          RAISE EXCEPTION 'shared draft reply target requires read permission' USING ERRCODE='BZ005';
        END IF;
      END IF;
      v_raw:='Message-ID: '||v_mid||E'\r\nFrom: '||public.email_header_value(
        CASE WHEN NULLIF(v_name,'') IS NULL THEN v_from ELSE v_name||' <'||v_from||'>' END)
        ||E'\r\n';
      IF v_in_reply_to IS NOT NULL THEN
        v_raw:=v_raw||'In-Reply-To: '||public.email_header_value(v_in_reply_to)||E'\r\n';
      END IF;
      FOREACH v_header IN ARRAY ARRAY['To','Cc'] LOOP
        IF v_header='Cc' AND v_cc='[]' THEN CONTINUE; END IF;
        v_raw:=v_raw||v_header||': '||public.email_header_value((
          SELECT string_agg(COALESCE(r->>'name',r->>'email')||' <'||(r->>'email')||'>',', ')
            FROM jsonb_array_elements(CASE WHEN v_header='To' THEN v_to ELSE v_cc END) r
        ))||E'\r\n';
      END LOOP;
      IF NULLIF(v_reply,'') IS NOT NULL THEN
        v_raw:=v_raw||'Reply-To: '||public.email_header_value(v_reply)||E'\r\n';
      END IF;
      v_raw:=v_raw||CASE v_priority
        WHEN 1 THEN E'X-Priority: 1 (High)\r\nImportance: high\r\n'
        WHEN -1 THEN E'X-Priority: 5 (Low)\r\nImportance: low\r\n' ELSE '' END;
      IF p_draft->>'sensitivity' IS NOT NULL THEN
        v_raw:=v_raw||'Sensitivity: '||public.email_header_value(p_draft->>'sensitivity')||E'\r\n';
      END IF;
      IF v_read THEN
        v_raw:=v_raw||'Disposition-Notification-To: '||public.email_header_value(v_from)||E'\r\n';
      END IF;
      IF jsonb_array_length(p_draft->'voteOptions')>0 THEN
        v_raw:=v_raw||'X-Mailserver-Voting: '||public.email_header_value(
          array_to_string(ARRAY(SELECT jsonb_array_elements_text(p_draft->'voteOptions')),';'))
          ||E'\r\n';
      END IF;
      IF NULLIF(p_draft->>'voteResponse','') IS NOT NULL THEN
        v_raw:=v_raw||'X-Mailserver-Vote-Response: '||
          public.email_header_value(p_draft->>'voteResponse')||E'\r\n';
      END IF;
      v_raw:=v_raw||'Subject: '||public.email_header_value(p_draft->>'subject')||
        E'\r\nDate: '||to_char(now() AT TIME ZONE 'UTC','Dy, DD Mon YYYY HH24:MI:SS +0000')
        ||E'\r\n';
      IF NULLIF(v_html,'') IS NULL THEN
        v_raw:=v_raw||E'Content-Type: text/plain; charset=utf-8\r\n\r\n'||COALESCE(v_text,'');
      ELSE
        v_raw:=v_raw||'Content-Type: multipart/alternative; boundary="boundary_replacement"'||
          E'\r\n\r\n--boundary_replacement\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'||
          COALESCE(v_text,'')||E'\r\n--boundary_replacement\r\n'||
          E'Content-Type: text/html; charset=utf-8\r\n\r\n'||v_html||
          E'\r\n--boundary_replacement--\r\n';
      END IF;
      v_size:=v_size+octet_length(v_raw);
      IF v_size>26214400 OR public.check_quota(p_mailbox_id,v_size) IS NOT TRUE THEN
        RAISE EXCEPTION 'shared draft replacement was rejected' USING ERRCODE='BZ301';
      END IF;
      INSERT INTO public.messages(mailbox_id,folder_id,message_id,subject,from_addr,from_name,
        to_addrs,cc_addrs,bcc_addrs,reply_to,in_reply_to,reply_parent_id,reply_parent_received_at,
        body_text,body_html,size_bytes,has_attachments,thread_id,raw_ref,sent_at,is_draft,
        submission_handed_off,imap_uid,priority,sensitivity,read_receipt_requested,
        delivery_receipt_requested,vote_options,scheduled_at)
      VALUES(p_mailbox_id,v_folder,v_mid,p_draft->>'subject',v_from,v_name,v_to,v_cc,v_bcc,v_reply,
        v_in_reply_to,v_reply_parent_id,v_reply_parent_received,v_text,v_html,v_size,v_parts<>'[]',
        v_thread_id,v_raw,COALESCE(v_scheduled,now()),true,false,
        public.next_imap_uid_for_tag(v_folder),v_priority,p_draft->>'sensitivity',v_read,
        COALESCE((p_draft->>'deliveryReceiptRequested')::boolean,false),
        p_draft->'voteOptions',v_scheduled)
      RETURNING id,received_at INTO v_new_id,v_new_received;
      INSERT INTO public.message_attachments(message_id,received_at,blob_sha256,content_type,
        filename,content_id,disposition,size_bytes)
      SELECT v_new_id,v_new_received,part->>'blobId',
        COALESCE(part->>'type','application/octet-stream'),part->>'name',part->>'cid',
        COALESCE(part->>'disposition','attachment'),b.size_bytes
        FROM jsonb_array_elements(v_parts) part JOIN public.blobs b ON b.sha256=part->>'blobId';
      INSERT INTO public.message_tags(message_id,received_at,tag_id,added_by,is_primary)
        VALUES(v_new_id,v_new_received,v_folder,'user',true);
      v_email_state:=public.notify_state_change(p_mailbox_id,NULL,v_new_id,'created');
    EXCEPTION WHEN data_exception OR check_violation THEN
      RAISE EXCEPTION 'invalid shared draft replacement' USING ERRCODE='BZ301';
    END;
  END IF;
  SELECT received_at INTO v_new_received FROM messages
   WHERE mailbox_id=p_mailbox_id AND id=v_new_id AND is_draft AND NOT is_deleted;
  IF NOT FOUND THEN RAISE EXCEPTION 'replacement draft is unavailable' USING ERRCODE='BZ304'; END IF;
  SELECT encode(digest(jsonb_build_object('rawRef',m.raw_ref,'subject',m.subject,'from',m.from_addr,
    'to',m.to_addrs,'cc',m.cc_addrs,'bcc',m.bcc_addrs,'text',m.body_text,'html',m.body_html)::text,'sha256'),'hex')
    INTO v_content_digest FROM messages m WHERE m.mailbox_id=p_mailbox_id AND m.id=v_new_id AND m.received_at=v_new_received;
  SELECT encode(digest(COALESCE(string_agg(ma.blob_sha256||':'||ma.size_bytes::text,',' ORDER BY ma.blob_sha256,ma.size_bytes),'empty'),'sha256'),'hex')
    INTO v_attachment_digest FROM message_attachments ma WHERE ma.message_id=v_new_id AND ma.received_at=v_new_received;
  INSERT INTO mail_draft_revisions(draft_session_id,revision,message_id,received_at,editor_user_id,
    content_digest,attachment_digest) VALUES(p_draft_session_id,p_base_revision+1,v_new_id,v_new_received,
    p_actor_user_id,v_content_digest,v_attachment_digest);
  IF v_email_state IS NULL THEN
    SELECT jmap_email_state INTO v_email_state FROM mailboxes WHERE id=p_mailbox_id;
  END IF;
  IF v_email_state IS NOT NULL THEN
    PERFORM set_config('app.imap_retire_modseq',(GREATEST(v_email_state,0)+1)::text,true);
  END IF;
  PERFORM delete_draft_message(v_session.message_id,v_session.received_at,p_mailbox_id,false);
  PERFORM set_config('app.imap_retire_modseq','',true);
  IF v_email_state IS NOT NULL THEN
    PERFORM append_email_change(p_mailbox_id,v_email_state,v_session.message_id,'destroyed',
      COALESCE(v_old_primary_tag,v_old_folder_id),v_old_imap_uid);
  END IF;
  UPDATE mail_draft_collaboration SET message_id=v_new_id,received_at=v_new_received,
    content_revision=p_base_revision+1,lease_expires_at=statement_timestamp()+interval '2 minutes',
    generation=generation+1,last_operation_id=p_operation_id,updated_at=statement_timestamp()
   WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id RETURNING * INTO v_session;
  v_state:=notify_mailwork_state(p_mailbox_id,'draft',p_draft_session_id::text,'updated');
  v_result:=jsonb_build_object('accountId',p_mailbox_id::text,'id',p_draft_session_id,
    'contentRevision',v_session.content_revision::text,'leaseEpoch',v_session.lease_epoch::text,
    'leaseExpiresAt',v_session.lease_expires_at,'messageId',v_new_id::text,'receivedAt',v_new_received,
    'state',v_state::text,'replayed',false);
  INSERT INTO mail_work_operations(operation_id,mailbox_id,actor_user_id,operation_kind,request_digest,result)
    VALUES(p_operation_id,p_mailbox_id,p_actor_user_id,'draft_save',p_request_digest,v_result);
  RETURN v_result;
END $$;

ALTER FUNCTION public.mail_draft_replace(bigint,bigint,uuid,uuid,bigint,bigint,jsonb,text)
  OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_draft_replace(bigint,bigint,uuid,uuid,bigint,bigint,jsonb,text)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  public.mail_draft_replace(bigint,bigint,uuid,uuid,bigint,bigint,jsonb,text)
  TO setjoin_app, setjoin_worker, setjoin_owner;

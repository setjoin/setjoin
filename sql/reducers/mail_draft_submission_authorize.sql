-- audit: EXEMPT mailbox-scoped draft collaboration reducer outside WP3 MUST classes
CREATE OR REPLACE FUNCTION mail_draft_submission_authorize(
  p_mailbox_id bigint,p_actor_user_id bigint,p_draft_session_id uuid,
  p_expected_epoch bigint,p_expected_revision bigint,p_message_id bigint,p_received_at timestamptz
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public,pg_temp SET timezone = 'UTC' AS $$
DECLARE v_draft mail_draft_collaboration%ROWTYPE;
BEGIN
  -- Canonical #481 lock order: acquire mailboxes lock before draft/message rows.
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  SELECT * INTO v_draft FROM mail_draft_collaboration WHERE draft_session_id=p_draft_session_id
    AND mailbox_id=p_mailbox_id FOR UPDATE;
  IF NOT FOUND OR v_draft.state IS DISTINCT FROM 'active'
     OR v_draft.lease_holder_user_id IS DISTINCT FROM p_actor_user_id
     OR v_draft.lease_expires_at IS NULL OR v_draft.lease_expires_at<=statement_timestamp()
     OR v_draft.lease_epoch IS DISTINCT FROM p_expected_epoch
     OR v_draft.content_revision IS DISTINCT FROM p_expected_revision
     OR v_draft.message_id IS DISTINCT FROM p_message_id
     OR v_draft.received_at IS DISTINCT FROM p_received_at THEN
    RAISE EXCEPTION 'shared draft submission lease or revision is stale' USING ERRCODE='BZ304';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM mailbox_delegates d WHERE d.mailbox_id=p_mailbox_id
      AND d.user_id=p_actor_user_id AND d.permission IN ('send_as','send_on_behalf') FOR SHARE) THEN
    RAISE EXCEPTION 'shared draft send permission was revoked' USING ERRCODE='BZ005';
  END IF;
  -- A lease may have been handed to a delegate with different sending rights.
  -- Validate its selector before consuming it. Dispatch locks the wire identity.
  PERFORM public.mail_submit_identity(p_actor_user_id,p_mailbox_id,v_draft.final_sender_address,NULL,false);
  UPDATE mail_draft_collaboration SET state='submitted',lease_holder_user_id=NULL,lease_expires_at=NULL,
    generation=generation+1,updated_at=statement_timestamp() WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id
    AND lease_holder_user_id=p_actor_user_id AND message_id=p_message_id AND received_at=p_received_at;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'shared draft submission lease or revision is stale' USING ERRCODE='BZ304';
  END IF;
  PERFORM notify_mailwork_state(p_mailbox_id,'draft',p_draft_session_id::text,'updated');
  RETURN true;
END $$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz) TO setjoin_worker, setjoin_owner;

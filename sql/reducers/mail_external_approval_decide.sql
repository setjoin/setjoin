-- mail_external_approval_decide: outbound external-send approval consumer wrapper (T7).
-- Delegates to approval_decide (SoD + approver-authorization + audit + notify), then:
--   approved → REPLAY the held send verbatim via send(..., p_skip_approval => true). The
--              replay runs the FULL send path (Sent copy, quota bump, outbound queue) the
--              hold deferred; the request is marked 'applied'.
--   denied   → deliver a non-delivery notification (NDR) to the sender's own mailbox
--              (mailer-daemon system message), mirroring scheduled_action_dsn.
-- SECURITY INVOKER (no privilege elevation beyond the caller). Returns the final
-- lifecycle status ('applied' | 'apply_failed' | 'denied'). Errors propagate from approval_decide
-- (BZ106 SoD / BZ107 not-the-approver / BZ108 not-found-or-not-pending).
CREATE OR REPLACE FUNCTION mail_external_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text,
  p_signed_exp bigint
) RETURNS text
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_status text;
  v_approved_revision bigint;
  v_submitter bigint;
  v_p      jsonb;
  v_sent_id bigint;
  v_rcpts jsonb;
  v_recipient jsonb;
  v_ordinal bigint;
  v_origin text;
  v_previous_request text;
  v_plan jsonb;
  v_envelope jsonb;
  v_recipients jsonb;
  v_mode text;
  v_mailbox_id bigint;
  v_previous_skip text := current_setting('app.skip_vacation',true);
BEGIN
  -- Preserve consumer mismatch semantics without letting an app session
  -- apply a real mail decision outside the worker transaction.
  IF NOT public.rls_caller_is_privileged() THEN
    IF NOT EXISTS (SELECT 1 FROM public.approval_requests
       WHERE id=p_request_id AND consumer_type='mail.external_send') THEN
      RAISE EXCEPTION 'approval request does not match mail.external_send' USING ERRCODE='BZ108';
    END IF;
    RAISE EXCEPTION 'Mail release requires worker authority' USING ERRCODE='42501';
  END IF;
  -- A decision (including a denial) must never borrow a pending dispatch
  -- or clear its declaration and let it continue as a legacy submission.
  IF NULLIF(current_setting('app.smtp_submission_transfer',true),'') IS NOT NULL THEN
    RAISE serialization_failure USING MESSAGE='Unexpected SMTP transfer during approval';
  END IF;
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment, p_signed_exp);

  SELECT payload,revision,requester_user_id INTO v_p,v_approved_revision,v_submitter FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'mail.external_send'
     AND status = v_status AND decided_by_user_id = p_actor FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request does not match mail.external_send' USING ERRCODE = 'BZ108';
  END IF;

  IF v_status = 'approved' THEN
    BEGIN
    IF v_submitter IS DISTINCT FROM (v_p->>'p_user_id')::bigint THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;

    -- Replay the original submission. p_skip_approval => true bypasses the hold so this
    -- runs the Sent copy + quota bump + outbound queue exactly as a fresh send would.
    v_origin := v_p->>'p_webhook_origin';
    IF v_origin='smtp_submission' THEN
      -- Legacy SMTP holds have no declaration. A corrupt present verdict
      -- must never silently downgrade an accepted binary object to DATA.
      IF v_p ? 'requires_binarymime' AND (
           jsonb_typeof(v_p->'requires_binarymime') IS DISTINCT FROM 'boolean'
           OR (v_p->'requires_binarymime'='true'::jsonb AND (
             jsonb_typeof(v_p->'p_message_id') IS DISTINCT FROM 'string'
             OR v_p->>'p_message_id'=''))) THEN
        RAISE EXCEPTION 'Invalid SMTP transfer mode' USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
      END IF;
      -- A held submission cannot be reparsed here. Older requests without
      -- the automatic-submission verdict still release but cannot answer.
      IF v_p->'suppress_vacation' IS DISTINCT FROM 'false'::jsonb THEN
        PERFORM set_config('app.skip_vacation','true',true);
      END IF;
      -- The approved payload supplies the actual destinations. Publication
      -- ordinals can differ, and an encrypted replay uses the saved verdict.
      v_mode := COALESCE(v_p#>>'{authority,mode}','owner');
      v_mailbox_id := (v_p->>'p_mailbox_id')::bigint;
      -- Normalize legacy null lists in memory only. Never rewrite evidence.
      v_p := v_p || jsonb_build_object(
        'p_to_addrs',COALESCE(NULLIF(v_p->'p_to_addrs','null'::jsonb),'[]'::jsonb),
        'p_cc_addrs',COALESCE(NULLIF(v_p->'p_cc_addrs','null'::jsonb),'[]'::jsonb),
        'p_bcc_addrs',COALESCE(NULLIF(v_p->'p_bcc_addrs','null'::jsonb),'[]'::jsonb));
      IF (v_p->>'p_is_encrypted')::boolean AND v_p#>'{evidence,effective}' IS NOT NULL THEN
        v_recipients := COALESCE(NULLIF(v_p#>'{evidence,effective,to_addrs}','null'::jsonb),'[]'::jsonb)
          || COALESCE(NULLIF(v_p#>'{evidence,effective,cc_addrs}','null'::jsonb),'[]'::jsonb)
          || COALESCE(NULLIF(v_p#>'{evidence,effective,bcc_addrs}','null'::jsonb),'[]'::jsonb);
      ELSE
        v_recipients := (v_p->'p_to_addrs') || (v_p->'p_cc_addrs') || (v_p->'p_bcc_addrs');
      END IF;
      IF jsonb_array_length(v_recipients)>1000 THEN
        RAISE EXCEPTION 'Invalid recipients' USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
      END IF;
      SELECT COALESCE(jsonb_agg(addr->>'email' ORDER BY n),'[]'::jsonb) INTO v_envelope
        FROM jsonb_array_elements(v_recipients) WITH ORDINALITY AS recipients(addr,n);
      -- approval_decide already owns the request. Contention and fence
      -- errors escape the authority handler and undo the decision itself.
      PERFORM set_config('app.smtp_submission_phase','replay',true);
      v_plan := public.smtp_submission_reserve(v_submitter,v_mailbox_id,v_p->>'p_from_addr',
        v_mode,v_envelope,v_p->>'p_raw_ref');
      IF v_p->'requires_binarymime'='true'::jsonb THEN
        PERFORM set_config('app.smtp_submission_transfer',jsonb_build_object(
          'xid',pg_current_xact_id()::text,'raw_ref',v_p->>'p_raw_ref',
          'message_id',v_p->>'p_message_id','requires_binarymime',true)::text,true);
      END IF;
    END IF;
    v_rcpts := COALESCE(NULLIF(v_p->'p_webhook_envelope_rcpts','null'::jsonb),
      COALESCE(v_p->'p_to_addrs','[]'::jsonb)
        || COALESCE(v_p->'p_cc_addrs','[]'::jsonb)
        || COALESCE(v_p->'p_bcc_addrs','[]'::jsonb));
    IF v_origin='smtp_submission' AND (jsonb_typeof(v_rcpts)<>'array' OR v_rcpts='[]'::jsonb
        OR jsonb_array_length(v_rcpts)>1000) THEN
      RAISE EXCEPTION 'Invalid envelope' USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
    END IF;
    PERFORM set_config('app.webhook_origin',COALESCE(v_origin,''),true);
    PERFORM set_config('app.webhook_envelope_rcpts',v_rcpts::text,true);
    -- Pass only the row handle. send() checks the approved row and original
    -- mailbox under its lock. Restore the prior context after this one send.
    -- A failed send aborts this transaction and its local settings together.
    v_previous_request := current_setting('app.mail_approval_request_id',true);
    PERFORM set_config('app.mail_approval_request_id',p_request_id::text,true);
    IF v_p ? 'evidence' THEN
    v_sent_id := send(
      (v_p->>'p_user_id')::bigint,
      (v_p->>'p_mailbox_id')::bigint,
      v_p->>'p_raw_ref',
      v_p->>'p_message_id',
      v_p->>'p_from_addr',
      v_p->'p_to_addrs',
      v_p->'p_cc_addrs',
      v_p->'p_bcc_addrs',
      v_p->>'p_subject',
      v_p->>'p_in_reply_to',
      v_p->>'p_references_hdr',
      v_p->>'p_body_text',
      v_p->>'p_body_html',
      (v_p->>'p_size_bytes')::bigint,
      (v_p->>'p_has_attachments')::boolean,
      (v_p->>'p_send_at')::timestamptz,
      (v_p->>'p_is_encrypted')::boolean,
      true,                                  -- p_skip_approval: do not re-hold
      (v_p->>'p_source_message_id')::bigint,
      (v_p->>'p_source_received_at')::timestamptz,
      v_p#>>'{authority,mode}',v_p->'evidence'
    );
    ELSE
      -- A pre-upgrade request has no delegated grant generation.
      IF NOT EXISTS (SELECT 1 FROM public.mailboxes WHERE id=(v_p->>'p_mailbox_id')::bigint
          AND user_id=v_submitter AND enabled FOR UPDATE) THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
    v_sent_id := send(
      (v_p->>'p_user_id')::bigint,
      (v_p->>'p_mailbox_id')::bigint,
      v_p->>'p_raw_ref',
      v_p->>'p_message_id',
      v_p->>'p_from_addr',
      v_p->'p_to_addrs',
      v_p->'p_cc_addrs',
      v_p->'p_bcc_addrs',
      v_p->>'p_subject',
      v_p->>'p_in_reply_to',
      v_p->>'p_references_hdr',
      v_p->>'p_body_text',
      v_p->>'p_body_html',
      (v_p->>'p_size_bytes')::bigint,
      (v_p->>'p_has_attachments')::boolean,
      (v_p->>'p_send_at')::timestamptz,
      (v_p->>'p_is_encrypted')::boolean,
      true,                                  -- p_skip_approval: do not re-hold
      (v_p->>'p_source_message_id')::bigint,
      (v_p->>'p_source_received_at')::timestamptz
    );
    END IF;
    IF v_origin='smtp_submission' THEN
      PERFORM set_config('app.smtp_submission_transfer','',true);
      IF public.smtp_submission_plan(v_submitter,v_mailbox_id,v_p->>'p_from_addr',v_mode,v_envelope)
         IS DISTINCT FROM v_plan THEN
        RAISE serialization_failure USING MESSAGE='SMTP approval routing changed';
      END IF;
      PERFORM set_config('app.smtp_submission_reservation','',true);
      PERFORM set_config('app.smtp_submission_phase','',true);
      PERFORM set_config('app.skip_vacation',COALESCE(v_previous_skip,''),true);
    END IF;
    PERFORM set_config('app.mail_approval_request_id',COALESCE(v_previous_request,''),true);

    IF v_sent_id IS NULL THEN
      RAISE EXCEPTION 'approved send did not complete' USING ERRCODE = 'BZ108';
    END IF;
    IF NOT (v_p ? 'evidence') AND v_origin IN ('smtp_submission','jmap_submission') THEN
      FOR v_recipient,v_ordinal IN
        SELECT value,ordinality FROM jsonb_array_elements(v_rcpts) WITH ORDINALITY
      LOOP
        PERFORM webhook_mail_committed_publish(
          v_sent_id,'mail.sent','approval_replay',v_p->>'p_from_addr',
          CASE WHEN jsonb_typeof(v_recipient)='string' THEN v_recipient #>> '{}'
               ELSE v_recipient->>'email' END,
          v_ordinal::integer);
      END LOOP;
    END IF;

    EXCEPTION WHEN SQLSTATE 'BZ002' OR SQLSTATE 'BZ003' THEN
      UPDATE public.approval_requests ar SET status='apply_failed'
       WHERE ar.id=p_request_id AND ar.consumer_type='mail.external_send'
         AND ar.status='approved' AND ar.decided_by_user_id=p_actor
         AND ar.requester_user_id=v_submitter AND ar.revision=v_approved_revision;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Approval state changed' USING ERRCODE='BZ108';
      END IF;
      PERFORM public.audit_write(p_actor,'approval_apply_failed','approval_request',p_request_id,NULL,
        jsonb_build_object('consumer_type','mail.external_send','reason','send_authority_unavailable'),
        NULL,p_comment,'core');
      PERFORM public.app_notify('approval_decided',
        json_build_object('request_id',p_request_id,'status','apply_failed')::text);
      RETURN 'apply_failed';
    END;
    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'mail.external_send'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor
       AND ar.requester_user_id=v_submitter AND ar.revision=v_approved_revision;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
    END IF;

    PERFORM audit_write(
      p_actor, 'approval_applied', 'approval_request', p_request_id,
      NULL, jsonb_build_object('consumer_type', 'mail.external_send'),
      NULL, p_comment, 'core'
    );

    RETURN 'applied';
  END IF;

  IF v_status = 'denied' THEN
    -- Notify the sender their message did not go out. Shared NDR helper so the
    -- expiry sweep (approval_expire_due) can reuse the same path without duplication.
    PERFORM mail_external_ndr(p_request_id, p_comment);
  END IF;

  RETURN v_status;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER;

CREATE OR REPLACE FUNCTION mail_external_approval_decide(
  p_request_id bigint, p_actor bigint, p_decision text, p_comment text
) RETURNS text LANGUAGE plpgsql VOLATILE
SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  RETURN public.mail_external_approval_decide(p_request_id, p_actor, p_decision, p_comment, NULL::bigint);
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_external_approval_decide(bigint,bigint,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_external_approval_decide(bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mail_external_approval_decide(bigint,bigint,text,text) TO setjoin_app, setjoin_worker;
ALTER FUNCTION public.mail_external_approval_decide(bigint,bigint,text,text,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_external_approval_decide(bigint,bigint,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mail_external_approval_decide(bigint,bigint,text,text,bigint) TO setjoin_app, setjoin_worker;

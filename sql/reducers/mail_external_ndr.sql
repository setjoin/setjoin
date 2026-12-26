-- mail_external_ndr: deliver a mailer-daemon NDR to the sender of a held
-- mail.external_send approval request. Shared by the deny path
-- (mail_external_approval_decide) and the expiry sweep (approval_expire_due)
-- to avoid duplicating the deliver() block.
-- p_reason appears in the NDR body. No-op if the sender mailbox is not found.
CREATE OR REPLACE FUNCTION mail_external_ndr(
  p_request_id bigint,
  p_reason     text
) RETURNS void AS $$
DECLARE
  v_p      jsonb;
  v_sender text;
BEGIN
  SELECT payload INTO v_p FROM public.approval_requests
   WHERE id=p_request_id AND consumer_type='mail.external_send'
     AND status IN ('denied','expired')
     AND public.rls_caller_is_privileged();
  IF NOT FOUND THEN RETURN; END IF;

  -- Both denial and the expiry sweep arrive here under the request lock.
  -- Retire only the unchanged stage created by this inline submission.
  IF v_p#>>'{evidence,version}'='17' AND v_p#>>'{evidence,submit_only}'='true' THEN
    PERFORM 1 FROM public.mailboxes WHERE id=(v_p->>'p_mailbox_id')::bigint FOR UPDATE;
    PERFORM 1 FROM public.messages m
      WHERE m.mailbox_id=(v_p->>'p_mailbox_id')::bigint
        AND m.id=(v_p->>'p_source_message_id')::bigint
        AND m.received_at=(v_p->>'p_source_received_at')::timestamptz
        AND m.message_id=v_p->>'p_message_id' AND m.is_draft AND NOT m.is_deleted
        AND m.submission_handed_off IS FALSE
        AND NOT public.mail_submission_held(m.mailbox_id,m.id,m.received_at)
        AND public.mail_source_fingerprint(m.mailbox_id,m.id,m.received_at)=v_p#>>'{evidence,source_fingerprint}'
      FOR UPDATE;
    IF FOUND THEN
      PERFORM public.delete_draft_message((v_p->>'p_source_message_id')::bigint,
        (v_p->>'p_source_received_at')::timestamptz,(v_p->>'p_mailbox_id')::bigint,true);
    END IF;
  END IF;
  SELECT email   INTO v_sender FROM mailboxes    WHERE id = (v_p->>'p_mailbox_id')::bigint;

  IF v_sender IS NOT NULL THEN
    PERFORM deliver(
      'ndr/approval/' || p_request_id::text,
      '<approval-ndr-' || p_request_id::text || '@mailserver.local>',
      'mailer-daemon@mailserver.local', 'Mail Delivery System',
      v_sender,
      jsonb_build_array(jsonb_build_object('email', v_sender)),
      '[]'::jsonb, '[]'::jsonb,
      'Your message was not approved',
      NULL, NULL,
      'Your message "' || COALESCE(v_p->>'p_subject', '(no subject)') ||
        '" to an external recipient was not approved.' ||
        CASE WHEN COALESCE(btrim(p_reason), '') <> ''
             THEN E'\n\nReason: ' || p_reason
             ELSE '' END,
      NULL,
      0, FALSE, now(),
      'pass', NULL, NULL, 0.0, NULL
    );
  END IF;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER;

ALTER FUNCTION public.mail_external_ndr(bigint,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_external_ndr(bigint,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_external_ndr(bigint,text) TO setjoin_worker;

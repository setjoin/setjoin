-- EX13-05 (#1553). The migration runner owns the transaction.
DO $preflight$
BEGIN
  IF current_user <> session_user OR current_user IN ('setjoin_app','setjoin_worker')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V025 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21841) THEN
    RAISE EXCEPTION 'V025 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24] THEN
    RAISE EXCEPTION 'V025 requires the V024 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                    AND rolbypassrls AND NOT rolsuper)
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','USAGE')
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','SET')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_worker','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_owner','MEMBER')
     OR pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V025 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

DO $acl_guard$
BEGIN
  -- Fresh catalogs may precede reducer replay. Never widen an existing application ACL.
  IF EXISTS (
    SELECT 1 FROM (VALUES
      (pg_catalog.to_regprocedure('public.mail_sent_policy(public.mailboxes,text)')),
      (pg_catalog.to_regprocedure('public.send_read_receipt(bigint,bigint,text,boolean)')),
      (pg_catalog.to_regprocedure('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)')),
      (pg_catalog.to_regprocedure('public.jmap_mailbox_get(bigint,bigint[],text[])')),
      (pg_catalog.to_regprocedure('public.agent_pending_action_claim_and_execute(bigint,uuid,inet)')),
      (pg_catalog.to_regprocedure('public.jmap_calendar_event_set_create_with_replace(bigint,bigint,text,jsonb,jsonb)')),
      (pg_catalog.to_regprocedure('public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb)'))
    ) AS existing(fn)
    WHERE fn IS NOT NULL AND NOT pg_catalog.has_function_privilege('setjoin_app',fn,'EXECUTE')
  ) THEN
    RAISE EXCEPTION 'V025 requires application EXECUTE on existing application reducers';
  END IF;
END;
$acl_guard$;

LOCK TABLE public.mailboxes, public.mailbox_delegates IN ACCESS EXCLUSIVE MODE;
SELECT pg_catalog.set_config('search_path', 'public', true);

ALTER TABLE public.mailboxes
  ADD COLUMN message_copy_for_sent_as_enabled boolean NOT NULL DEFAULT true,
  ADD COLUMN message_copy_for_send_on_behalf_enabled boolean NOT NULL DEFAULT true;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- Source: sql/reducers/mail_policy_write_guard.sql
CREATE OR REPLACE FUNCTION public.mail_policy_write_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_actor bigint;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.delegated_sent_policy = 'both'
       AND NEW.message_copy_for_sent_as_enabled AND NEW.message_copy_for_send_on_behalf_enabled THEN
      RETURN NEW;
    END IF;

    RAISE EXCEPTION
      'mailboxes must be created with the default Sent policy'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.delegated_sent_policy
       IS NOT DISTINCT FROM OLD.delegated_sent_policy
     AND NEW.message_copy_for_sent_as_enabled IS NOT DISTINCT FROM OLD.message_copy_for_sent_as_enabled
     AND NEW.message_copy_for_send_on_behalf_enabled IS NOT DISTINCT FROM OLD.message_copy_for_send_on_behalf_enabled
  THEN
    RETURN NEW;
  END IF;

  IF current_user <> 'setjoin_worker'
     OR NOT public.rls_caller_is_privileged()
  THEN
    RAISE EXCEPTION 'administrator policy command required'
      USING ERRCODE = '42501';
  END IF;

  v_actor := NULLIF(
    current_setting('app.mail_policy_actor', true),
    ''
  )::bigint;

  IF v_actor IS NULL OR v_actor IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint
     OR public.mail_delegation_admin_allowed(
       v_actor, OLD.id
     ) IS DISTINCT FROM TRUE
     OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW.domain_id IS DISTINCT FROM OLD.domain_id
  THEN
    RAISE EXCEPTION 'administrator policy command required'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_policy_write_guard() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_policy_write_guard() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_policy_write_guard() TO setjoin_worker;

-- Source: sql/reducers/mail_sent_policy.sql
-- Resolve placement from the locked target and the verified sending mode.
-- Keep mutable copy settings out of the grant identity used for replay.
CREATE OR REPLACE FUNCTION public.mail_sent_policy(p_target public.mailboxes, p_mode text)
RETURNS text LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_copy boolean;
BEGIN
  IF p_target IS NULL OR NOT COALESCE(
      p_target.delegated_sent_policy IN ('both','shared_only','delegate_only'), false) THEN
    RAISE EXCEPTION 'Invalid Sent policy' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  CASE p_mode
    WHEN 'owner' THEN RETURN 'shared_only';
    WHEN 'send_as' THEN v_copy := p_target.message_copy_for_sent_as_enabled;
    WHEN 'send_on_behalf' THEN v_copy := p_target.message_copy_for_send_on_behalf_enabled;
    ELSE RAISE EXCEPTION 'Unknown sending mode' USING ERRCODE='BZ003';
  END CASE;
  IF v_copy IS NULL THEN
    RAISE EXCEPTION 'Missing Sent copy flag' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  ELSIF v_copy THEN
    RETURN p_target.delegated_sent_policy;
  END IF;
  -- A shared-only policy forbids moving the sole copy into a personal mailbox.
  IF p_target.delegated_sent_policy='shared_only' THEN
    RAISE EXCEPTION 'No permitted Sent destination' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  RETURN 'delegate_only';
END;
$$;

REVOKE ALL ON FUNCTION public.mail_sent_policy(public.mailboxes,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mail_sent_policy(public.mailboxes,text) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/mail_submit_identity.sql
CREATE OR REPLACE FUNCTION public.mail_submit_identity(
  p_user_id bigint, p_mailbox_id bigint, p_from_addr text, p_mode text, p_lock boolean
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_actor public.users%ROWTYPE;
  v_box public.mailboxes%ROWTYPE;
  v_personal bigint;
  v_mode text := p_mode;
  v_selector text := lower(btrim(p_from_addr));
  v_shared text;
  v_behalf boolean;
  v_grant public.mailbox_delegates%ROWTYPE;
BEGIN
  IF p_lock THEN
    PERFORM 1 FROM public.users WHERE id=p_user_id FOR SHARE;
    PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id
      OR (user_id=p_user_id AND is_primary) ORDER BY id FOR UPDATE;
    PERFORM 1 FROM public.mailbox_lifecycle l JOIN public.mailboxes mb ON mb.id=l.mailbox_id
      WHERE mb.id=p_mailbox_id OR (mb.user_id=p_user_id AND mb.is_primary)
      ORDER BY l.mailbox_id FOR SHARE OF l;
    PERFORM 1 FROM public.mailbox_delegates
      WHERE mailbox_id=p_mailbox_id AND user_id=p_user_id ORDER BY permission FOR SHARE;
    PERFORM 1 FROM public.aliases a JOIN public.mailboxes m ON m.id=a.mailbox_id
      WHERE lower(a.email)=v_selector AND (a.mailbox_id=p_mailbox_id
        OR (m.user_id=p_user_id AND m.is_primary)) FOR SHARE OF a;
  END IF;
  SELECT * INTO v_actor FROM public.users WHERE id=p_user_id AND enabled;
  SELECT * INTO v_box FROM public.mailboxes WHERE id=p_mailbox_id AND enabled
    AND public.mailbox_lifecycle_access_allowed(id);
  IF v_actor.id IS NULL OR v_box.id IS NULL THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ002', HINT='{"type":"forbidden"}';
  END IF;
  IF NULLIF(v_selector,'') IS NULL OR v_selector ~ '[[:cntrl:]]' OR p_from_addr<>btrim(p_from_addr) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  SELECT id INTO v_personal FROM public.mailboxes WHERE user_id=p_user_id AND is_primary
    AND enabled AND public.mailbox_lifecycle_access_allowed(id);
  IF lower(v_box.email)=v_selector THEN
    v_shared := v_box.email;
  ELSE
    SELECT email INTO v_shared FROM public.aliases WHERE mailbox_id=p_mailbox_id AND lower(email)=v_selector;
  END IF;
  IF v_box.user_id=p_user_id THEN
    IF v_shared IS NULL OR COALESCE(v_mode,'owner') <> 'owner' THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    v_mode := 'owner';
  ELSE
    v_behalf := lower(v_actor.email)=v_selector OR EXISTS (
      SELECT 1 FROM public.aliases WHERE mailbox_id=v_personal AND lower(email)=v_selector);
    IF v_mode IS NULL THEN
      IF v_shared IS NOT NULL AND v_behalf THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_mode := CASE WHEN v_shared IS NOT NULL THEN 'send_as' ELSE 'send_on_behalf' END;
    END IF;
    SELECT * INTO v_grant FROM public.mailbox_delegates d
    WHERE d.mailbox_id=p_mailbox_id AND d.user_id=p_user_id
      AND d.permission=v_mode
      AND ((v_mode='send_as' AND v_shared IS NOT NULL)
        OR (v_mode='send_on_behalf' AND v_behalf AND v_shared IS NULL));
    IF v_grant.grant_instance IS NULL OR (v_personal IS NULL AND public.mail_sent_policy(v_box,v_mode) <> 'shared_only') THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
  END IF;
  RETURN jsonb_build_object('actor_user_id',p_user_id,'submission_mailbox_id',p_mailbox_id,
    'personal_mailbox_id',v_personal,'mode',v_mode,'permission',v_grant.permission,
    'grant_instance',v_grant.grant_instance,'authorized_from',v_selector,'envelope_from',v_selector,
    'wire_from',CASE WHEN v_mode='send_on_behalf' THEN v_box.email ELSE v_shared END,
    'wire_from_name',CASE WHEN v_mode='owner' THEN v_actor.display_name
                          ELSE COALESCE(NULLIF(btrim(v_box.display_name),''),v_box.email) END,
    'sender_addr',CASE WHEN v_mode='send_on_behalf' THEN v_actor.email END);
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_submit_identity(bigint,bigint,text,text,boolean) TO setjoin_worker;

-- Source: sql/reducers/mail_draft_submission_authorize.sql
-- audit: EXEMPT mailbox-scoped draft collaboration reducer outside WP3 MUST classes
CREATE OR REPLACE FUNCTION mail_draft_submission_authorize(
  p_mailbox_id bigint,p_actor_user_id bigint,p_draft_session_id uuid,
  p_expected_epoch bigint,p_expected_revision bigint,p_message_id bigint,p_received_at timestamptz
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public SET timezone = 'UTC' AS $$
DECLARE v_draft mail_draft_collaboration%ROWTYPE;
BEGIN
  -- Canonical #481 lock order: acquire mailboxes lock before draft/message rows.
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  SELECT * INTO v_draft FROM mail_draft_collaboration WHERE draft_session_id=p_draft_session_id
    AND mailbox_id=p_mailbox_id FOR UPDATE;
  IF NOT FOUND OR v_draft.state<>'active' OR v_draft.lease_holder_user_id<>p_actor_user_id
     OR v_draft.lease_expires_at<=statement_timestamp() OR v_draft.lease_epoch<>p_expected_epoch
     OR v_draft.content_revision<>p_expected_revision OR v_draft.message_id<>p_message_id
     OR v_draft.received_at<>p_received_at THEN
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
  PERFORM notify_mailwork_state(p_mailbox_id,'draft',p_draft_session_id::text,'updated');
  RETURN true;
END $$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz) TO setjoin_worker;

-- Source: sql/reducers/mail_sent_finalize.sql
CREATE OR REPLACE FUNCTION public.mail_sent_finalize(
  p_user_id bigint, p_mailbox_id bigint, p_submission jsonb, p_handoff_at timestamptz
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public SET timezone = 'UTC' AS $$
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
  SELECT public.mail_sent_policy(mb,v_identity->>'mode')
    INTO STRICT v_policy FROM public.mailboxes mb WHERE mb.id=p_mailbox_id;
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

-- Source: sql/reducers/send.sql
-- send(): called by JMAP EmailSubmission when a user sends a message.
-- Validates authorization, runs outbound transport rules, saves to Sent,
-- queues for SMTP delivery, and notifies clients.
--
-- INPUT: p_user_id (BIGINT, REQUIRED) — authenticated user performing the send
-- INPUT: p_mailbox_id (BIGINT, REQUIRED) — sending mailbox (ownership verified)
-- INPUT: p_raw_ref (TEXT, REQUIRED) — RFC 5322 raw message (MinIO path or inline)
-- INPUT: p_from_addr (TEXT, REQUIRED) — verified against send_as delegation
-- INPUT: p_to_addrs, p_cc_addrs, p_bcc_addrs (JSONB) — recipient arrays
-- INPUT: p_subject, p_body_text, p_body_html (TEXT) — message content
-- INPUT: p_size_bytes (BIGINT) — checked against check_quota()
-- AUTHORIZATION: ownership or explicit send_as / send_on_behalf verified before dispatch
-- deps: dlp_check_outbound
CREATE OR REPLACE FUNCTION send(
  p_user_id         BIGINT,
  p_mailbox_id      BIGINT,    -- the sending mailbox (personal or shared)
  p_raw_ref         TEXT,      -- MinIO path to the composed RFC 5322 message
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs        JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_send_at         TIMESTAMPTZ DEFAULT NULL,   -- NULL = send now; future = scheduled send
  p_is_encrypted    BOOLEAN DEFAULT FALSE,       -- SP1: TRUE = encrypted-at-rest (raw_ref ciphertext); null the body cols, skip signature-append
  p_skip_approval   BOOLEAN DEFAULT FALSE,       -- T7: TRUE = bypass the external-send approval hold (set only by the approve-replay path)
  -- Attachment-metadata source for LOCAL delivery: threaded straight through to
  -- deliver() (see deliver.sql) so a local recipient's copy inherits the SAME
  -- message_attachments rows as the Sent copy (jmap_email_submission_set copies
  -- them onto the Sent copy separately, AFTER this call returns — local delivery
  -- has no other way to see them). Callers with nothing to copy (health-check
  -- alerts, vacation auto-reply — both p_has_attachments=>FALSE) simply omit it.
  p_source_message_id   BIGINT DEFAULT NULL,
  p_source_received_at  TIMESTAMPTZ DEFAULT NULL
) RETURNS BIGINT SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_mailbox       RECORD;
  v_sent_folder   BIGINT;
  v_message_id    BIGINT;
  v_rcpts         TEXT[];
  v_rcpt          TEXT;
  v_domain        TEXT;
  v_is_local      BOOL;
  v_is_owner boolean;
  v_parent_id     BIGINT;
  v_parent_at     TIMESTAMPTZ;
  v_parent_thread TEXT;
  v_dlp_enabled   BOOL;
  v_dlp_attachments JSONB;
  v_has_att_snap  BOOL := FALSE;
  v_smtp_att_raw  TEXT;
  v_dlp_violation RECORD;
  v_prev_timeout  TEXT := current_setting('statement_timeout', true);
BEGIN
  IF p_user_id IS NOT NULL THEN
    PERFORM 1 FROM public.users WHERE id=p_user_id AND enabled FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'User unavailable' USING ERRCODE='BZ002';
    END IF;
  END IF;
  PERFORM 1 FROM mailboxes mb WHERE mb.id=p_mailbox_id
     OR (mb.user_id=p_user_id AND mb.is_primary) ORDER BY mb.id FOR UPDATE;
  SELECT mb.* INTO v_mailbox FROM mailboxes mb
  WHERE mb.id = p_mailbox_id AND mb.enabled = TRUE AND public.mailbox_lifecycle_access_allowed(mb.id)
  FOR UPDATE;

  IF v_mailbox.id IS NULL THEN
    RAISE EXCEPTION 'Mailbox not found or disabled'
      USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'user_id', p_user_id)::TEXT;
  END IF;

  IF NOT public.rls_caller_is_privileged() AND (p_user_id IS NULL
     OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint
     OR p_skip_approval OR p_is_encrypted) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  v_is_owner := p_user_id IS NOT NULL AND v_mailbox.user_id IS NOT DISTINCT FROM p_user_id;
  IF v_is_owner AND p_is_encrypted AND NOT p_skip_approval AND public.rls_caller_is_privileged() THEN
    RETURN public.send(p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_from_addr,p_to_addrs,
      p_cc_addrs,p_bcc_addrs,p_subject,p_in_reply_to,p_references_hdr,p_body_text,p_body_html,
      p_size_bytes,p_has_attachments,p_send_at,true,false,p_source_message_id,p_source_received_at,'owner','{}');
  END IF;
  IF p_user_id IS NOT NULL AND NOT v_is_owner THEN
    IF NOT public.rls_caller_is_privileged() OR p_skip_approval OR NOT EXISTS (
        SELECT 1 FROM public.mailbox_delegates WHERE mailbox_id=p_mailbox_id
        AND user_id=p_user_id AND permission IN ('send_as','send_on_behalf')) THEN
      RAISE EXCEPTION 'User cannot send from this mailbox' USING ERRCODE='BZ002';
    END IF;
    RETURN public.send(p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_from_addr,p_to_addrs,
      p_cc_addrs,p_bcc_addrs,p_subject,p_in_reply_to,p_references_hdr,p_body_text,p_body_html,
      p_size_bytes,p_has_attachments,p_send_at,p_is_encrypted,false,p_source_message_id,
      p_source_received_at,NULL,'{}');
  END IF;
  IF p_from_addr IS NULL OR btrim(p_from_addr)='' OR
     (lower(p_from_addr)<>lower(v_mailbox.email) AND NOT EXISTS (
       SELECT 1 FROM public.aliases WHERE mailbox_id=p_mailbox_id
         AND lower(email)=lower(p_from_addr) FOR SHARE)) THEN
    RAISE EXCEPTION 'Not authorized to send from this address'
      USING ERRCODE='BZ003', HINT='{"type":"send_as_unauthorized"}';
  END IF;

  -- 2. Sending quota check (reset daily by pg_cron)
  IF v_mailbox.sending_quota_reset_at < CURRENT_DATE THEN
    UPDATE mailboxes SET sending_sent_today = 0, sending_quota_reset_at = CURRENT_DATE
    WHERE id = p_mailbox_id;
    v_mailbox.sending_sent_today := 0;
  END IF;

  IF v_mailbox.sending_sent_today >= v_mailbox.sending_quota_day THEN
    RAISE EXCEPTION 'Daily sending quota reached'
      USING ERRCODE = 'BZ004', HINT = jsonb_build_object('type', 'sending_quota_exceeded', 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- Resolve once, before an approval can park this submission. During replay
  -- only an exact live parent of the locked, approved request is eligible.
  -- Missing and explicitly unresolved snapshots never fall back to a fresh
  -- Message-ID lookup, even if that header is now unique.
  IF v_is_owner AND NULLIF(p_in_reply_to, '') IS NOT NULL
     AND NULLIF(current_setting('app.current_agent_grant_id', true), '') IS NULL THEN
    IF p_skip_approval THEN
      SELECT m.id, m.received_at, m.thread_id INTO v_parent_id, v_parent_at, v_parent_thread
        FROM public.approval_requests a
        CROSS JOIN LATERAL public.verified_reply_parent(p_mailbox_id,
          (a.payload #>> '{reply_parent,id}')::bigint,
          (a.payload #>> '{reply_parent,received_at}')::timestamptz, p_in_reply_to) m
       WHERE a.id = NULLIF(current_setting('app.mail_approval_request_id', true), '')::bigint
         AND public.rls_caller_is_privileged()
         AND a.consumer_type = 'mail.external_send' AND a.status = 'approved'
         AND a.requester_user_id = p_user_id AND a.payload->>'p_mailbox_id' = p_mailbox_id::text
         AND a.payload->>'p_message_id' = p_message_id AND a.payload->>'p_in_reply_to' = p_in_reply_to
         AND a.payload->>'p_webhook_origin' IN ('jmap_submission','smtp_submission');
    ELSIF p_source_message_id IS NOT NULL AND current_setting('app.webhook_origin', true) = 'jmap_submission' THEN
      SELECT m.id, m.received_at, m.thread_id
        INTO v_parent_id, v_parent_at, v_parent_thread
        FROM public.messages d
        CROSS JOIN LATERAL public.verified_reply_parent(p_mailbox_id,
          d.reply_parent_id, d.reply_parent_received_at, p_in_reply_to) m
       WHERE d.mailbox_id = p_mailbox_id AND d.id = p_source_message_id
         AND d.received_at = p_source_received_at AND d.in_reply_to = p_in_reply_to
         AND d.reply_parent_id IS NOT NULL AND NOT d.is_deleted;
    ELSIF p_source_message_id IS NULL AND current_setting('app.webhook_origin', true) = 'smtp_submission' THEN
      SELECT id, received_at, thread_id INTO v_parent_id, v_parent_at, v_parent_thread
        FROM public.resolve_reply_parent(p_mailbox_id, jsonb_build_array(p_in_reply_to));
    END IF;
  END IF;

  v_dlp_enabled := current_setting('app.skip_dlp', true) IS DISTINCT FROM 'true'
    AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'feature.dlp'), TRUE);
  IF v_dlp_enabled OR (NOT COALESCE(p_skip_approval, FALSE) AND p_has_attachments) THEN
    IF COALESCE(p_skip_approval, FALSE)
       AND NULLIF(current_setting('app.mail_approval_request_id', true), '') IS NOT NULL
       AND public.rls_caller_is_privileged() THEN
      SELECT (a.payload ? 'dlp_attachments'),
             CASE WHEN jsonb_typeof(a.payload->'dlp_attachments') = 'array'
                  THEN NULLIF(a.payload->'dlp_attachments', '[]'::jsonb) END
        INTO v_has_att_snap, v_dlp_attachments
        FROM public.approval_requests a
       WHERE a.id = NULLIF(current_setting('app.mail_approval_request_id', true), '')::bigint
         AND a.consumer_type = 'mail.external_send'
         AND a.status = 'approved'
         AND a.requester_user_id = p_user_id
         AND a.payload->>'p_mailbox_id' = p_mailbox_id::text;
      v_has_att_snap := COALESCE(v_has_att_snap, FALSE);
    END IF;

    IF NOT v_has_att_snap AND p_has_attachments
       AND p_source_message_id IS NOT NULL AND p_source_received_at IS NOT NULL THEN
      -- Bind attachment metadata strictly to this mailbox + exact source draft identity.
      SELECT NULLIF(jsonb_agg(jsonb_build_object('filename', filename, 'size_bytes', size_bytes)), '[]'::jsonb)
        INTO v_dlp_attachments
      FROM message_attachments
      WHERE message_id = p_source_message_id AND received_at = p_source_received_at
        AND EXISTS (SELECT 1 FROM public.messages src WHERE src.id = p_source_message_id
          AND src.received_at = p_source_received_at AND src.mailbox_id = p_mailbox_id);
    END IF;

    IF NOT v_has_att_snap AND v_dlp_attachments IS NULL AND p_has_attachments
       AND public.rls_caller_is_privileged() THEN
      v_smtp_att_raw := NULLIF(current_setting('app.smtp_dlp_attachments', true), '');
      IF v_smtp_att_raw IS NOT NULL AND jsonb_typeof(v_smtp_att_raw::jsonb) = 'array' THEN
        v_dlp_attachments := NULLIF(v_smtp_att_raw::jsonb, '[]'::jsonb);
      END IF;
    END IF;
  END IF;
  -- Clear any caller-supplied SMTP attachment metadata immediately so it cannot linger across calls.
  PERFORM set_config('app.smtp_dlp_attachments', '', true);

  -- 2.6 Outbound external-send approval hold (T7). When approval.mail_external is on
  -- and a real user is sending to an external recipient, a matching policy can park the
  -- whole submission as an approval_request and RETURN NULL — BEFORE the Sent copy,
  -- quota bump, or outbound queue — so a denied message leaves no phantom Sent / consumed
  -- quota. The approve path replays this same send() with p_skip_approval=>true. Captured
  -- here (pre-signature/pre-auto-BCC) so the replay re-derives those exactly once.
  -- Skipped for: p_skip_approval (the replay), NULL p_user_id (system sends e.g. vacation;
  -- also requester_user_id is NOT NULL), toggle off, all-local recipients, or no policy.
  IF NOT COALESCE(p_skip_approval, FALSE)
     AND p_user_id IS NOT NULL
     AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'approval.mail_external'), FALSE)
  THEN
    DECLARE
      v_ext_domain TEXT;
      v_match      RECORD;
      v_akind      TEXT;
      v_aref       BIGINT;
      v_askip      BOOLEAN;
      v_ttl        INT;
    BEGIN
      -- First external recipient domain across to/cc/bcc (NULL = all local).
      -- ponytail: one domain drives the policy match (recipient_domain condition); a
      -- per-domain fan-out is YAGNI until a policy actually keys on a specific domain.
      SELECT split_part(addr, '@', 2) INTO v_ext_domain
      FROM (
        SELECT (jsonb_array_elements(COALESCE(p_to_addrs,  '[]'::JSONB))->>'email') AS addr
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_cc_addrs,  '[]'::JSONB))->>'email')
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_bcc_addrs, '[]'::JSONB))->>'email')
      ) r
      WHERE r.addr IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM domains d
          WHERE lower(d.name) = lower(split_part(r.addr, '@', 2)) AND d.is_local
        )
      ORDER BY 1
      LIMIT 1;

      IF v_ext_domain IS NOT NULL THEN
        -- Enforce blocking outbound DLP before approval policy matching, reviewer
        -- resolution, or persisting an external-send request (#840 / #843). Nonblocking
        -- verdicts leave zero side effects here and run once on actual dispatch.
        IF v_dlp_enabled THEN
          PERFORM dlp_check_outbound(
            p_mailbox_id, v_mailbox.domain_id,
            p_subject, p_body_text, p_body_html, v_dlp_attachments, NULL
          );
        END IF;

        SELECT * INTO v_match FROM approval_match_policies(
          'mail.external_send',
          jsonb_build_object('external', true, 'recipient_domain', v_ext_domain)
        );

        IF v_match.required THEN
          SELECT kind, ref, skip INTO v_akind, v_aref, v_askip
            FROM approval_resolve_approver(p_user_id, v_match.approver_spec);

          IF NOT COALESCE(v_askip, FALSE) THEN
            v_ttl := COALESCE(
              (SELECT (value #>> '{}')::int FROM system_config WHERE key = 'approval.request_ttl_minutes'),
              2880
            );
            PERFORM approval_request_create(
              'mail.external_send',
              p_user_id,
              'Send to ' || v_ext_domain,
              -- Replay payload: every send() arg, verbatim, so the approve path can
              -- re-invoke send() byte-identically (keys = the parameter names).
              jsonb_build_object(
                'p_user_id',         p_user_id,
                'p_mailbox_id',      p_mailbox_id,
                'p_raw_ref',         p_raw_ref,
                'p_message_id',      p_message_id,
                'p_from_addr',       p_from_addr,
                'p_to_addrs',        p_to_addrs,
                'p_cc_addrs',        p_cc_addrs,
                'p_bcc_addrs',       p_bcc_addrs,
                'p_subject',         p_subject,
                'p_in_reply_to',     p_in_reply_to,
                'p_references_hdr',  p_references_hdr,
                'p_body_text', CASE WHEN NOT p_is_encrypted THEN p_body_text END,
                'p_body_html', CASE WHEN NOT p_is_encrypted THEN p_body_html END,
                'p_size_bytes',      p_size_bytes,
                'p_has_attachments', p_has_attachments,
                'p_send_at',         p_send_at,
                'p_is_encrypted',    p_is_encrypted,
                'p_source_message_id',  p_source_message_id,
                'p_source_received_at', p_source_received_at,
                -- Private replay metadata, never a send() argument.
                'dlp_attachments', v_dlp_attachments,
                'reply_parent', CASE WHEN v_parent_id IS NOT NULL THEN
                  jsonb_build_object('id', v_parent_id, 'received_at', v_parent_at) END,
                -- Protocol wrappers set these transaction-local values before
                -- calling send(). They are replay context only; send() itself
                -- never publishes, and generic/system callers leave them NULL.
                'p_webhook_origin', NULLIF(current_setting('app.webhook_origin',true),''),
                'p_webhook_envelope_rcpts', CASE
                  WHEN NULLIF(current_setting('app.webhook_envelope_rcpts',true),'') IS NULL THEN NULL
                  ELSE current_setting('app.webhook_envelope_rcpts',true)::jsonb
                END
              ),
              v_match.winner_policy_id,
              v_akind,
              v_aref,
              v_ttl
            );
            RETURN NULL;   -- held: no Sent, no quota, no queue (NULL means pending approval)
          END IF;
          -- v_askip=true (manager→skip fallback): fall through to a normal send.
        END IF;
      END IF;
    END;
  END IF;

  -- 2.5 Apply per-identity rules (signature, reply-to, auto-BCC)
  IF p_from_addr IS NOT NULL THEN
    DECLARE
      v_identity_sig      TEXT;
      v_identity_reply_to TEXT;
      v_identity_bcc      TEXT;
    BEGIN
      SELECT signature, reply_to, bcc_send
      INTO v_identity_sig, v_identity_reply_to, v_identity_bcc
      FROM aliases WHERE mailbox_id = p_mailbox_id AND lower(email) = lower(p_from_addr);

      -- Auto-BCC: add to BCC recipients
      IF v_identity_bcc IS NOT NULL AND v_identity_bcc != '' THEN
        p_bcc_addrs := COALESCE(p_bcc_addrs, '[]'::JSONB) || jsonb_build_array(
          jsonb_build_object('email', v_identity_bcc, 'name', COALESCE(v_identity_sig, ''))
        );
      END IF;

      -- Signature: append if not already present in body. SKIP entirely on the
      -- encrypted path: the body columns are not the wire artifact there (raw_ref
      -- is the ciphertext, built upstream WITH any signature already inside it), so
      -- mutating p_body_text/p_body_html would only corrupt the cleartext we are
      -- about to discard (3.4 stores the signature inside the encrypted blob).
      IF NOT p_is_encrypted
         AND v_identity_sig IS NOT NULL AND v_identity_sig != ''
         AND p_body_text NOT LIKE '%' || v_identity_sig || '%' THEN
        p_body_text := p_body_text || E'\n\n-- \n' || v_identity_sig;
        IF p_body_html IS NOT NULL THEN
          p_body_html := p_body_html || '<br><br>--<br>' || replace(v_identity_sig, E'\n', '<br>');
        END IF;
      END IF;
    END;
  END IF;

  -- 3. Get Sent tag
  v_sent_folder := get_tag_id('Sent', p_mailbox_id);

  -- 4. Save copy to Sent tag
  INSERT INTO messages (
    mailbox_id, folder_id,
    message_id, subject, from_addr, from_name,
    to_addrs, cc_addrs, bcc_addrs,
    in_reply_to, references_hdr, reply_parent_id, reply_parent_received_at,
    body_text, body_html,
    size_bytes, has_attachments,
    thread_id, raw_ref, sent_at,
    is_read, imap_uid,
    priority, sensitivity, read_receipt_requested, delivery_receipt_requested,
    scheduled_at, submission_handed_off,
    crypto_type,
    held, received_at
  )
  SELECT
    p_mailbox_id, v_sent_folder,
    p_message_id, p_subject, p_from_addr,
    (SELECT display_name FROM users WHERE id = p_user_id),
    p_to_addrs, p_cc_addrs, p_bcc_addrs,
    p_in_reply_to, p_references_hdr, v_parent_id, v_parent_at,
    -- SP1 encrypted-at-rest: store NO cleartext for the Sent copy. raw_ref carries
    -- the ciphertext; the FTS trigger blanks body_tsv from a NULL body_text.
    -- subject stays. DLP at step 5a still scans the cleartext p_body_text args.
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_text END,
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_html END,
    p_size_bytes, p_has_attachments,
    COALESCE(v_parent_thread,
      compute_thread_id(p_message_id, p_in_reply_to, p_references_hdr, p_mailbox_id)),
    p_raw_ref, coalesce(p_send_at, now()),
    TRUE,   -- sent messages are pre-read
    next_imap_uid_for_tag(v_sent_folder),
    0, NULL, FALSE, FALSE,
    p_send_at, FALSE,
    -- SP1: mark the encrypted-at-rest Sent copy so decrypt-on-read fires for the
    -- sender's own copy (encrypt-to-self). Same flag that nulled the body above.
    CASE WHEN p_is_encrypted THEN 'smime-encrypted' ELSE NULL END,
    v_mailbox.litigation_hold, now()
  RETURNING id INTO v_message_id;

  -- 4a. Add Sent tag (trigger handles location exclusivity and counters)
  PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Sent', p_mailbox_id, 'send', TRUE);

  -- 5. Run outbound admin transport rules (DLP, disclaimers, BCC archive).
  -- Runs AFTER the Sent insert but within the same transaction. A DLP RAISE
  -- EXCEPTION rolls back the entire submission (Sent insert + quota bump +
  -- queue insert) — the user never sees a sent copy that never actually went out.
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    PERFORM apply_rules(v_message_id, now()::TIMESTAMPTZ, p_mailbox_id, 'outbound');
    PERFORM set_config('statement_timeout', COALESCE(NULLIF(v_prev_timeout, ''), '0'), true);

    -- 5.2 Re-read rule-mutated recipient/body columns. apply_action has no
    -- return channel back into this function's locals — a bcc/append_footer/
    -- redirect rule action (rule_engine.sql) UPDATEs the Sent-copy `messages`
    -- row directly. The recipient/content resolution below (steps 6-9) must
    -- see those mutations, not the stale pre-rule parameters, so the effect
    -- actually reaches the SMTP envelope / local deliver() fan-out. When no
    -- such action fired this is a no-op (re-reads back the same values).
    -- Preserve cleartext bodies when p_is_encrypted=TRUE so Step 5a DLP scans real
    -- content while the Sent copy retains NULL body_text/body_html.
    SELECT to_addrs, cc_addrs, bcc_addrs,
           CASE WHEN p_is_encrypted THEN p_body_text ELSE body_text END,
           CASE WHEN p_is_encrypted THEN p_body_html ELSE body_html END
    INTO p_to_addrs, p_cc_addrs, p_bcc_addrs, p_body_text, p_body_html
    FROM messages WHERE id = v_message_id AND received_at = now() AND mailbox_id = p_mailbox_id;
  END IF;

  -- 5a. DLP check (skip if feature.dlp disabled or app.skip_dlp='true')
  IF v_dlp_enabled THEN
    SELECT * INTO v_dlp_violation FROM dlp_check_outbound(
      p_mailbox_id, v_mailbox.domain_id,
      p_subject, p_body_text, p_body_html, v_dlp_attachments, v_message_id
    ) LIMIT 1;

    IF v_dlp_violation.violated THEN
      CASE v_dlp_violation.action
        WHEN 'quarantine' THEN
          -- Move to Spam through the single location seam. send() emits ONE
          -- notify_state_change at step 10, so suppress the per-swap push here
          -- (p_notify => FALSE) — no double bump. Provenance preserved ('dlp').
          PERFORM transition_message_location(v_message_id, now()::TIMESTAMPTZ, 'Spam', p_mailbox_id, 'dlp', FALSE);
        WHEN 'notify_admin' THEN
          UPDATE messages SET spam_headers = coalesce(spam_headers,'{}') || jsonb_build_object('dlp_flag', TRUE)
          WHERE id = v_message_id AND received_at = now() AND mailbox_id = p_mailbox_id;
        ELSE NULL;
      END CASE;
    END IF;
  END IF; -- v_dlp_enabled

  -- 5b. Tag retention + enqueue journal copy per policy (no-op if none configured).
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true' THEN
    PERFORM tag_retention(v_message_id, now()::TIMESTAMPTZ, p_mailbox_id);
  END IF;
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    PERFORM journal_if_policy_matches(
      p_message_id, p_from_addr,
      -- Envelope recipient: use the first recipient if any, else the sender.
      coalesce((p_to_addrs->0->>'email'), p_from_addr),
      p_raw_ref, v_mailbox.domain_id, 'outbound'
    );
  END IF;

  -- 6. Collect all recipient addresses into a flat array
  SELECT COALESCE(array_agg(r->>'email'), ARRAY[]::TEXT[])
  INTO v_rcpts
  FROM (
    SELECT jsonb_array_elements(p_to_addrs) AS r
    UNION ALL
    SELECT jsonb_array_elements(p_cc_addrs)
    UNION ALL
    SELECT jsonb_array_elements(p_bcc_addrs)
  ) x;

  -- 7. For local recipients, deliver directly via deliver() (avoids SMTP round-trip).
  --    We build a separate array of external recipients for the outbound queue.
  DECLARE
    v_external_rcpts TEXT[] := ARRAY[]::TEXT[];
  BEGIN
    FOREACH v_rcpt IN ARRAY v_rcpts
    LOOP
      v_domain := split_part(v_rcpt, '@', 2);
      SELECT EXISTS(SELECT 1 FROM domains WHERE lower(name) = lower(v_domain) AND is_local)
      INTO v_is_local;

      IF v_is_local THEN
        -- p_body_text/p_body_html are passed as the CLEARTEXT for the recipient's
        -- in-deliver scanning; deliver() nulls them for storage when p_is_encrypted.
        PERFORM deliver(
          p_raw_ref, p_message_id,
          p_from_addr, (SELECT display_name FROM users WHERE id = p_user_id),
          v_rcpt,
          p_to_addrs, p_cc_addrs, '[]'::JSONB,
          p_subject, p_in_reply_to, p_references_hdr,
          p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, now(),
          'pass', NULL, NULL,
          0.0, NULL,
          p_is_encrypted => p_is_encrypted,
          p_source_message_id => p_source_message_id,
          p_source_received_at => p_source_received_at
        );
        PERFORM set_config('statement_timeout', COALESCE(NULLIF(v_prev_timeout, ''), '0'), true);
      ELSE
        v_external_rcpts := array_append(v_external_rcpts, v_rcpt);
      END IF;
    END LOOP;

    -- 8. Queue only external recipients for outbound SMTP delivery
    IF array_length(v_external_rcpts, 1) > 0 THEN
      IF p_send_at IS NULL OR p_send_at <= now() THEN
        INSERT INTO outbound_queue_hot
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk)
        VALUES
          (p_message_id, p_from_addr, v_external_rcpts, p_raw_ref, 'pending', now(), p_mailbox_id, v_message_id);
      ELSE
        INSERT INTO outbound_queue
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk)
        VALUES
          (p_message_id, p_from_addr, v_external_rcpts, p_raw_ref, 'deferred', p_send_at, p_mailbox_id, v_message_id);
      END IF;
    END IF;
    -- The Sent copy is provisional until every recipient is handed off.
    -- A local-only send has no undoable queue row, even with a future date.
    IF cardinality(v_rcpts) > 0 AND
       (p_send_at IS NULL OR p_send_at <= now() OR cardinality(v_external_rcpts) = 0) THEN
      UPDATE public.messages SET submission_handed_off = true
       WHERE mailbox_id = p_mailbox_id AND id = v_message_id AND received_at = now();
      IF v_parent_id IS NOT NULL THEN
        PERFORM public.rule_rescue(p_mailbox_id, v_parent_id, v_parent_at, 'reply', p_user_id);
      END IF;
    END IF;
  END;

  -- 9. Increment daily sending quota counter
  UPDATE mailboxes SET sending_sent_today = sending_sent_today + 1 WHERE id = p_mailbox_id;

  -- 10. Notify clients: precise 'created' journal row for the Sent copy
  --     (offline #3, T8) + tag state bump + push on tag:{mailbox_id}.
  PERFORM notify_state_change(p_mailbox_id, v_sent_folder, v_message_id, 'created');

  RETURN v_message_id;
END;
$$ LANGUAGE plpgsql;

-- send_read_receipt: queues an MDN (RFC 3798) when a recipient reads a message.
--
-- Privacy gate (Track A): the RECIPIENT controls whether an MDN is ever sent via the
-- per-user read_receipt_policy ∈ {ask, always, never} (V081). This is a HARD gate —
-- "logic where the data is" — so a buggy or hostile client cannot leak a receipt the
-- recipient disallowed:
--   never  → NEVER send (returns status 'suppressed'), even if a client passes consent.
--   ask    → send only with explicit recipient consent (p_consent = TRUE); otherwise
--            'declined'. The webmail prompts the user and passes their choice.
--   always → send.
-- Default policy is 'ask', so the privacy-preserving behavior holds with no setup.
-- p_consent is nullable per project rule (no NOT NULL on params); NULL is treated as FALSE.
--
-- The prior 3-arg overload (no policy gate) is dropped so the gate cannot be bypassed by
-- resolving to the older signature.
--
-- ADR-003 currency: p_mailbox_id is the caller's account MAILBOX id (parseAccountID),
-- never a users.id. Ownership is the mailbox itself (mb.id = p_mailbox_id). The sender
-- user behind that mailbox — needed for the per-recipient privacy policy — is resolved
-- through the account_scope() seam, not by treating the mailbox id as a user id.
-- (account_scope is declared in this file's top-of-file deps header.)
DROP FUNCTION IF EXISTS send_read_receipt(BIGINT, BIGINT, TEXT);

CREATE OR REPLACE FUNCTION send_read_receipt(
  p_mailbox_id BIGINT,
  p_message_id BIGINT,
  p_recipient_email TEXT,
  p_consent BOOLEAN DEFAULT FALSE
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_orig_msg_id   TEXT;
  v_orig_from     TEXT;
  v_orig_subject  TEXT;
  v_orig_received TIMESTAMPTZ;
  v_mdn_raw       TEXT;
  v_mdn_msg_id    TEXT;
  v_now           TIMESTAMPTZ := now();
  v_boundary      TEXT := 'mdn-boundary-20384727';
  v_policy        TEXT;
  v_user_id       BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  -- Ownership: the message must live in the caller's account mailbox (R1/R3).
  -- p_mailbox_id is a mailbox id, so scope by mb.id (NOT mb.user_id, which would
  -- treat the mailbox id as a user id and match zero rows for any real account).
  PERFORM 1 FROM messages m
  JOIN mailboxes mb ON mb.id = m.mailbox_id
  WHERE m.id = p_message_id AND mb.id = p_mailbox_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Message not found'
      USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'message_id', p_message_id, 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- Resolve the owning (sender) user behind the account mailbox for the policy
  -- lookup. NULL for a shared/resource mailbox or an unknown one; a NULL user_id
  -- has no global policy row, so get_read_receipt_policy() falls back to 'ask'.
  SELECT s.user_id INTO v_user_id FROM account_scope(p_mailbox_id) s;

  -- Privacy gate (the enforcement point — every policy value is honored here).
  v_policy := get_read_receipt_policy(v_user_id);
  IF v_policy = 'never' THEN
    RETURN jsonb_build_object('status', 'suppressed', 'reason', 'policy_never');
  END IF;
  IF v_policy = 'ask' AND COALESCE(p_consent, FALSE) = FALSE THEN
    RETURN jsonb_build_object('status', 'declined', 'reason', 'no_consent');
  END IF;
  -- policy 'always', or 'ask' with consent -> fall through and send.

  -- Ownership already established above (mb.id = p_mailbox_id); fetch by message id.
  SELECT m.message_id, m.from_addr, COALESCE(m.subject, ''),
         COALESCE(m.sent_at, m.received_at)
  INTO v_orig_msg_id, v_orig_from, v_orig_subject, v_orig_received
  FROM messages m WHERE m.id = p_message_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound', 'description', 'message not found');
  END IF;

  IF EXISTS (SELECT 1 FROM read_receipts WHERE message_id = p_message_id AND recipient_email = p_recipient_email) THEN
    RETURN jsonb_build_object('status', 'already_sent');
  END IF;

  v_mdn_msg_id := '<mdn-' || p_message_id || '-' || EXTRACT(EPOCH FROM v_now)::TEXT || '@mailserver>';

  -- email_header_value(): strip CR/LF from echoed original-message fields (From/Subject/
  -- Message-ID were attacker-supplied on the inbound side) → no MDN header injection.
  v_mdn_raw := 'From: ' || email_header_value(p_recipient_email) || E'\r\n' ||
    'To: ' || email_header_value(v_orig_from) || E'\r\n' ||
    'Message-ID: ' || v_mdn_msg_id || E'\r\n' ||
    'Date: ' || to_char(v_now AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n' ||
    'Subject: Read: ' || email_header_value(v_orig_subject) || E'\r\n' ||
    'MIME-Version: 1.0' || E'\r\n' ||
    'Content-Type: multipart/report; report-type=disposition-notification; boundary="' || v_boundary || '"' || E'\r\n' ||
    E'\r\n' ||
    '--' || v_boundary || E'\r\n' ||
    'Content-Type: text/plain; charset=utf-8' || E'\r\n' || E'\r\n' ||
    'Your message was displayed on ' || to_char(v_now AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n' ||
    '--' || v_boundary || E'\r\n' ||
    'Content-Type: message/disposition-notification' || E'\r\n' || E'\r\n' ||
    'Reporting-UA: mailserver; JMAP Webmail' || E'\r\n' ||
    'Original-Recipient: rfc822;' || email_header_value(p_recipient_email) || E'\r\n' ||
    'Final-Recipient: rfc822;' || email_header_value(p_recipient_email) || E'\r\n' ||
    'Original-Message-ID: ' || email_header_value(v_orig_msg_id) || E'\r\n' ||
    'Disposition: manual-action/MDN-sent-manually; displayed' || E'\r\n' ||
    '--' || v_boundary || '--';

  INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status)
  VALUES (v_mdn_msg_id, p_recipient_email, ARRAY[v_orig_from], v_mdn_raw, 'pending');

  INSERT INTO read_receipts (message_id, received_at, recipient_email, read_at)
  VALUES (p_message_id, v_orig_received, p_recipient_email, v_now)
  ON CONFLICT DO NOTHING;

  RETURN jsonb_build_object('status', 'sent', 'mdnMessageId', v_mdn_msg_id);
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.send_read_receipt(bigint,bigint,text,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.send_read_receipt(bigint,bigint,text,boolean) TO setjoin_app, setjoin_worker;

CREATE OR REPLACE FUNCTION send(
  p_user_id         BIGINT,
  p_mailbox_id      BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs        JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_send_at         TIMESTAMPTZ,
  p_is_encrypted    BOOLEAN,
  p_skip_approval   BOOLEAN,
  p_source_message_id   BIGINT,
  p_source_received_at  TIMESTAMPTZ,
  p_mode text,
  p_context jsonb
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_identity jsonb;
  v_mailbox public.mailboxes%ROWTYPE;
  v_source public.messages%ROWTYPE;
  v_snapshot jsonb;
  v_dlp_attachments jsonb;
  v_verdict jsonb;
  v_policy text;
  v_evidence jsonb;
  v_fire boolean := p_context ? 'action_id';
  v_future boolean := COALESCE(p_send_at>now(),false);
  v_approved boolean := COALESCE(p_skip_approval,false);
  v_result jsonb;
  v_id bigint;
  v_dest bigint;
  v_at timestamptz := now();
  v_rcpt text;
  v_external text[] := '{}';
  v_rcpts text[];
  v_audit bigint;
  v_audit_at timestamptz;
  v_ordinal integer := 0;
  v_origin text := CASE WHEN v_fire THEN 'scheduled_send' WHEN v_approved THEN 'approval_replay'
    ELSE NULLIF(current_setting('app.webhook_origin',true),'') END;
  v_dlp_enabled boolean;
  v_delegated boolean;
  v_original_raw text := p_raw_ref;
  v_stage jsonb;
  v_unprocessed jsonb;
  v_prev_timeout text := current_setting('statement_timeout',true);
BEGIN
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,p_from_addr,p_mode,true);
  v_delegated := v_identity->>'mode'<>'owner';
  IF ((v_fire OR v_approved) AND v_delegated AND NOT (p_context ? 'authority'))
     OR (p_context ? 'authority' AND p_context->'authority' IS DISTINCT FROM v_identity) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  SELECT * INTO STRICT v_mailbox FROM public.mailboxes WHERE id=p_mailbox_id;
  IF p_source_message_id IS NOT NULL THEN
    SELECT * INTO v_source FROM public.messages WHERE mailbox_id=p_mailbox_id AND id=p_source_message_id
      AND received_at=p_source_received_at AND NOT is_deleted FOR UPDATE;
    IF NOT FOUND AND (v_delegated OR v_fire OR p_is_encrypted) THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    PERFORM 1 FROM public.message_attachments a WHERE a.message_id=v_source.id
      AND a.received_at=v_source.received_at FOR SHARE;
    SELECT jsonb_agg(jsonb_build_object('filename',a.filename,'size_bytes',a.size_bytes) ORDER BY a.id)
    INTO v_dlp_attachments FROM public.message_attachments a
    WHERE a.message_id=v_source.id AND a.received_at=v_source.received_at;
  ELSE
    v_dlp_attachments := COALESCE(p_context->'dlp_attachments',
      NULLIF(current_setting('app.smtp_dlp_attachments',true),'')::jsonb);
  END IF;
  IF v_delegated AND public.mail_sent_policy(v_mailbox,v_identity->>'mode')='delegate_only'
     AND public.mail_submission_held(p_mailbox_id,p_source_message_id,p_source_received_at) THEN
    RAISE EXCEPTION 'Shared copy required by hold' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF v_delegated AND (
       (v_source.id IS NOT NULL AND v_source.held AND (v_fire OR v_future OR (v_approved AND p_context->>'submit_only'='true')))
       OR (p_context ? 'inline' AND v_future AND v_mailbox.litigation_hold)
     ) THEN
    RAISE EXCEPTION 'Submission conflicts with hold' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  PERFORM set_config('app.smtp_dlp_attachments','',true);
  v_policy := public.mail_policy_fingerprint(p_mailbox_id);
  v_evidence := jsonb_build_object('version',17,'authority',v_identity,
    'actor_user_id',p_user_id,'submission_mailbox_id',p_mailbox_id,
    'is_encrypted',p_is_encrypted,'policy',v_policy,
    'source_fingerprint',public.mail_source_fingerprint(p_mailbox_id,p_source_message_id,p_source_received_at),
    'wire_fingerprint',encode(sha256(convert_to(p_raw_ref,'UTF8')),'hex'),
    'submit_only',COALESCE((p_context->>'submit_only')::boolean,false),
    'approved',v_approved,'staged_charge',0,
    'to_addrs',p_to_addrs,'cc_addrs',p_cc_addrs,'bcc_addrs',p_bcc_addrs);
  -- An owner can detach a reply without changing the wire. Compare all
  -- other fields against the scheduled source, but never use the saved
  -- header as authority for rescue.
  IF NOT v_delegated AND NOT p_is_encrypted AND p_in_reply_to IS NOT NULL THEN
    v_evidence := v_evidence || jsonb_build_object('reply_header',p_in_reply_to);
  END IF;
  IF v_fire AND NOT v_delegated AND NOT p_is_encrypted AND p_in_reply_to IS NULL
     AND p_context ? 'reply_header' THEN
    v_evidence := v_evidence || jsonb_build_object('source_fingerprint',
      public.mail_source_fingerprint(p_mailbox_id,p_source_message_id,p_source_received_at,p_context->>'reply_header'));
  END IF;
  IF (v_fire OR v_approved) AND p_context ? 'version' AND (
       p_context->>'version'<>'17'
       OR (v_delegated OR p_is_encrypted) AND (
          v_evidence->>'source_fingerprint' IS DISTINCT FROM p_context->>'source_fingerprint'
          OR v_evidence->>'wire_fingerprint' IS DISTINCT FROM p_context->>'wire_fingerprint')) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF (v_fire OR v_approved) AND p_is_encrypted AND p_context ? 'version'
     AND p_context->>'policy' IS DISTINCT FROM v_policy THEN
    RAISE EXCEPTION 'Encrypted submission requires a new policy review'
      USING ERRCODE='BZ005', HINT='{"type":"dlp_blocked"}';
  END IF;
  IF v_delegated THEN
    -- Only a trusted preparation bound to this identity may vouch for an
    -- opaque object. Raw inline wire is normalized even without Rust.
    IF p_context->'authority'=v_identity AND p_context->>'prepared_wire'=v_evidence->>'wire_fingerprint' THEN
      v_evidence := v_evidence || jsonb_build_object('prepared_wire',p_context->>'prepared_wire');
      IF NOT p_is_encrypted AND v_source.id IS NOT NULL AND p_raw_ref IS DISTINCT FROM v_source.raw_ref THEN
        v_evidence := v_evidence || jsonb_build_object('prepared_raw_ref',p_raw_ref,'prepared_size',p_size_bytes);
      END IF;
    ELSIF p_is_encrypted THEN
      RAISE EXCEPTION 'Unverified encrypted wire' USING ERRCODE='BZ003';
    ELSE
      p_raw_ref := public.mail_render_wire(p_raw_ref,v_identity);
    END IF;
  END IF;
  IF p_context->>'undo'='true' THEN
    v_evidence := v_evidence || jsonb_build_object('undo',true);
  END IF;
  v_snapshot := jsonb_build_object('authority',v_identity,'source_id',p_source_message_id,
    'source_at',p_source_received_at,'message_id',p_message_id,'subject',p_subject,
    'from_addr',v_identity->>'wire_from','from_name',v_identity->>'wire_from_name',
    'sender_addr',v_identity->>'sender_addr','in_reply_to',p_in_reply_to,'references_hdr',p_references_hdr,
    'body_text',p_body_text,'body_html',p_body_html,'size_bytes',p_size_bytes,'has_attachments',p_has_attachments,
    'crypto_type',CASE WHEN p_is_encrypted THEN 'smime-encrypted' END,'raw_ref',p_raw_ref,
    'thread_id',COALESCE(v_source.thread_id,public.compute_thread_id(p_message_id,p_in_reply_to,p_references_hdr,p_mailbox_id)),
    'to_addrs',p_to_addrs,'cc_addrs',p_cc_addrs,'bcc_addrs',p_bcc_addrs);
  IF p_context ? 'inline' THEN
    v_snapshot := v_snapshot||jsonb_build_object('attachments',p_context->'attachments');
    v_dlp_attachments := p_context->'attachments';
    IF v_future THEN
      v_stage := public.mail_inline_stage(p_mailbox_id,p_user_id,v_snapshot,true);
      v_source.id := (v_stage->>'id')::bigint;
      v_source.received_at := (v_stage->>'received_at')::timestamptz;
      v_evidence := v_evidence||jsonb_build_object('source_fingerprint',
        public.mail_source_fingerprint(p_mailbox_id,v_source.id,v_source.received_at));
      p_source_message_id := v_source.id;
      p_source_received_at := v_source.received_at;
    END IF;
  END IF;
  v_unprocessed := v_snapshot;
  v_dlp_enabled := current_setting('app.skip_dlp',true) IS DISTINCT FROM 'true'
    AND COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.dlp'),true);
  IF v_fire AND (p_context ? 'version') AND (
      (p_context->>'is_encrypted')::boolean IS DISTINCT FROM p_is_encrypted OR
      p_context->>'source_fingerprint' IS DISTINCT FROM v_evidence->>'source_fingerprint') THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF p_is_encrypted AND (v_fire OR v_approved) THEN
    IF p_context ? 'version' THEN
      IF NOT (p_context ? 'verdict' AND p_context ? 'effective') THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_snapshot := v_snapshot || (p_context->'effective');
      v_verdict := p_context->'verdict';
    ELSIF EXISTS (SELECT 1 FROM public.rules WHERE enabled AND is_transport_rule)
       OR (v_dlp_enabled AND EXISTS (SELECT 1 FROM public.dlp_policies d WHERE d.enabled
         AND (d.domain_id IS NULL OR d.domain_id=v_mailbox.domain_id) AND (d.applies_to_all OR EXISTS (
           SELECT 1 FROM public.dlp_policy_targets t WHERE t.policy_id=d.id AND t.mailbox_id=p_mailbox_id)))) THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
  ELSE
    IF current_setting('app.skip_rules',true) IS DISTINCT FROM 'true' THEN
      v_snapshot := public.mail_outbound_evaluate(p_user_id,p_mailbox_id,v_snapshot,
        CASE WHEN v_future THEN 'schedule' WHEN v_approved THEN 'approval_replay' ELSE 'dispatch' END);
    END IF;
    IF v_dlp_enabled THEN
      SELECT to_jsonb(d) - 'reason' INTO v_verdict FROM public.dlp_check_outbound(
        p_mailbox_id,v_mailbox.domain_id,p_subject,v_snapshot->>'body_text',p_body_html,v_dlp_attachments,NULL) d;
    END IF;
  END IF;
  p_to_addrs := v_snapshot->'to_addrs';
  p_cc_addrs := v_snapshot->'cc_addrs';
  p_bcc_addrs := v_snapshot->'bcc_addrs';
  -- Only a successful policy evaluation may discard the cleartext source.
  IF p_is_encrypted AND NOT v_fire AND NOT v_approved AND v_source.id IS NOT NULL THEN
    UPDATE public.messages SET body_text=NULL, body_html=NULL, crypto_type='smime-encrypted'
      WHERE mailbox_id=p_mailbox_id AND id=v_source.id AND received_at=v_source.received_at
        AND raw_ref=p_raw_ref;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    v_evidence := v_evidence||jsonb_build_object('source_fingerprint',
      public.mail_source_fingerprint(p_mailbox_id,v_source.id,v_source.received_at));
  END IF;
  v_evidence := v_evidence || jsonb_build_object('verdict',v_verdict,'effective',
    jsonb_build_object('to_addrs',p_to_addrs,'cc_addrs',p_cc_addrs,'bcc_addrs',p_bcc_addrs,
      'forward',COALESCE(v_snapshot->'forward','[]')));
  SELECT array_agg(addr ORDER BY ord) INTO v_rcpts FROM (
    SELECT lower(btrim(r->>'email')) addr,min(n) ord
    FROM jsonb_array_elements(p_to_addrs||p_cc_addrs||p_bcc_addrs) WITH ORDINALITY t(r,n)
    GROUP BY lower(btrim(r->>'email'))) x;
  IF COALESCE(cardinality(v_rcpts),0)=0 OR EXISTS (SELECT 1 FROM unnest(v_rcpts) addr
      WHERE addr IS NULL OR addr !~ '^[^@[:space:]]+@[^@[:space:]]+$') THEN
    RAISE EXCEPTION 'Invalid recipients' USING ERRCODE='BZ301';
  END IF;
  IF v_policy IS DISTINCT FROM public.mail_policy_fingerprint(p_mailbox_id) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  IF NOT v_approved
     AND p_user_id IS NOT NULL
     AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'approval.mail_external'), FALSE)
  THEN
    DECLARE
      v_ext_domain TEXT;
      v_match      RECORD;
      v_akind      TEXT;
      v_aref       BIGINT;
      v_askip      BOOLEAN;
      v_ttl        INT;
    BEGIN
      -- First external recipient domain across to/cc/bcc (NULL = all local).
      -- ponytail: one domain drives the policy match (recipient_domain condition); a
      -- per-domain fan-out is YAGNI until a policy actually keys on a specific domain.
      SELECT split_part(addr, '@', 2) INTO v_ext_domain
      FROM (
        SELECT (jsonb_array_elements(COALESCE(p_to_addrs,  '[]'::JSONB))->>'email') AS addr
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_cc_addrs,  '[]'::JSONB))->>'email')
        UNION ALL
        SELECT (jsonb_array_elements(COALESCE(p_bcc_addrs, '[]'::JSONB))->>'email')
        UNION ALL
        SELECT value FROM jsonb_array_elements_text(v_snapshot->'forward')
      ) r
      WHERE r.addr IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM domains d
          WHERE lower(d.name) = lower(split_part(r.addr, '@', 2)) AND d.is_local
        )
      ORDER BY 1
      LIMIT 1;

      IF v_ext_domain IS NOT NULL THEN

        SELECT * INTO v_match FROM approval_match_policies(
          'mail.external_send',
          jsonb_build_object('external', true, 'recipient_domain', v_ext_domain)
        );

        IF v_match.required THEN
          SELECT kind, ref, skip INTO v_akind, v_aref, v_askip
            FROM approval_resolve_approver(p_user_id, v_match.approver_spec);

          IF NOT COALESCE(v_askip, FALSE) THEN
            v_ttl := COALESCE(
              (SELECT (value #>> '{}')::int FROM system_config WHERE key = 'approval.request_ttl_minutes'),
              2880
            );
            IF v_fire THEN
              RAISE EXCEPTION 'Policy now requires approval' USING ERRCODE='BZ003';
            END IF;
            IF p_context ? 'inline' AND NOT v_future THEN
              IF v_mailbox.litigation_hold THEN
                RAISE EXCEPTION 'Cannot retire a held inline stage' USING ERRCODE='BZ003';
              END IF;
              v_stage := public.mail_inline_stage(p_mailbox_id,p_user_id,v_unprocessed,false);
              p_source_message_id := (v_stage->>'id')::bigint;
              p_source_received_at := (v_stage->>'received_at')::timestamptz;
              v_evidence := v_evidence||jsonb_build_object('source_fingerprint',
                public.mail_source_fingerprint(p_mailbox_id,p_source_message_id,p_source_received_at));
            END IF;
            PERFORM approval_request_create(
              'mail.external_send',
              p_user_id,
              'Send to ' || v_ext_domain,
              -- Replay payload: every send() arg, verbatim, so the approve path can
              -- re-invoke send() byte-identically (keys = the parameter names).
              jsonb_build_object(
                'authority', v_identity, 'evidence', v_evidence,
                'p_user_id',         p_user_id,
                'p_mailbox_id',      p_mailbox_id,
                'p_raw_ref',         v_original_raw,
                'p_message_id',      p_message_id,
                'p_from_addr',       p_from_addr,
                'p_to_addrs',        v_unprocessed->'to_addrs',
                'p_cc_addrs',        v_unprocessed->'cc_addrs',
                'p_bcc_addrs',       v_unprocessed->'bcc_addrs',
                'p_subject',         p_subject,
                'p_in_reply_to',     p_in_reply_to,
                'p_references_hdr',  p_references_hdr,
                'p_body_text', CASE WHEN NOT p_is_encrypted THEN p_body_text END,
                'p_body_html', CASE WHEN NOT p_is_encrypted THEN p_body_html END,
                'p_size_bytes',      p_size_bytes,
                'p_has_attachments', p_has_attachments,
                'p_send_at',         p_send_at,
                'p_is_encrypted',    p_is_encrypted,
                'p_source_message_id',  p_source_message_id,
                'p_source_received_at', p_source_received_at,
                -- Private replay metadata, never a send() argument.
                'dlp_attachments', v_dlp_attachments,
                'reply_parent', NULL,
                -- Protocol wrappers set these transaction-local values before
                -- calling send(). They are replay context only; send() itself
                -- never publishes, and generic/system callers leave them NULL.
                'p_webhook_origin', NULLIF(current_setting('app.webhook_origin',true),''),
                'p_webhook_envelope_rcpts', CASE
                  WHEN NULLIF(current_setting('app.webhook_envelope_rcpts',true),'') IS NULL THEN NULL
                  ELSE current_setting('app.webhook_envelope_rcpts',true)::jsonb
                END
              ),
              v_match.winner_policy_id,
              v_akind,
              v_aref,
              v_ttl
            );
            RETURN NULL;
          END IF;
          -- v_askip=true (manager→skip fallback): fall through to a normal send.
        END IF;
      END IF;
    END;
  END IF;
  IF v_future THEN
    IF v_source.id IS NULL THEN
      RAISE EXCEPTION 'Scheduled source required' USING ERRCODE='BZ301';
    END IF;
    PERFORM public.message_schedule(p_mailbox_id,v_source.id,p_send_at,NULL,v_evidence);
    PERFORM public.notify_state_change(p_mailbox_id,NULL,v_source.id,'updated');
    RETURN v_source.id;
  END IF;

  UPDATE public.mailboxes SET sending_sent_today=CASE WHEN sending_quota_reset_at<current_date
    THEN 1 ELSE sending_sent_today+1 END,sending_quota_reset_at=current_date
  WHERE id=p_mailbox_id AND enabled AND sending_quota_day >
    CASE WHEN sending_quota_reset_at<current_date THEN 0 ELSE sending_sent_today END;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Daily sending quota reached' USING ERRCODE='BZ004';
  END IF;
  IF v_verdict->>'action'='notify_admin' THEN
    v_snapshot := v_snapshot||jsonb_build_object('spam_headers',
      COALESCE(v_snapshot->'spam_headers','{}')||jsonb_build_object('dlp_flag',true));
  END IF;
  IF v_fire AND NOT v_delegated THEN
    v_id := v_source.id;
    v_dest := p_mailbox_id;
    UPDATE public.messages SET submission_handed_off=true,is_draft=false,scheduled_at=NULL,
      to_addrs=p_to_addrs,cc_addrs=p_cc_addrs,bcc_addrs=p_bcc_addrs,
      body_text=v_snapshot->>'body_text',raw_ref=v_snapshot->>'raw_ref',
      spam_headers=CASE WHEN v_snapshot ? 'spam_headers' THEN
        COALESCE(spam_headers,'{}')||(v_snapshot->'spam_headers') ELSE spam_headers END
    WHERE mailbox_id=p_mailbox_id AND id=v_id AND received_at=p_source_received_at;
    IF NOT EXISTS (
      SELECT 1 FROM public.message_tags
      WHERE message_id=v_id AND received_at=p_source_received_at
        AND tag_id=public.get_tag_id('Sent',p_mailbox_id)
    ) THEN
      PERFORM public.tag_message(v_id,p_source_received_at,'Sent',p_mailbox_id,'schedule',true);
    END IF;
    IF current_setting('app.skip_retention',true) IS DISTINCT FROM 'true' THEN
      PERFORM public.tag_retention(v_id,p_source_received_at,p_mailbox_id);
    END IF;
    PERFORM public.notify_state_change(p_mailbox_id,public.get_tag_id('Sent',p_mailbox_id),v_id,'created');
  ELSE
    v_result := public.mail_sent_finalize(p_user_id,p_mailbox_id,v_snapshot,v_at);
    v_dest := (v_result->>'canonical_mailbox_id')::bigint;
    v_id := (v_result->>'canonical_message_id')::bigint;
  END IF;
  IF v_delegated THEN
    INSERT INTO public.mailbox_audit_log(mailbox_id,actor_user_id,action,message_id,details,occurred_at)
    VALUES(p_mailbox_id,p_user_id,'delegated_send',(v_result->>'shared_message_id')::bigint,v_result||jsonb_build_object(
      'grant_instance',v_identity->'grant_instance','mode',v_identity->>'mode',
      'wire_message_id',p_message_id,'thread_id',v_snapshot->>'thread_id'),v_at)
    RETURNING id,occurred_at INTO v_audit,v_audit_at;
    PERFORM public.mail_work_record_first_response(p_mailbox_id,p_user_id,v_snapshot->>'thread_id',
      (v_result->>'handoff_id')::uuid,v_audit,v_audit_at,v_dest,v_id,v_at);
  END IF;
  IF (v_verdict->>'violated')::boolean THEN
    INSERT INTO public.dlp_violations(policy_id,message_id,mailbox_id,violation_type,matched_text,action_taken)
    VALUES((v_verdict->>'policy_id')::bigint,
      CASE WHEN v_delegated THEN (v_result->>'shared_message_id')::bigint ELSE v_id END,p_mailbox_id,'content_match','outbound policy',v_verdict->>'action');
    IF v_verdict->>'action'='quarantine' THEN
      RAISE EXCEPTION 'Quarantine requires review' USING ERRCODE='BZ005';
    END IF;
  END IF;
  IF current_setting('app.skip_journaling',true) IS DISTINCT FROM 'true' THEN
    PERFORM public.journal_if_policy_matches(p_message_id,v_identity->>'wire_from',v_rcpts[1],
      v_snapshot->>'raw_ref',v_mailbox.domain_id,'outbound');
  END IF;
  FOREACH v_rcpt IN ARRAY v_rcpts LOOP
    v_ordinal := v_ordinal+1;
    IF EXISTS(SELECT 1 FROM public.domains WHERE lower(name)=split_part(v_rcpt,'@',2) AND is_local) THEN
      PERFORM public.mail_deliver_attributed(NULL,NULL,v_snapshot->>'raw_ref',p_message_id,
        v_identity->>'wire_from',v_identity->>'wire_from_name',v_rcpt,p_to_addrs,p_cc_addrs,'[]',
        p_subject,p_in_reply_to,p_references_hdr,v_snapshot->>'body_text',p_body_html,
        p_size_bytes,p_has_attachments,v_at,'pass',NULL,NULL,0::real,NULL,NULL,NULL,false,NULL,
        false,0,NULL,NULL,NULL,NULL,NULL,p_is_encrypted,COALESCE(p_source_message_id,v_id),
        COALESCE(p_source_received_at,v_at),CASE WHEN p_source_message_id IS NULL THEN v_dest ELSE p_mailbox_id END,v_identity->>'sender_addr');
      PERFORM set_config('statement_timeout',COALESCE(NULLIF(v_prev_timeout,''),'0'),true);
    ELSE
      v_external := array_append(v_external,v_rcpt);
    END IF;
    IF v_origin IN ('jmap_submission','scheduled_send','approval_replay','smtp_submission') THEN
      IF v_delegated THEN
        PERFORM public.webhook_mail_committed_publish(p_mailbox_id,v_dest,v_id,v_at,
          (v_result->>'handoff_id')::uuid,'mail.sent',v_origin,v_identity->>'envelope_from',v_rcpt,v_ordinal);
      ELSE
        PERFORM public.webhook_mail_committed_publish(v_id,'mail.sent',v_origin,v_identity->>'envelope_from',v_rcpt,v_ordinal);
      END IF;
    END IF;
  END LOOP;
  IF cardinality(v_external)>0 THEN
    INSERT INTO public.outbound_queue_hot(message_id,from_addr,rcpt_addrs,raw_ref,status,next_attempt_at,
      mailbox_id,message_pk,dedup_key)
    VALUES(p_message_id,v_identity->>'envelope_from',v_external,v_snapshot->>'raw_ref',
      'pending',now(),v_dest,v_id,p_context->>'dedup_key');
  END IF;
  INSERT INTO public.outbound_queue(message_id,from_addr,rcpt_addrs,raw_ref,status,forward_unwrap_links)
    SELECT p_message_id,v_identity->>'envelope_from',ARRAY[value],v_snapshot->>'raw_ref','pending',true
      FROM jsonb_array_elements_text(v_snapshot->'forward');
  IF v_delegated AND (v_fire OR (v_approved AND p_context->>'submit_only'='true')) THEN
    PERFORM public.delete_draft_message(v_source.id,v_source.received_at,p_mailbox_id,true);
  ELSIF NOT v_delegated AND v_source.reply_parent_id IS NOT NULL AND NULLIF(v_source.in_reply_to,'') IS NOT NULL THEN
    PERFORM public.rule_rescue(p_mailbox_id,parent.id,parent.received_at,'reply',p_user_id)
      FROM public.verified_reply_parent(p_mailbox_id,v_source.reply_parent_id,
        v_source.reply_parent_received_at,v_source.in_reply_to) parent;
  END IF;
  IF v_policy IS DISTINCT FROM public.mail_policy_fingerprint(p_mailbox_id) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  RETURN v_id;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
REVOKE ALL ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz) TO setjoin_app, setjoin_worker;
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) TO setjoin_worker;

-- V024: both send paths charge the same UTC quota day, including deferred dispatch.
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz) SET timezone = 'UTC';
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) SET timezone = 'UTC';

-- Source: sql/reducers/mail_inline_submit.sql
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

-- Source: sql/reducers/jmap_email_submission.sql (jmap_email_submission_set)
-- JMAP EmailSubmission/* reducers (RFC 8621 §7)
-- Thin wrapper around the existing send() reducer.

-- jmap_email_submission_set: create email submissions (send mail).
-- p_submissions is a JSONB object keyed by creation-id. Supports:
--   onSendUndoWindowSeconds — scheduled undo window
--   sendAt (urn:setjoin:params:jmap:mail) — B2 future scheduled send; when set
--           the draft is kept and tagged Scheduled via message_schedule().
-- Returns the standard JMAP set response shape.
CREATE OR REPLACE FUNCTION jmap_email_submission_set(
  p_mailbox_id        BIGINT,
  p_user_id           BIGINT,
  p_submissions       JSONB,
  p_processed_raw_ref JSONB DEFAULT NULL, -- Phase 3: map creationId → processed-blob-ref (signed and/or encrypted; NULL = unchanged)
  p_is_encrypted      JSONB DEFAULT NULL  -- Phase 3: map creationId → bool (TRUE = encrypted-at-rest; 3.3 nulls body cols)
) RETURNS JSONB AS $$
DECLARE
  v_created       JSONB := '{}'::JSONB;
  v_notCreated    JSONB := '{}'::JSONB;
  v_old_state     BIGINT;
  v_new_state     BIGINT;
  v_creation_id   TEXT;
  v_sub           JSONB;
  v_email_id      BIGINT;
  v_msg           RECORD;
  v_to_addrs      JSONB;
  v_cc_addrs      JSONB;
  v_bcc_addrs     JSONB;
  v_send_at       TIMESTAMPTZ;
  v_sent_id       BIGINT;
  v_processed_ref TEXT;
  v_is_enc        BOOLEAN;
  v_clear_text    TEXT;       -- cleartext body kept for send()'s in-txn DLP scan on the encrypted path
  v_clear_html    TEXT;
  v_old_raw_ref   TEXT;
  v_shared        INT;
  v_webhook_rcpts JSONB;
  v_webhook_rcpt  JSONB;
  v_webhook_ordinal BIGINT;
  v_webhook_from TEXT;
  v_identity jsonb;
  v_prepared jsonb;
  v_extended boolean;
  v_private boolean;
  v_undo boolean;
  v_preserve_source boolean;
  v_full boolean;
  v_lease boolean;
BEGIN
  PERFORM 1 FROM public.users WHERE id=p_user_id AND enabled FOR SHARE;
  PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id OR (user_id=p_user_id AND is_primary)
    ORDER BY id FOR UPDATE;
  SELECT jmap_email_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  FOR v_creation_id, v_sub IN SELECT * FROM jsonb_each(p_submissions)
  LOOP
    BEGIN
      v_prepared := p_processed_raw_ref->v_creation_id;
      IF v_sub->>'identityId' LIKE 'd%' THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      IF EXISTS (SELECT 1 FROM jsonb_each(p_submissions) WHERE value ? 'inlineEmail') THEN
        IF (SELECT count(*) FROM jsonb_each(p_submissions))<>1 THEN
          RAISE EXCEPTION 'Inline submission must be isolated' USING ERRCODE='BZ301';
        END IF;
        v_created := v_created || public.mail_inline_submit(p_mailbox_id,p_user_id,
          v_creation_id,v_sub,v_prepared);
        CONTINUE;
      END IF;
      v_email_id := (v_sub->>'emailId')::BIGINT;
      IF v_email_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidArguments', 'description', 'emailId is required'));
        CONTINUE;
      END IF;

      -- R1: load the draft AND verify ownership in the same statement.
      SELECT m.* INTO v_msg
      FROM messages m
      WHERE m.id = v_email_id AND m.mailbox_id = p_mailbox_id
        AND m.received_at = (
          SELECT min(c.received_at) FROM public.messages c
          WHERE c.mailbox_id = p_mailbox_id AND c.id = v_email_id HAVING count(*) = 1
        );

      IF v_msg.id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'notFound', 'description', 'emailId not found'));
        CONTINUE;
      END IF;

      -- Validate explicit non-null envelope BEFORE any authorization side effect
      -- or draft/blob mutation (draftSessionId, raw_ref swap, orphaned blob, or
      -- encrypted body-nulling UPDATE). Absent/null envelope falls through.
      IF (v_sub ? 'envelope') AND jsonb_typeof(v_sub->'envelope') IS DISTINCT FROM 'null' THEN
        IF jsonb_typeof(v_sub->'envelope') IS DISTINCT FROM 'object'
           OR jsonb_typeof(v_sub->'envelope'->'rcptTo') IS DISTINCT FROM 'array' THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
            jsonb_build_object('type', 'invalidProperties',
              'description', 'envelope must be an object with a rcptTo array'));
          CONTINUE;
        ELSIF (v_sub->'envelope') ? 'mailFrom' AND (
            jsonb_typeof(v_sub#>'{envelope,mailFrom}') IS DISTINCT FROM 'object'
            OR jsonb_typeof(v_sub#>'{envelope,mailFrom,email}') IS DISTINCT FROM 'string'
            OR (v_sub#>>'{envelope,mailFrom,email}') !~ '^[^@[:space:]<>]+@[^@[:space:]<>]+$') THEN
          RAISE EXCEPTION 'Invalid envelope.mailFrom' USING ERRCODE='BZ301';
        ELSIF NOT EXISTS (
          SELECT 1
          FROM jsonb_array_elements(v_sub->'envelope'->'rcptTo') AS rcpt
          WHERE jsonb_typeof(rcpt) = 'object'
            AND jsonb_typeof(rcpt->'email') = 'string'
            AND btrim(rcpt->>'email') <> ''
        ) THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
            jsonb_build_object('type', 'invalidProperties',
              'description', 'envelope.rcptTo must contain at least one recipient email'));
          CONTINUE;
        END IF;
      END IF;
      v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,v_msg.from_addr,v_sub->>'delegateMode',true);
      IF v_msg.is_deleted OR (v_sub#>'{envelope,mailFrom}' IS NOT NULL AND
         lower(btrim(v_sub#>>'{envelope,mailFrom,email}')) IS DISTINCT FROM v_identity->>'envelope_from') THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      -- Full access controls draft editing only. The identity check above authorizes sending.
      v_full := v_identity->>'mode'='owner' OR EXISTS (SELECT 1 FROM public.mailbox_delegates
        WHERE mailbox_id=p_mailbox_id AND user_id=p_user_id AND permission='full_access');
      v_lease := EXISTS (SELECT 1 FROM public.mail_draft_collaboration
        WHERE mailbox_id=p_mailbox_id AND message_id=v_email_id AND received_at=v_msg.received_at AND state='active');
      IF (NOT v_full AND (NOT v_lease OR v_sub ? 'onSuccessUpdateEmail'))
         OR (v_lease AND NOT (v_sub ? 'draftSessionId')) THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      IF v_sub ? 'draftSessionId' OR v_sub ? 'draftLeaseEpoch' OR v_sub ? 'draftRevision' THEN
        IF NOT (v_sub ? 'draftSessionId' AND v_sub ? 'draftLeaseEpoch' AND v_sub ? 'draftRevision') THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
            jsonb_build_object('type','invalidArguments','description','complete shared draft lease tuple is required'));
          CONTINUE;
        END IF;
        PERFORM mail_draft_submission_authorize(
          p_mailbox_id,p_user_id,(v_sub->>'draftSessionId')::uuid,
          (v_sub->>'draftLeaseEpoch')::bigint,(v_sub->>'draftRevision')::bigint,
          v_email_id,v_msg.received_at);
      END IF;
      SELECT * INTO STRICT v_msg FROM public.messages WHERE id=v_email_id AND mailbox_id=p_mailbox_id
        AND received_at=v_msg.received_at AND NOT is_deleted FOR UPDATE;
      PERFORM 1 FROM public.message_attachments WHERE message_id=v_email_id AND received_at=v_msg.received_at FOR SHARE;
      IF v_identity IS DISTINCT FROM public.mail_submit_identity(p_user_id,p_mailbox_id,
           v_msg.from_addr,v_sub->>'delegateMode',true) THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_is_enc := COALESCE((p_is_encrypted ->> v_creation_id)::BOOLEAN,FALSE);
      v_preserve_source := v_identity->>'mode'<>'owner' AND NOT v_is_enc;
      SELECT public.mail_sent_policy(mb,v_identity->>'mode')='delegate_only'
        INTO v_private FROM public.mailboxes mb WHERE mb.id=p_mailbox_id;
      IF jsonb_typeof(v_prepared)='object' THEN
        IF v_prepared->'authority' IS DISTINCT FROM v_identity OR v_prepared->>'source' IS DISTINCT FROM
           public.mail_source_fingerprint(p_mailbox_id,v_email_id,v_msg.received_at) THEN
          RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
        END IF;
        v_processed_ref := v_prepared->>'raw_ref';
        IF v_prepared ? 'size' THEN
          v_msg.size_bytes := (v_prepared->>'size')::bigint;
          IF NOT v_preserve_source THEN
            UPDATE public.messages SET size_bytes=v_msg.size_bytes WHERE mailbox_id=p_mailbox_id
              AND id=v_email_id AND received_at=v_msg.received_at;
          END IF;
        END IF;
      ELSE
        v_processed_ref := p_processed_raw_ref->>v_creation_id;
        IF NOT v_full OR (v_identity->>'mode'<>'owner' AND v_processed_ref IS NOT NULL) THEN
          RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
        END IF;
      END IF;
      IF v_preserve_source AND v_processed_ref IS NOT NULL THEN
        -- Only the dispatch snapshot gets assembled bytes. Cancellation must
        -- reopen the original draft, not its signed or multipart wire.
        v_msg.raw_ref := v_processed_ref;
      ELSIF v_processed_ref IS NOT NULL AND v_processed_ref IS DISTINCT FROM v_msg.raw_ref THEN
        -- lock the draft row for the swap (closes the concurrent-submission TOCTOU)
        SELECT raw_ref INTO v_old_raw_ref
          FROM messages WHERE id = v_email_id AND mailbox_id = p_mailbox_id
            AND received_at = v_msg.received_at FOR UPDATE;
        -- orphan the old (unprocessed) blob if no other message references it (raw_ref
        -- is NOT ref-counted; messages is partitioned by received_at so dedup keys on both).
        SELECT COUNT(*) INTO v_shared FROM messages
          WHERE raw_ref = v_old_raw_ref AND (id != v_email_id OR received_at != v_msg.received_at);
        IF v_shared = 0 THEN
          INSERT INTO orphaned_message_blobs(raw_ref) VALUES (v_old_raw_ref) ON CONFLICT DO NOTHING;
        END IF;
        -- swap (R3: ownership in the same WHERE)
        UPDATE messages SET raw_ref = v_processed_ref WHERE id = v_email_id AND mailbox_id = p_mailbox_id
          AND received_at = v_msg.received_at;
        v_msg.raw_ref := v_processed_ref;  -- REQUIRED: the immediate send() below passes the snapshot
      END IF;


      -- Keep cleartext for in-transaction DLP before any encrypted source is scrubbed. The worker scans
      -- p_body_text/p_body_html (step 5a) but stores NULL when p_is_encrypted, so
      -- we MUST keep feeding it the cleartext (the "scan cleartext, store ciphertext"
      -- contract). v_msg already holds the cleartext draft bodies; capture them so
      -- nulling the stored draft row below doesn't also blank what send() scans.
      v_clear_text := v_msg.body_text;
      v_clear_html := v_msg.body_html;
      IF v_is_enc AND v_processed_ref IS NULL THEN
        RAISE EXCEPTION 'Missing encrypted wire' USING ERRCODE='BZ301';
      END IF;

      -- Recipients: explicit envelope wins (validated pre-mutation above and
      -- partitioned against message headers so Bcc never leaks into To/Cc).
      -- Only absent or null envelope falls through to draft headers.
      IF NOT (v_sub ? 'envelope') OR jsonb_typeof(v_sub->'envelope') = 'null' THEN
        v_to_addrs := v_msg.to_addrs;
        v_cc_addrs := v_msg.cc_addrs;
        v_bcc_addrs := v_msg.bcc_addrs;
      ELSE
        SELECT COALESCE(jsonb_agg(jsonb_set(t.elem, '{email}', to_jsonb(btrim(t.elem->>'email'))) ORDER BY t.ord), '[]'::JSONB)
        INTO v_to_addrs
        FROM (
          SELECT DISTINCT ON (lower(btrim(elem->>'email'))) elem, ord
          FROM jsonb_array_elements(COALESCE(v_msg.to_addrs, '[]'::JSONB)) WITH ORDINALITY AS a(elem, ord)
          WHERE jsonb_typeof(elem) = 'object'
            AND jsonb_typeof(elem->'email') = 'string'
            AND btrim(elem->>'email') <> ''
            AND EXISTS (
              SELECT 1
              FROM jsonb_array_elements(v_sub->'envelope'->'rcptTo') AS rcpt
              WHERE jsonb_typeof(rcpt) = 'object'
                AND jsonb_typeof(rcpt->'email') = 'string'
                AND lower(btrim(rcpt->>'email')) = lower(btrim(elem->>'email'))
            )
          ORDER BY lower(btrim(elem->>'email')), ord
        ) t;

        SELECT COALESCE(jsonb_agg(jsonb_set(c.elem, '{email}', to_jsonb(btrim(c.elem->>'email'))) ORDER BY c.ord), '[]'::JSONB)
        INTO v_cc_addrs
        FROM (
          SELECT DISTINCT ON (lower(btrim(elem->>'email'))) elem, ord
          FROM jsonb_array_elements(COALESCE(v_msg.cc_addrs, '[]'::JSONB)) WITH ORDINALITY AS a(elem, ord)
          WHERE jsonb_typeof(elem) = 'object'
            AND jsonb_typeof(elem->'email') = 'string'
            AND btrim(elem->>'email') <> ''
            AND EXISTS (
              SELECT 1
              FROM jsonb_array_elements(v_sub->'envelope'->'rcptTo') AS rcpt
              WHERE jsonb_typeof(rcpt) = 'object'
                AND jsonb_typeof(rcpt->'email') = 'string'
                AND lower(btrim(rcpt->>'email')) = lower(btrim(elem->>'email'))
            )
            AND NOT EXISTS (
              SELECT 1
              FROM jsonb_array_elements(v_to_addrs) AS t
              WHERE lower(btrim(t->>'email')) = lower(btrim(elem->>'email'))
            )
          ORDER BY lower(btrim(elem->>'email')), ord
        ) c;

        SELECT COALESCE(jsonb_agg(jsonb_set(b.elem, '{email}', to_jsonb(btrim(b.elem->>'email'))) ORDER BY b.ord), '[]'::JSONB)
        INTO v_bcc_addrs
        FROM (
          SELECT DISTINCT ON (lower(btrim(elem->>'email'))) elem, ord
          FROM jsonb_array_elements(v_sub->'envelope'->'rcptTo') WITH ORDINALITY AS a(elem, ord)
          WHERE jsonb_typeof(elem) = 'object'
            AND jsonb_typeof(elem->'email') = 'string'
            AND btrim(elem->>'email') <> ''
            AND NOT EXISTS (
              SELECT 1
              FROM jsonb_array_elements(v_to_addrs) AS t
              WHERE lower(btrim(t->>'email')) = lower(btrim(elem->>'email'))
            )
            AND NOT EXISTS (
              SELECT 1
              FROM jsonb_array_elements(v_cc_addrs) AS c
              WHERE lower(btrim(c->>'email')) = lower(btrim(elem->>'email'))
            )
          ORDER BY lower(btrim(elem->>'email')), ord
        ) b;
      END IF;
      v_webhook_rcpts := COALESCE(v_to_addrs,'[]'::jsonb)
        || COALESCE(v_cc_addrs,'[]'::jsonb) || COALESCE(v_bcc_addrs,'[]'::jsonb);
      v_webhook_from := COALESCE(v_sub->'envelope'->'mailFrom'->>'email',v_msg.from_addr);

      -- B2: parse the namespaced sendAt (future = scheduled send).
      v_send_at := NULL;
      IF v_sub ? 'sendAt' AND (v_sub->>'sendAt') IS NOT NULL THEN
        v_send_at := (v_sub->>'sendAt')::TIMESTAMPTZ;
      END IF;
      v_undo := (v_identity->>'mode'<>'owner' OR v_is_enc) AND COALESCE(v_send_at<=now(),true)
        AND COALESCE((v_sub->>'onSendUndoWindowSeconds')::int,0)>0;
      IF v_undo THEN
        v_send_at := now()+make_interval(secs=>(v_sub->>'onSendUndoWindowSeconds')::int);
      END IF;
      PERFORM set_config('app.webhook_origin','jmap_submission',true);
      PERFORM set_config('app.webhook_envelope_rcpts',v_webhook_rcpts::text,true);
      v_extended := v_identity->>'mode'<>'owner' OR v_is_enc OR COALESCE(v_send_at>now(),false);
      IF v_extended THEN
        v_sent_id := public.send(p_user_id,p_mailbox_id,v_msg.raw_ref,v_msg.message_id,v_msg.from_addr,
          v_to_addrs,v_cc_addrs,v_bcc_addrs,v_msg.subject,v_msg.in_reply_to,v_msg.references_hdr,
          v_clear_text,v_clear_html,v_msg.size_bytes,v_msg.has_attachments,v_send_at,v_is_enc,false,
          v_email_id,v_msg.received_at,v_identity->>'mode',jsonb_build_object('authority',v_identity,'undo',v_undo,
            'prepared_wire',CASE WHEN v_processed_ref IS NOT NULL AND jsonb_typeof(v_prepared)='object'
              THEN encode(sha256(convert_to(v_processed_ref,'UTF8')),'hex') END));
        IF v_send_at>now() AND v_sent_id IS NOT NULL THEN
          v_created := v_created||jsonb_build_object(v_creation_id,jsonb_build_object(
            'id',v_email_id::text,'emailId',v_email_id::text,'undoStatus','pending','sendAt',v_send_at));
          CONTINUE;
        END IF;
      ELSE
        v_sent_id := send(
          p_user_id, p_mailbox_id, v_msg.raw_ref, v_msg.message_id, v_msg.from_addr,
          v_to_addrs, v_cc_addrs, v_bcc_addrs, v_msg.subject,
          v_msg.in_reply_to, v_msg.references_hdr, v_clear_text, v_clear_html,
          v_msg.size_bytes, v_msg.has_attachments,
          CASE WHEN (v_sub->>'onSendUndoWindowSeconds')::INT > 0
               THEN now() + make_interval(secs => (v_sub->>'onSendUndoWindowSeconds')::INT)
               ELSE NULL END,
          v_is_enc,
          -- The draft (v_email_id/v_msg.received_at) is the attachment-metadata
          -- source: send() threads this through to deliver() so a LOCAL recipient's
          -- copy also gets the draft's message_attachments rows, not just the Sent
          -- copy (copied separately below).
          p_source_message_id => v_email_id,
          p_source_received_at => v_msg.received_at
        );

        IF v_sent_id IS NOT NULL THEN
          FOR v_webhook_rcpt,v_webhook_ordinal IN
            SELECT value,ordinality FROM jsonb_array_elements(v_webhook_rcpts) WITH ORDINALITY
          LOOP
            PERFORM webhook_mail_committed_publish(
              v_sent_id,'mail.sent','jmap_submission',v_webhook_from,
              v_webhook_rcpt->>'email',v_webhook_ordinal::integer);
          END LOOP;
          PERFORM mail_work_record_first_response(p_mailbox_id,p_user_id,v_msg.thread_id,v_sent_id);
        END IF;

        -- Carry the draft's attachment metadata onto the Sent copy so the sender's
        -- reading pane shows + downloads the attachments (the wire bytes are already in
        -- the assembled raw_ref). The V075 trigger bumps the blob ref_count for the Sent
        -- copy; the draft's rows decrement it back when the draft is deleted below.
        IF v_sent_id IS NOT NULL AND v_msg.has_attachments THEN
          INSERT INTO message_attachments
            (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
          SELECT v_sent_id, ms.received_at, ma.blob_sha256, ma.content_type, ma.filename,
                 ma.content_id, ma.disposition, ma.size_bytes
          FROM message_attachments ma, messages ms
          WHERE ma.message_id = v_email_id AND ma.received_at = v_msg.received_at
            AND ms.id = v_sent_id AND ms.mailbox_id = p_mailbox_id
            AND ms.received_at = now();
        END IF;
      END IF;

      -- RFC 8621 §7 onSuccessUpdateEmail: when present, keep the draft and apply
      -- the requested patch (tag-on-send). When absent, delete the draft (legacy).
      -- T7: v_sent_id IS NULL when send() held the message for external-send approval
      -- (no Sent copy was created). Guard draft deletion and patch application on
      -- v_sent_id IS NOT NULL — the draft must survive to keep the raw_ref blob
      -- ref_count ≥ 1 for the approve-replay path. Use COALESCE so the JMAP `id`
      -- field is never null (held path returns the draft's own id).
      IF v_sub ? 'onSuccessUpdateEmail' AND jsonb_typeof(v_sub->'onSuccessUpdateEmail') = 'object' THEN
        -- Only apply the patch when the send actually completed (v_sent_id IS NOT NULL).
        -- Held sends skip the patch: the send hasn't happened yet.
        IF v_sent_id IS NOT NULL THEN
          DECLARE
            v_patch_key   TEXT;
            v_patch_val   JSONB;
            v_norm        JSONB := '{}'::JSONB;
          BEGIN
            -- The retained source is distinct from the newly submitted copy.
            -- Mark old drafts before a success patch can clear their $draft flag.
            IF v_msg.is_draft AND v_msg.submission_handed_off IS NULL THEN
              UPDATE public.messages m SET submission_handed_off = false
               WHERE m.mailbox_id = p_mailbox_id AND m.id = v_email_id
                 AND m.received_at = v_msg.received_at AND m.submission_handed_off IS NULL
                 AND NOT public.rule_replay_eligible(m.mailbox_id,m.id,m.received_at,
                     m.is_draft,m.scheduled_at,m.submission_handed_off,true);
            END IF;
            -- The patch map is keyed by an Email id or a "#creationId" back-ref.
            -- We re-key every patch onto the actual draft id (v_email_id) and
            -- delegate to jmap_email_set_update, which enforces p_mailbox_id (R1/R3).
            FOR v_patch_key, v_patch_val IN SELECT * FROM jsonb_each(v_sub->'onSuccessUpdateEmail')
            LOOP
              v_norm := v_norm || jsonb_build_object(v_email_id::TEXT, v_patch_val);
            END LOOP;
            PERFORM jmap_email_set_update(p_mailbox_id, v_norm);
          END;
        END IF;

        v_created := v_created || jsonb_build_object(v_creation_id, jsonb_build_object(
          'id', CASE WHEN v_private THEN v_email_id ELSE COALESCE(v_sent_id,v_email_id) END::text,
          'emailId', v_email_id::TEXT,
          -- T7: held for external-send approval → the client shows a "held" state and
          -- must NOT arm the undo-send timer (no scheduled/undo row exists — it is an
          -- approval_request). v_sent_id IS NULL exactly when send() held the message.
          'heldForApproval', (v_sent_id IS NULL)
        ));
      ELSE
        -- Legacy path: delete the draft on a normal (non-held) send. send() above
        -- already pushed the state change, so suppress the helper's bump (p_notify =>
        -- FALSE) to preserve the no-double-bump invariant, and record an exact
        -- 'destroyed' journal entry for the deleted draft on that same state seq
        -- so JMAP Email/changes & IMAP QRESYNC VANISHED observe the draft removal (#554).
        -- T7: skip deletion when held (v_sent_id IS NULL) — the draft must survive.
        IF v_sent_id IS NOT NULL AND v_private THEN
          PERFORM public.delete_draft_message(v_email_id,v_msg.received_at,p_mailbox_id,true);
        ELSIF v_sent_id IS NOT NULL THEN
          DECLARE
            v_draft_tag_id BIGINT;
            v_cur_state    BIGINT;
          BEGIN
            SELECT mt.tag_id INTO v_draft_tag_id
            FROM message_tags mt
            JOIN tags t ON t.id = mt.tag_id
            WHERE mt.message_id = v_email_id
              AND mt.received_at = v_msg.received_at
              AND t.mailbox_id = p_mailbox_id
              AND mt.is_primary = TRUE
            LIMIT 1;
            SELECT jmap_email_state INTO v_cur_state FROM mailboxes WHERE id = p_mailbox_id;
            IF v_cur_state IS NOT NULL THEN
              PERFORM set_config('app.imap_retire_modseq', (GREATEST(v_cur_state, 0) + 1)::TEXT, TRUE);
            END IF;
            PERFORM delete_draft_message(v_email_id, v_msg.received_at, p_mailbox_id, FALSE);
            PERFORM set_config('app.imap_retire_modseq', '', TRUE);
            IF v_cur_state IS NOT NULL THEN
              PERFORM append_email_change(
                p_mailbox_id, v_cur_state, v_email_id, 'destroyed',
                COALESCE(v_draft_tag_id, v_msg.folder_id), v_msg.imap_uid
              );
            END IF;
          END;
        END IF;

        v_created := v_created || jsonb_build_object(v_creation_id, jsonb_build_object(
          'id', CASE WHEN v_private THEN v_email_id ELSE COALESCE(v_sent_id,v_email_id) END::text,
          'emailId', v_email_id::TEXT,
          -- T7: held for external-send approval (see above) → client shows "held",
          -- must NOT arm undo-send. v_sent_id IS NULL exactly when send() held it.
          'heldForApproval', (v_sent_id IS NULL)
        ));
      END IF;

    EXCEPTION WHEN OTHERS THEN
      v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
        jsonb_build_object(
          -- BZ004 (daily sending quota, raised by send()) maps to the RFC 8621
          -- SetError type the client can branch on. Flattening it to
          -- invalidArguments destroyed the classification at this boundary and
          -- the UI showed "Please try again" for a quota that resets tomorrow.
          'type', CASE WHEN SQLSTATE='BZ004' THEN 'overQuota'
              WHEN SQLSTATE IN ('BZ002','BZ003') THEN 'forbidden'
              WHEN SQLSTATE='BZ301' THEN 'invalidProperties' ELSE 'invalidArguments' END,
          'description', SQLERRM));
    END;
  END LOOP;

  -- Each per-submission path (immediate send → notify_state_change inside send();
  -- scheduled send → notify_state_change above) has already advanced
  -- jmap_email_state through the single owner. Read the authoritative current
  -- value for the JMAP response instead of open-coding another bump (which would
  -- double-count and bypass the trigger/helper).
  SELECT jmap_email_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$ LANGUAGE plpgsql;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) TO setjoin_worker;

-- V024: resolve the worker's unqualified names and scheduled timestamps consistently.
ALTER FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) SET search_path = pg_catalog, public, pg_temp;
ALTER FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) SET timezone = 'UTC';

-- Source: sql/reducers/jmap_mailbox.sql (jmap_mailbox_get)
-- jmap_mailbox_get: return Mailbox objects for the given account.
-- If p_ids is NULL, returns all tags (mailboxes) for the account.
CREATE OR REPLACE FUNCTION jmap_mailbox_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[] DEFAULT NULL,
  p_properties TEXT[]   DEFAULT NULL
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor     BIGINT := NULLIF(current_setting('app.current_user_id',true),'')::bigint;
  v_owner     BIGINT;
  v_result    JSONB := '[]'::JSONB;
  v_obj       JSONB;
  v_row       RECORD;
  v_state     BIGINT;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  -- Only legacy mailbox-only calls derive the actor from the selected account.
  SELECT user_id INTO v_owner FROM account_scope(p_mailbox_id);
  SELECT mb.jmap_mailbox_state INTO v_state
  FROM public.mailboxes mb
  WHERE mb.id=p_mailbox_id AND mb.enabled AND public.mailbox_lifecycle_access_allowed(mb.id)
    AND ((v_actor IS NULL AND mb.user_id IS NOT NULL)
      OR (EXISTS (SELECT 1 FROM public.users u WHERE u.id=v_actor AND u.enabled)
        AND (mb.user_id=v_actor OR EXISTS (
          SELECT 1 FROM public.mailbox_delegates d WHERE d.mailbox_id=mb.id AND d.user_id=v_actor
            AND d.permission IN ('read','full_access','send_as','send_on_behalf')))));
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;
  v_actor := COALESCE(v_actor,v_owner);

  FOR v_row IN
    SELECT t.*,
      (mb.user_id IS NOT DISTINCT FROM v_actor OR COALESCE(md.full_access,false)) AS can_manage,
      (mb.user_id IS NOT DISTINCT FROM v_actor OR COALESCE(md.can_submit,false)) AS can_submit,
      COALESCE(md.send_as,false) AS send_as
    FROM tags t
    JOIN mailboxes mb ON mb.id = t.mailbox_id
    LEFT JOIN (
      SELECT mailbox_id, bool_or(permission='full_access') AS full_access,
        bool_or(permission='send_as') AS send_as,
        bool_or(permission IN ('send_as','send_on_behalf')) AS can_submit
      FROM public.mailbox_delegates
      WHERE user_id=v_actor AND permission IN ('read','full_access','send_as','send_on_behalf')
      GROUP BY mailbox_id
    ) md ON md.mailbox_id=mb.id
    WHERE ((t.mailbox_id=p_mailbox_id AND mb.user_id=v_actor)
      OR (md.mailbox_id IS NOT NULL AND (t.mailbox_id=p_mailbox_id OR v_owner=v_actor)))
      AND mb.enabled AND public.mailbox_lifecycle_access_allowed(mb.id)
      AND (p_ids IS NULL OR t.id = ANY(p_ids))
    ORDER BY t.sort_order, t.name
  LOOP
    v_obj := jsonb_build_object(
      'id', v_row.id::TEXT,
      'name', v_row.name,
      'parentId', CASE WHEN v_row.parent_id IS NOT NULL THEN v_row.parent_id::TEXT END,
      'color', v_row.color,
      'role', CASE
        WHEN v_row.name = 'Inbox' THEN 'inbox'
        WHEN v_row.name = 'Sent' THEN 'sent'
        WHEN v_row.name = 'Drafts' THEN 'drafts'
        WHEN v_row.name = 'Trash' THEN 'trash'
        WHEN v_row.name = 'Spam' THEN 'spam'
        WHEN v_row.name = 'Archive' THEN 'archive'
        WHEN v_row.name = 'Templates' THEN 'templates'
        WHEN v_row.name = 'Snoozed' THEN 'snoozed'
        WHEN v_row.name = 'Scheduled' THEN 'scheduled'
        ELSE NULL
      END,
      'sortOrder', v_row.sort_order,
      'totalEmails', v_row.total_count,
      'unreadEmails', v_row.unread_count,
      'totalThreads', v_row.total_count,
      'unreadThreads', v_row.unread_count,
      'myRights', jsonb_build_object(
        'mayReadItems', true,
        'mayAddItems', v_row.can_manage OR v_row.can_submit,
        'mayRemoveItems', v_row.can_manage,
        'maySetSeen', true,
        'maySetKeywords', v_row.can_manage OR v_row.send_as,
        'mayCreateChild', v_row.can_manage,
        'mayRename', v_row.can_manage AND v_row.tag_type = 'user',
        'mayDelete', v_row.can_manage AND v_row.tag_type = 'user',
        'maySubmit', v_row.can_submit
      ),
      'isSubscribed', v_row.imap_expose
    );
    -- Property projection (RFC 8620 §5.1, #261): when p_properties is given,
    -- retain only requested keys plus id.
    IF p_properties IS NOT NULL THEN
      v_obj := (
        SELECT COALESCE(jsonb_object_agg(k, v), '{}'::JSONB)
        FROM jsonb_each(v_obj) AS e(k, v)
        WHERE e.k = 'id' OR e.k = ANY(p_properties)
      );
    END IF;
    v_result := v_result || v_obj;
    v_found := v_found || v_row.id::TEXT;
  END LOOP;

  RETURN build_jmap_get_response(
    p_mailbox_id, v_state, v_result, v_found,
    CASE WHEN p_ids IS NOT NULL
      THEN ARRAY(SELECT x::TEXT FROM unnest(p_ids) AS x) END
  );
END;
$$ LANGUAGE plpgsql;

REVOKE ALL ON FUNCTION public.jmap_mailbox_get(bigint,bigint[],text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_mailbox_get(bigint,bigint[],text[]) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/agent_pending_action_claim_and_execute.sql
-- ── 4. Atomic claim + live re-evaluation + savepoint domain execution ────────
CREATE OR REPLACE FUNCTION agent_pending_action_claim_and_execute(
  p_user_id BIGINT,
  p_action_id UUID,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_user_enabled BOOLEAN;
  v_user_email TEXT;
  v_user_name TEXT;
  v_act public.agent_pending_actions%ROWTYPE;
  v_cur_status TEXT;
  v_cur_expired BOOLEAN;
  v_grant public.agent_grants%ROWTYPE;
  v_policy public.agent_org_policies%ROWTYPE;
  v_cancel_reason TEXT := NULL;
  v_grant_guc TEXT := NULLIF(current_setting('app.current_agent_grant_id', TRUE), '');
  v_grant_txt TEXT;
  v_primary_mb BIGINT;
  v_mb_id BIGINT;
  v_mb_row public.mailboxes%ROWTYPE;
  v_is_owner BOOLEAN := FALSE;
  v_payload JSONB;
  v_final_status TEXT := 'executed';
  v_result_summary JSONB := '{}'::JSONB;
  v_error_detail TEXT := NULL;
  v_imip_payload JSONB := NULL;
  v_operation_id UUID;
  v_err_state TEXT;
  v_err_msg TEXT;
  v_err_hint TEXT;
BEGIN
  IF p_user_id IS NULL OR p_user_id <= 0 THEN
    RAISE EXCEPTION 'agent access unavailable'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;
  IF NOT v_enabled THEN
    RAISE EXCEPTION 'agent access is disabled'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  SELECT enabled, email, display_name
    INTO v_user_enabled, v_user_email, v_user_name
    FROM public.users
   WHERE id = p_user_id;
  IF v_user_enabled IS DISTINCT FROM TRUE OR public.is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'user cannot approve agent actions'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  -- Atomic single-use claim: concurrent calls serialize on the row lock,
  -- and at most one transitions status from 'pending' -> 'executing'.
  UPDATE public.agent_pending_actions
     SET status = 'executing',
         decided_at = now()
   WHERE id = p_action_id
     AND user_id = p_user_id
     AND status = 'pending'
     AND expires_at > now()
   RETURNING * INTO v_act;

  IF NOT FOUND THEN
    SELECT status, (expires_at <= now())
      INTO v_cur_status, v_cur_expired
      FROM public.agent_pending_actions
     WHERE id = p_action_id
       AND user_id = p_user_id;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;
    IF v_cur_status = 'pending' AND v_cur_expired THEN
      UPDATE public.agent_pending_actions
         SET status = 'expired',
             decided_at = COALESCE(decided_at, now())
       WHERE id = p_action_id AND user_id = p_user_id AND status = 'pending';
      RETURN jsonb_build_object('status', 'expired', 'actionStatus', 'expired');
    END IF;
    RETURN jsonb_build_object('status', 'conflict', 'actionStatus', v_cur_status);
  END IF;

  v_grant_txt := COALESCE(v_grant_guc, v_act.agent_grant_id::TEXT);
  IF v_grant_guc IS NOT NULL AND v_grant_guc <> v_act.agent_grant_id::TEXT THEN
    RAISE EXCEPTION 'mismatched app.current_agent_grant_id GUC'
      USING ERRCODE = '42501';
  END IF;

  -- Live re-evaluation of AgentGrant & org policy bounds at approval time.
  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;
  SELECT * INTO v_grant
    FROM public.agent_grants
   WHERE id = v_act.agent_grant_id
     AND user_id = p_user_id
   FOR SHARE;

  IF NOT FOUND THEN
    v_cancel_reason := 'grant_not_found';
  ELSIF v_grant.revoked_at IS NOT NULL THEN
    v_cancel_reason := 'grant_revoked';
  ELSIF v_grant.expires_at <= now() THEN
    v_cancel_reason := 'grant_expired';
  ELSIF v_grant.last_used_at + make_interval(secs => v_policy.grant_idle_ttl_seconds) <= now() THEN
    v_cancel_reason := 'grant_idle_expired';
  ELSIF NOT (v_act.required_scope = ANY(v_grant.scopes)) THEN
    v_cancel_reason := 'grant_scope_revoked';
  ELSIF NOT (v_act.required_scope = ANY(v_policy.max_scopes)) THEN
    v_cancel_reason := 'org_policy_scope_disallowed';
  END IF;

  IF v_cancel_reason IS NOT NULL THEN
    UPDATE public.agent_pending_actions
       SET status = 'cancelled',
           error_detail = v_cancel_reason
     WHERE id = v_act.id AND user_id = p_user_id;

    INSERT INTO public.agent_audit_log (
      user_id, agent_grant_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, confirmation_id, metadata, client_ip
    )
    VALUES (
      p_user_id, v_act.agent_grant_id, v_act.client_id, 'http',
      'action.approve.' || v_act.tool_name, 'agent_pending_action',
      ARRAY[v_act.id::TEXT], 'denied', v_act.id,
      jsonb_build_object('reason', v_cancel_reason), p_ip
    );

    PERFORM public.app_notify(
      'agent_pending',
      jsonb_build_object('event', 'cancelled', 'user_id', p_user_id, 'action_id', v_act.id::TEXT, 'reason', v_cancel_reason)::text
    );

    RETURN jsonb_build_object(
      'status', 'cancelled',
      'actionId', v_act.id::TEXT,
      'actionStatus', 'cancelled',
      'reason', v_cancel_reason,
      'errorDetail', v_cancel_reason,
      'decidedAt', to_char(v_act.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    );
  END IF;

  SELECT id INTO v_primary_mb
    FROM public.mailboxes
   WHERE user_id = p_user_id AND is_primary = TRUE
   LIMIT 1;

  v_payload := v_act.payload;

  -- Execute domain mutation inside an implicit savepoint so any BZxxx or
  -- domain rejection transitions the row cleanly to 'failed' with error_detail
  -- instead of leaving 'executing' or rolling back to 'pending'.
  BEGIN
    IF v_act.tool_name = 'mail_send' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;
      IF NOT public.rls_caller_is_privileged() AND NOT public.rls_mailbox_in_scope(v_mb_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
      END IF;

      PERFORM 1 FROM public.users WHERE id=p_user_id AND enabled FOR SHARE;
      PERFORM 1 FROM public.mailboxes WHERE id=v_mb_id OR (user_id=p_user_id AND is_primary)
        ORDER BY id FOR UPDATE;
      SELECT * INTO v_mb_row FROM public.mailboxes WHERE id = v_mb_id AND enabled = TRUE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox unavailable' USING ERRCODE = 'BZ002';
      END IF;
      v_is_owner := (v_mb_row.user_id IS NOT DISTINCT FROM p_user_id);
      IF NOT v_is_owner AND NOT v_grant.allow_delegated_mailboxes THEN
        RAISE EXCEPTION 'delegated mailboxes disabled on grant'
          USING ERRCODE = 'BZ330', HINT = '{"type":"delegated_mailboxes_disabled"}';
      END IF;

      DECLARE
        v_draft_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'draftId', '')), '')::BIGINT;
        v_expected_snap TEXT := NULLIF(btrim(COALESCE(v_payload->>'draftSnapshotSha256', '')), '');
        v_draft_msg public.messages%ROWTYPE;
        v_live_snap JSONB;
        v_from_addr TEXT;
        v_to JSONB;
        v_cc JSONB;
        v_bcc JSONB;
        v_subject TEXT;
        v_body_text TEXT;
        v_in_reply_to TEXT;
        v_references TEXT;
        v_raw_ref TEXT;
        v_msg_id_hdr TEXT;
        v_size_bytes BIGINT;
        v_has_att BOOLEAN := FALSE;
        v_src_id BIGINT := NULL;
        v_src_rec TIMESTAMPTZ := NULL;
        v_sent_id BIGINT;
        v_shared_id BIGINT;
        v_draft_tag_id BIGINT;
        v_cur_state BIGINT;
      BEGIN
        IF v_draft_id IS NOT NULL THEN
          PERFORM 1 FROM public.mailboxes WHERE id = v_mb_id FOR UPDATE;
          SELECT * INTO v_draft_msg
            FROM public.messages
           WHERE id = v_draft_id
             AND mailbox_id = v_mb_id
             AND NOT is_deleted
           FOR UPDATE;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'draft no longer exists'
              USING ERRCODE = 'BZ332', HINT = '{"type":"draft_not_found"}';
          END IF;
          IF NOT v_draft_msg.is_draft THEN
            RAISE EXCEPTION 'target message is no longer a draft'
              USING ERRCODE = 'BZ331', HINT = '{"type":"not_a_draft"}';
          END IF;
          IF EXISTS (
            SELECT 1
              FROM public.message_tags mt
              JOIN public.tags t ON t.id = mt.tag_id
             WHERE mt.message_id = v_draft_msg.id
               AND mt.received_at = v_draft_msg.received_at
               AND t.mailbox_id = v_mb_id
               AND ((t.exclusive_group = 'location' AND t.name = 'Spam')
                    OR t.exclusive_group = 'quarantine'
                    OR t.name = 'Quarantined')
          ) THEN
            RAISE EXCEPTION 'draft is in Spam or Quarantined'
              USING ERRCODE = 'BZ330', HINT = '{"type":"spam_or_quarantined_excluded"}';
          END IF;

          -- Reuse the staging digest under the draft lock. An unavailable
          -- snapshot must fail closed just like an altered one. Compare the
          -- staged wire headers too. Before V322 the digest omitted them, so
          -- clearing a reply could otherwise match an ordinary draft digest.
          v_live_snap := public.agent_pending_action_draft_snapshot(p_user_id, v_mb_id, v_draft_id);
          IF v_expected_snap IS NULL OR
             v_payload->>'inReplyTo' IS DISTINCT FROM v_draft_msg.in_reply_to OR
             v_payload->>'references' IS DISTINCT FROM v_draft_msg.references_hdr OR
             v_live_snap->>'draftSnapshotSha256' IS DISTINCT FROM v_expected_snap THEN
            RAISE EXCEPTION 'draft_modified_after_staging'
              USING ERRCODE = 'BZ331', HINT = '{"type":"draft_modified_after_staging"}';
          END IF;

          v_raw_ref := v_draft_msg.raw_ref;
          v_msg_id_hdr := v_draft_msg.message_id;
          v_from_addr := v_draft_msg.from_addr;
          v_to := v_draft_msg.to_addrs;
          v_cc := v_draft_msg.cc_addrs;
          v_bcc := v_draft_msg.bcc_addrs;
          v_subject := v_draft_msg.subject;
          v_in_reply_to := v_draft_msg.in_reply_to;
          v_references := v_draft_msg.references_hdr;
          v_body_text := COALESCE(v_draft_msg.body_text, '');
          v_size_bytes := v_draft_msg.size_bytes;
          v_has_att := (v_draft_msg.has_attachments OR jsonb_array_length(v_live_snap->'attachments') > 0);
          v_src_id := v_draft_msg.id;
          v_src_rec := v_draft_msg.received_at;
        ELSE
          v_from_addr := COALESCE(NULLIF(btrim(COALESCE(v_payload->>'fromAddr', '')), ''), v_mb_row.email);
          v_to := COALESCE(v_payload->'to', '[]'::jsonb);
          v_cc := COALESCE(v_payload->'cc', '[]'::jsonb);
          v_bcc := COALESCE(v_payload->'bcc', '[]'::jsonb);
          v_subject := COALESCE(v_payload->>'subject', '');
          v_body_text := COALESCE(v_payload->>'bodyText', '');
          v_in_reply_to := NULLIF(btrim(COALESCE(v_payload->>'inReplyTo', '')), '');
          v_references := NULLIF(btrim(COALESCE(v_payload->>'references', '')), '');
          v_msg_id_hdr := '<' || gen_random_uuid()::text || '@agent.setjoin.local>';
          v_raw_ref := 'Message-ID: ' || v_msg_id_hdr || E'\r\n'
            || 'From: ' || public.email_header_value(v_from_addr) || E'\r\n'
            || 'To: ' || public.email_header_value(COALESCE((
                 SELECT string_agg(
                   COALESCE(NULLIF(r->>'name', ''), r->>'email') || ' <' || (r->>'email') || '>', ', '
                 ) FROM jsonb_array_elements(v_to) AS r
               ), '')) || E'\r\n'
            || 'Subject: ' || public.email_header_value(v_subject) || E'\r\n'
            || 'Date: ' || to_char(now() AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n'
            || 'Content-Type: text/plain; charset=utf-8' || E'\r\n\r\n' || v_body_text;
          v_size_bytes := octet_length(v_raw_ref);
        END IF;

        v_sent_id := public.send(
          p_user_id, v_mb_id, v_raw_ref, v_msg_id_hdr, v_from_addr,
          v_to, v_cc, v_bcc, v_subject,
          v_in_reply_to, v_references, v_body_text, NULL,
          v_size_bytes, v_has_att,
          NULL, FALSE, FALSE,
          v_src_id, v_src_rec
        );

        -- Only expose the canonical id if the target actually retained it.
        IF v_is_owner OR EXISTS (
          SELECT 1 FROM public.messages m
          WHERE m.mailbox_id=v_mb_id AND m.id=v_sent_id AND m.received_at=now()
            AND m.submission_handed_off
        ) THEN
          v_shared_id := v_sent_id;
        END IF;
        IF v_sent_id IS NULL THEN
          v_final_status := 'awaiting_org_approval';
          v_result_summary := jsonb_build_object(
            'heldForApproval', TRUE,
            'mailboxId', v_mb_id
          );
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_draft_id,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_send_held',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
        ELSE
          IF v_draft_id IS NOT NULL THEN
            IF v_is_owner AND v_has_att THEN
              INSERT INTO public.message_attachments
                (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
              SELECT v_sent_id, ms.received_at, ma.blob_sha256, ma.content_type, ma.filename,
                     ma.content_id, ma.disposition, ma.size_bytes
                FROM public.message_attachments ma, public.messages ms
               WHERE ma.message_id = v_draft_id AND ma.received_at = v_src_rec
                 AND ms.id=v_sent_id AND ms.mailbox_id=v_mb_id AND ms.received_at=now();
            END IF;
            SELECT mt.tag_id INTO v_draft_tag_id
              FROM public.message_tags mt
              JOIN public.tags t ON t.id = mt.tag_id
             WHERE mt.message_id = v_draft_id AND mt.received_at = v_src_rec
               AND t.mailbox_id = v_mb_id AND mt.is_primary = TRUE
             LIMIT 1;
            SELECT jmap_email_state INTO v_cur_state FROM public.mailboxes WHERE id = v_mb_id;
            PERFORM public.delete_draft_message(v_draft_id, v_src_rec, v_mb_id, v_shared_id IS NULL);
            IF v_shared_id IS NOT NULL AND v_cur_state IS NOT NULL THEN
              PERFORM public.append_email_change(
                v_mb_id, v_cur_state, v_draft_id, 'destroyed',
                COALESCE(v_draft_tag_id, v_draft_msg.folder_id), v_draft_msg.imap_uid
              );
            END IF;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_shared_id,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_send',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'sentMessageId', v_shared_id::TEXT,
            'mailboxId', v_mb_id
          );
        END IF;
      END;

    ELSIF v_act.tool_name = 'mail_trash' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;
      IF NOT public.rls_caller_is_privileged() AND NOT public.rls_mailbox_in_scope(v_mb_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
      END IF;

      SELECT * INTO v_mb_row FROM public.mailboxes WHERE id = v_mb_id AND enabled = TRUE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox unavailable' USING ERRCODE = 'BZ002';
      END IF;
      v_is_owner := (v_mb_row.user_id IS NOT DISTINCT FROM p_user_id);
      IF NOT v_is_owner AND NOT v_grant.allow_delegated_mailboxes THEN
        RAISE EXCEPTION 'delegated mailboxes disabled on grant'
          USING ERRCODE = 'BZ330', HINT = '{"type":"delegated_mailboxes_disabled"}';
      END IF;
      IF NOT v_is_owner AND NOT EXISTS (
        SELECT 1 FROM public.mailbox_delegates
         WHERE mailbox_id = v_mb_id AND user_id = p_user_id AND permission = 'full_access'
      ) THEN
        RAISE EXCEPTION 'full_access required to trash delegated mail' USING ERRCODE = 'BZ002';
      END IF;

      DECLARE
        v_msg_ids BIGINT[];
        v_found_count INT;
        v_destroy_res JSONB;
        v_tid BIGINT;
      BEGIN
        SELECT COALESCE(array_agg(DISTINCT el::BIGINT ORDER BY el::BIGINT), '{}'::BIGINT[])
          INTO v_msg_ids
          FROM jsonb_array_elements_text(COALESCE(v_payload->'messageIds', '[]'::jsonb)) AS el
         WHERE el ~ '^[1-9][0-9]{0,18}$';

        IF cardinality(v_msg_ids) < 1 OR cardinality(v_msg_ids) > 25 THEN
          RAISE EXCEPTION 'messageIds must contain 1..25 valid IDs' USING ERRCODE = 'BZ331';
        END IF;

        IF EXISTS (
          SELECT 1
            FROM public.messages m
            JOIN public.message_tags mt ON mt.message_id = m.id AND mt.received_at = m.received_at
            JOIN public.tags t ON t.id = mt.tag_id
           WHERE m.mailbox_id = v_mb_id
             AND m.id = ANY(v_msg_ids)
             AND ((t.exclusive_group = 'location' AND t.name = 'Spam')
                  OR t.exclusive_group = 'quarantine'
                  OR t.name = 'Quarantined')
        ) THEN
          RAISE EXCEPTION 'Spam or Quarantined messages excluded'
            USING ERRCODE = 'BZ330', HINT = '{"type":"spam_or_quarantined_excluded"}';
        END IF;

        SELECT count(*)::int INTO v_found_count
          FROM public.messages
         WHERE mailbox_id = v_mb_id AND id = ANY(v_msg_ids) AND NOT is_deleted;
        IF v_found_count <> cardinality(v_msg_ids) THEN
          RAISE EXCEPTION 'one or more messages not found' USING ERRCODE = 'BZ332';
        END IF;

        v_destroy_res := public.jmap_email_set_destroy(v_mb_id, v_msg_ids);
        IF jsonb_array_length(COALESCE(v_destroy_res->'destroyed', '[]'::jsonb)) = 0 THEN
          RAISE EXCEPTION 'failed to trash messages' USING ERRCODE = 'BZ331';
        END IF;

        FOREACH v_tid IN ARRAY v_msg_ids LOOP
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_mb_id, p_user_id, 'email_set', v_tid,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_mail_trash',
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
        END LOOP;

        v_final_status := 'executed';
        v_result_summary := jsonb_build_object(
          'mailboxId', v_mb_id,
          'trashedIds', v_destroy_res->'destroyed',
          'state', COALESCE(v_destroy_res->>'newState', '')
        );
      END;

    ELSIF v_act.tool_name = 'calendar_propose_mutate' THEN
      v_mb_id := COALESCE(
        v_act.target_mailbox_id,
        NULLIF(v_payload->>'mailboxId', '')::BIGINT,
        v_primary_mb
      );
      IF v_mb_id IS NULL THEN
        RAISE EXCEPTION 'no target mailbox' USING ERRCODE = 'BZ332';
      END IF;

      DECLARE
        v_cal_action TEXT := lower(btrim(COALESCE(v_payload->>'action', '')));
        v_cal_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'calendarId', '')), '')::BIGINT;
        v_ev_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'eventId', '')), '')::BIGINT;
        v_delegated_from TEXT := NULLIF(btrim(COALESCE(v_payload->>'delegatedFrom', '')), '');
        v_delegator_id BIGINT;
        v_cal_mb_id BIGINT := v_mb_id;
        v_cal_audit_mb_id BIGINT := v_mb_id;
        v_cal_owner_uid BIGINT;
        v_org_email TEXT := COALESCE(v_delegated_from, v_user_email);
        v_org_name TEXT := COALESCE(v_user_name, '');
        v_clean JSONB;
        v_res JSONB;
        v_created_id BIGINT;
        v_ev_row RECORD;
        v_att JSONB;
        v_has_non_org_att BOOLEAN := FALSE;
        v_invite_row JSONB;
      BEGIN
        IF v_cal_action NOT IN ('create', 'update', 'delete', 'cancel') THEN
          RAISE EXCEPTION 'invalid calendar action' USING ERRCODE = 'BZ331';
        END IF;

        IF v_cal_id IS NOT NULL THEN
          SELECT c.mailbox_id, m.user_id INTO v_cal_mb_id, v_cal_owner_uid
            FROM public.calendars c
            JOIN public.mailboxes m ON m.id = c.mailbox_id
           WHERE c.id = v_cal_id;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'calendar not found' USING ERRCODE = 'BZ332';
          END IF;
        END IF;

        IF v_ev_id IS NOT NULL THEN
          SELECT ce.*, c.mailbox_id AS cal_mailbox_id, m.user_id AS cal_owner_uid
            INTO v_ev_row
            FROM public.calendar_events ce
            JOIN public.calendars c ON c.id = ce.calendar_id
            JOIN public.mailboxes m ON m.id = c.mailbox_id
           WHERE ce.id = v_ev_id
           FOR UPDATE OF ce;
          IF NOT FOUND THEN
            RAISE EXCEPTION 'calendar event not found' USING ERRCODE = 'BZ332';
          END IF;
          v_cal_id := v_ev_row.calendar_id;
          v_cal_mb_id := v_ev_row.cal_mailbox_id;
          v_cal_owner_uid := v_ev_row.cal_owner_uid;
        END IF;

        v_cal_audit_mb_id := CASE
          WHEN public.rls_caller_is_privileged() OR public.rls_mailbox_in_scope(v_cal_mb_id)
            THEN v_cal_mb_id
          ELSE v_mb_id
        END;

        -- Verify authorization on v_cal_mb_id / v_cal_id:
        -- either owner, delegated mailbox (with allow_delegated_mailboxes + permission),
        -- or shared calendar ACL ('write'/'admin').
        IF v_cal_mb_id <> v_primary_mb OR v_delegated_from IS NOT NULL THEN
          IF NOT v_grant.allow_delegated_mailboxes AND v_cal_id IS NULL THEN
            RAISE EXCEPTION 'delegated mailboxes disabled on grant' USING ERRCODE = 'BZ330';
          END IF;
          IF v_cal_owner_uid IS DISTINCT FROM p_user_id THEN
            IF NOT (
              (v_grant.allow_delegated_mailboxes AND EXISTS (
                SELECT 1 FROM public.mailbox_delegates
                 WHERE mailbox_id = v_cal_mb_id
                   AND user_id = p_user_id
                   AND permission IN ('full_access', 'manage_calendar', 'send_as')
              ))
              OR (v_cal_id IS NOT NULL AND (
                public.rls_calendar_acl_for_current_user(v_cal_id, ARRAY['write', 'admin'])
                OR (v_cal_owner_uid IS NOT NULL AND public.calendar_effective_acl(p_user_id, v_cal_owner_uid) IN ('write', 'admin'))
              ))
            ) THEN
              RAISE EXCEPTION 'calendar write permission denied' USING ERRCODE = 'BZ330';
            END IF;
          END IF;
        END IF;

        -- Calendar write access alone never grants the organizer's identity.
        IF v_delegated_from IS NOT NULL THEN
          -- Under application RLS the delegate can read the primary mailbox,
          -- while the delegator's users row may be invisible.
          SELECT ri.user_id, COALESCE(u.display_name, mb.display_name, '')
            INTO v_delegator_id, v_org_name
            FROM public.resolve_identity(v_delegated_from) ri
            JOIN public.mailboxes mb ON mb.id = ri.primary_mailbox
              AND mb.user_id = ri.user_id AND mb.is_primary AND mb.enabled
            LEFT JOIN public.users u ON u.id = ri.user_id
           WHERE ri.user_id = p_user_id OR EXISTS (
             SELECT 1 FROM public.mailbox_delegates d
              WHERE d.mailbox_id = ri.primary_mailbox AND d.user_id = p_user_id
                AND d.permission = 'send_as'
           );
          IF NOT FOUND THEN
            RAISE EXCEPTION 'Organizer identity unavailable'
              USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
          END IF;
          -- An organizer patch must not override the verified identity.
          v_payload := v_payload - 'organizer';
          IF v_cal_action = 'create' AND v_delegator_id = p_user_id THEN
            -- JMAP treats delegatedFrom as a request for a third-party grant.
            v_payload := (v_payload - 'delegatedFrom') || jsonb_build_object(
              'organizer', jsonb_build_object('email', v_org_email, 'name', v_org_name));
          END IF;
        END IF;

        IF v_cal_action = 'create' THEN
          IF v_cal_id IS NULL THEN
            SELECT id INTO v_cal_id
              FROM public.calendars
             WHERE mailbox_id = v_cal_mb_id AND is_default = TRUE
             LIMIT 1;
            IF v_cal_id IS NULL THEN
              RAISE EXCEPTION 'no default calendar' USING ERRCODE = 'BZ332';
            END IF;
          END IF;

          v_clean := (v_payload - 'action' - 'mailboxId' - 'eventId')
                     || jsonb_build_object('calendarId', v_cal_id::text);
          v_res := public.jmap_calendar_event_set_create(
            v_cal_mb_id,
            p_user_id,
            v_org_email,
            jsonb_build_object('ev', v_clean)
          );
          v_created_id := NULLIF(v_res->'created'->>'ev', '')::BIGINT;
          IF v_created_id IS NULL THEN
            RAISE EXCEPTION 'calendar event creation failed: %', COALESCE((v_res->'notCreated'->'ev')::text, '{}')
              USING ERRCODE = 'BZ331';
          END IF;

          IF EXISTS (
            SELECT 1 FROM public.event_attendees ea
             WHERE ea.event_id = v_created_id
               AND lower(btrim(ea.email)) <> lower(btrim(v_org_email))
          ) THEN
            UPDATE public.calendar_events
               SET is_meeting = TRUE,
                   organizer_email = COALESCE(NULLIF(organizer_email, ''), v_org_email),
                   organizer_name = COALESCE(NULLIF(organizer_name, ''), v_org_name)
             WHERE id = v_created_id AND calendar_id = v_cal_id;

            SELECT p INTO v_imip_payload
              FROM public.calendar_finalize_create_invites(
                v_cal_mb_id, ARRAY[v_created_id], v_org_email, v_org_name
              ) AS p
             LIMIT 1;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_create',
              'event_id', v_created_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'create',
            'eventId', v_created_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'update' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          v_clean := (v_payload - 'action' - 'mailboxId' - 'eventId' - 'calendarId' - 'attendees' - 'delegatedFrom');
          v_res := public.jmap_calendar_event_set_update(
            v_cal_mb_id,
            jsonb_build_object(v_ev_id::text, v_clean)
          );
          IF (v_res->'notUpdated'->(v_ev_id::text)) IS NOT NULL THEN
            RAISE EXCEPTION 'calendar event update failed' USING ERRCODE = 'BZ331';
          END IF;

          IF v_payload ? 'attendees' AND jsonb_typeof(v_payload->'attendees') = 'array' THEN
            DELETE FROM public.event_attendees WHERE event_id = v_ev_id;
            FOR v_att IN SELECT * FROM jsonb_array_elements(v_payload->'attendees') LOOP
              INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
              VALUES (
                v_ev_id,
                v_att->>'email',
                v_att->>'name',
                COALESCE(v_att->>'role', 'required'),
                'needs-action',
                TRUE
              );
            END LOOP;
          END IF;

          SELECT EXISTS (
            SELECT 1 FROM public.event_attendees ea
             WHERE ea.event_id = v_ev_id
               AND lower(btrim(ea.email)) <> lower(btrim(COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email)))
          ) INTO v_has_non_org_att;

          IF v_has_non_org_att THEN
            UPDATE public.calendar_events
               SET is_meeting = TRUE,
                   organizer_email = COALESCE(NULLIF(organizer_email, ''), v_org_email),
                   organizer_name = COALESCE(NULLIF(organizer_name, ''), v_org_name)
             WHERE id = v_ev_id AND calendar_id = v_cal_id;

            v_invite_row := public.jmap_calendar_event_send_update(v_cal_mb_id, v_ev_id);
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'REQUEST');
            END IF;
          END IF;

          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_update',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );

          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'update',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'cancel' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          IF v_ev_row.is_meeting THEN
            v_invite_row := public.calendar_send_invite(
              v_ev_id,
              COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
              v_cal_mb_id
            );
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'CANCEL', 'status', 'cancelled');
            END IF;
          END IF;
          v_res := public.calendar_process_itip_cancel(
            v_ev_row.uid,
            v_cal_mb_id,
            COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
            NULL
          );
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_cancel',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'cancel',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'cancelled', TRUE,
            'imipPayload', v_imip_payload
          ));

        ELSIF v_cal_action = 'delete' THEN
          IF v_ev_id IS NULL THEN
            RAISE EXCEPTION 'eventId is required' USING ERRCODE = 'BZ331';
          END IF;
          IF v_ev_row.is_meeting THEN
            v_invite_row := public.calendar_send_invite(
              v_ev_id,
              COALESCE(NULLIF(v_ev_row.organizer_email, ''), v_org_email),
              v_cal_mb_id
            );
            IF v_invite_row ? 'uid' THEN
              v_imip_payload := v_invite_row || jsonb_build_object('method', 'CANCEL', 'status', 'cancelled');
            END IF;
          END IF;
          v_res := public.jmap_calendar_event_set_destroy(v_cal_mb_id, ARRAY[v_ev_id]);
          IF jsonb_array_length(COALESCE(v_res->'destroyed', '[]'::jsonb)) = 0 THEN
            RAISE EXCEPTION 'calendar event delete failed' USING ERRCODE = 'BZ332';
          END IF;
          INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
          VALUES (
            v_cal_audit_mb_id, p_user_id, 'calendar_event_act', NULL,
            jsonb_strip_nulls(jsonb_build_object(
              'operation', 'agent_calendar_delete',
              'event_id', v_ev_id::TEXT,
              'calendar_id', v_cal_id::TEXT,
              'calendar_mailbox_id', CASE WHEN v_cal_audit_mb_id <> v_cal_mb_id THEN v_cal_mb_id ELSE NULL END,
              'agent_grant_id', v_grant_txt,
              'confirmation_id', v_act.id::TEXT
            ))
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'action', 'delete',
            'eventId', v_ev_id::TEXT,
            'calendarId', v_cal_id::TEXT,
            'state', COALESCE(v_res->>'newState', ''),
            'imipPayload', v_imip_payload
          ));
        END IF;
      END;

    ELSIF v_act.tool_name = 'drive_share' THEN
      DECLARE
        v_space_id       BIGINT := NULLIF(btrim(COALESCE(v_payload->>'spaceId', '')), '')::BIGINT;
        v_folder_node_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'folderNodeId', '')), '')::BIGINT;
        v_grantee_id     BIGINT := NULLIF(btrim(COALESCE(v_payload->>'granteeUserId', '')), '')::BIGINT;
        v_role           TEXT := lower(btrim(COALESCE(v_payload->>'role', '')));
        v_space          public.drive_spaces%ROWTYPE;
        v_folder_space   BIGINT;
        v_folder_kind    TEXT;
        v_precheck       JSONB;
        v_res            JSONB;
      BEGIN
        IF v_space_id IS NULL OR v_grantee_id IS NULL OR v_role = '' THEN
          RAISE EXCEPTION 'invalid drive_share payload' USING ERRCODE = 'BZ331';
        END IF;

        PERFORM public.drive_tree_lock(v_space_id);
        SELECT * INTO v_space FROM public.drive_spaces WHERE id = v_space_id FOR SHARE;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive space not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_space.classification <> 'regular'
           OR v_space.chat_channel_id IS NOT NULL
           OR v_space.meeting_id IS NOT NULL THEN
          RAISE EXCEPTION 'drive space is excluded from agent access'
            USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
        END IF;

        v_precheck := public.agent_drive_share_precheck(
          p_user_id, v_space_id, v_folder_node_id, NULL, v_grantee_id, v_role
        );
        IF COALESCE(v_precheck->>'status', '') <> 'ok' THEN
          IF v_precheck->>'status' = 'not_found' THEN
            RAISE EXCEPTION 'drive share target not found'
              USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
          ELSIF v_precheck->>'status' = 'excluded' THEN
            RAISE EXCEPTION 'drive space is excluded from agent access'
              USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
          ELSIF v_precheck->>'status' = 'forbidden' THEN
            RAISE EXCEPTION 'drive share forbidden: %', COALESCE(v_precheck->>'reason', 'forbidden')
              USING ERRCODE = 'BZ215', HINT = '{"type":"forbidden"}';
          ELSE
            RAISE EXCEPTION 'invalid drive_share arguments: %', COALESCE(v_precheck->>'detail', 'invalid')
              USING ERRCODE = 'BZ331', HINT = '{"type":"invalid"}';
          END IF;
        END IF;

        IF v_folder_node_id IS NOT NULL THEN
          SELECT space_id, kind INTO v_folder_space, v_folder_kind
            FROM public.drive_nodes
           WHERE id = v_folder_node_id AND deleted_at IS NULL AND purged_at IS NULL
           FOR SHARE;
          IF NOT FOUND OR v_folder_space <> v_space_id OR v_folder_kind <> 'folder' THEN
            RAISE EXCEPTION 'target folder not found' USING ERRCODE = 'BZ332';
          END IF;
          IF NOT public.drive_subtree_admin(p_user_id, v_folder_node_id) THEN
            RAISE EXCEPTION 'folder-admin rights required' USING ERRCODE = 'BZ140';
          END IF;
          v_res := public.drive_folder_member_grant(
            p_user_id, v_space_id, v_folder_node_id, v_grantee_id, v_role
          );
        ELSE
          IF NOT public.drive_runtime_has_space_root_capability(p_user_id, v_space_id, 'manage_acl') THEN
            RAISE EXCEPTION 'manager role required' USING ERRCODE = 'BZ140';
          END IF;
          v_res := public.drive_member_grant(
            p_user_id, v_space_id, v_grantee_id, v_role
          );
        END IF;

        IF v_res->>'status' = 'pending' THEN
          v_final_status := 'awaiting_org_approval';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'heldForApproval', TRUE,
            'approvalRequestId', v_res->'requestId',
            'spaceId', v_space_id,
            'folderNodeId', CASE WHEN v_folder_node_id IS NULL THEN NULL ELSE v_folder_node_id::TEXT END,
            'granteeUserId', v_grantee_id,
            'role', v_role
          ));
        ELSE
          v_final_status := 'executed';
          v_result_summary := jsonb_strip_nulls(jsonb_build_object(
            'status', COALESCE(v_res->>'status', 'granted'),
            'spaceId', v_space_id,
            'folderNodeId', CASE WHEN v_folder_node_id IS NULL THEN NULL ELSE v_folder_node_id::TEXT END,
            'granteeUserId', v_grantee_id,
            'role', v_role
          ));
        END IF;
      END;

    ELSIF v_act.tool_name = 'drive_delete' THEN
      DECLARE
        v_node_id           BIGINT := NULLIF(btrim(COALESCE(v_payload->>'nodeId', '')), '')::BIGINT;
        v_expected_space_id BIGINT := NULLIF(btrim(COALESCE(v_payload->>'spaceId', '')), '')::BIGINT;
        v_locked_space_id   BIGINT;
        v_permanent         BOOLEAN := COALESCE((v_payload->>'permanent')::BOOLEAN, FALSE);
        v_node              public.drive_nodes%ROWTYPE;
        v_space             public.drive_spaces%ROWTYPE;
      BEGIN
        IF v_node_id IS NULL THEN
          RAISE EXCEPTION 'nodeId is required' USING ERRCODE = 'BZ331';
        END IF;

        SELECT n.space_id INTO v_locked_space_id FROM public.drive_nodes n
         WHERE n.id = v_node_id AND n.purged_at IS NULL
           AND public.drive_user_has_space_access(p_user_id,n.space_id);
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive node not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        PERFORM public.drive_tree_lock(v_locked_space_id);
        SELECT * INTO v_node
          FROM public.drive_nodes
         WHERE id = v_node_id AND space_id = v_locked_space_id
         FOR UPDATE;
        IF NOT FOUND OR v_node.purged_at IS NOT NULL THEN
          RAISE EXCEPTION 'drive node not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_expected_space_id IS NOT NULL AND v_node.space_id <> v_expected_space_id THEN
          RAISE EXCEPTION 'drive node moved after staging'
            USING ERRCODE = 'BZ331', HINT = '{"type":"node_moved_after_staging"}';
        END IF;

        SELECT * INTO v_space FROM public.drive_spaces WHERE id = v_node.space_id FOR SHARE;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'drive space not found'
            USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
        END IF;
        IF v_space.classification <> 'regular'
           OR v_space.chat_channel_id IS NOT NULL
           OR v_space.meeting_id IS NOT NULL THEN
          RAISE EXCEPTION 'drive space is excluded from agent access'
            USING ERRCODE = 'BZ330', HINT = '{"type":"excluded_space"}';
        END IF;

        IF NOT public.drive_runtime_has_node_capability(p_user_id, v_node_id, 'delete') THEN
          RAISE EXCEPTION 'delete capability required' USING ERRCODE = 'BZ140';
        END IF;

        IF v_permanent THEN
          IF v_node.deleted_at IS NULL THEN
            RAISE EXCEPTION 'node must be trashed first' USING ERRCODE = 'BZ141';
          END IF;
          IF NOT public.drive_runtime_has_node_capability(p_user_id, v_node_id, 'manage_acl') THEN
            RAISE EXCEPTION 'manage_acl capability required' USING ERRCODE = 'BZ140';
          END IF;
          PERFORM public.drive_node_destroy(p_user_id, v_node_id);
        ELSE
          IF v_node.deleted_at IS NOT NULL THEN
            RAISE EXCEPTION 'node already deleted' USING ERRCODE = 'BZ332';
          END IF;
          PERFORM public.drive_node_trash(p_user_id, v_node_id);
        END IF;

        v_final_status := 'executed';
        v_result_summary := jsonb_build_object(
          'nodeId', v_node_id::TEXT,
          'spaceId', v_node.space_id,
          'permanent', v_permanent,
          'action', CASE WHEN v_permanent THEN 'destroyed' ELSE 'trashed' END
        );
      END;

    ELSIF v_act.tool_name = 'chat_post_message' THEN
      DECLARE
        v_chat_action   TEXT := lower(btrim(COALESCE(v_payload->>'action', 'post')));
        v_channel_id    BIGINT := NULLIF(btrim(COALESCE(v_payload->>'channelId', '')), '')::BIGINT;
        v_message_id    BIGINT := NULLIF(btrim(COALESCE(v_payload->>'messageId', '')), '')::BIGINT;
        v_parent_id     BIGINT := NULLIF(btrim(COALESCE(v_payload->>'parentMessageId', '')), '')::BIGINT;
        v_body          TEXT := v_payload->>'body';
        v_compliance_on BOOLEAN := COALESCE(
          (SELECT enabled FROM public.feature_toggles WHERE key = 'feature.chat_compliance'),
          FALSE
        );
        v_send_res      JSONB;
        v_new_msg_id    BIGINT;
        v_new_seq       BIGINT;
        v_msg_channel   BIGINT;
      BEGIN
        IF v_chat_action = 'post' THEN
          IF v_channel_id IS NULL THEN
            RAISE EXCEPTION 'channelId is required' USING ERRCODE = 'BZ331';
          END IF;
          v_send_res := public.chat_message_send(
            p_user_id, v_channel_id, v_body, v_parent_id
          );
          v_new_msg_id := (v_send_res->>'messageId')::BIGINT;
          v_new_seq := (v_send_res->>'seq')::BIGINT;
          PERFORM public.chat_access_audit(
            p_user_id, v_channel_id, 'message.send', 'message', v_new_msg_id,
            NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
            p_ip, NULL
          );
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'post',
            'channelId', v_channel_id::TEXT,
            'messageId', v_new_msg_id::TEXT,
            'seq', v_new_seq
          );
        ELSIF v_chat_action = 'edit' THEN
          IF v_message_id IS NULL THEN
            RAISE EXCEPTION 'messageId is required' USING ERRCODE = 'BZ331';
          END IF;
          SELECT channel_id INTO v_msg_channel
            FROM public.chat_messages
           WHERE id = v_message_id;
          IF v_msg_channel IS NULL OR (v_channel_id IS NOT NULL AND v_msg_channel <> v_channel_id) THEN
            RAISE EXCEPTION 'chat message not found or channel mismatch' USING ERRCODE = 'BZ167';
          END IF;
          v_new_seq := public.chat_message_edit(p_user_id, v_message_id, v_body);
          IF NOT v_compliance_on THEN
            PERFORM public.chat_access_audit(
              p_user_id, v_msg_channel, 'message.edit', 'message', v_message_id,
              NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
              p_ip, NULL
            );
          END IF;
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'edit',
            'channelId', v_msg_channel::TEXT,
            'messageId', v_message_id::TEXT,
            'seq', v_new_seq
          );
        ELSIF v_chat_action = 'delete' THEN
          IF v_message_id IS NULL THEN
            RAISE EXCEPTION 'messageId is required' USING ERRCODE = 'BZ331';
          END IF;
          SELECT channel_id INTO v_msg_channel
            FROM public.chat_messages
           WHERE id = v_message_id;
          IF v_msg_channel IS NULL OR (v_channel_id IS NOT NULL AND v_msg_channel <> v_channel_id) THEN
            RAISE EXCEPTION 'chat message not found or channel mismatch' USING ERRCODE = 'BZ167';
          END IF;
          v_new_seq := public.chat_message_delete(p_user_id, v_message_id);
          IF NOT v_compliance_on THEN
            PERFORM public.chat_access_audit(
              p_user_id, v_msg_channel, 'message.delete', 'message', v_message_id,
              NULL, jsonb_build_object('seq', v_new_seq, 'confirmation_id', v_act.id::TEXT),
              p_ip, NULL
            );
          END IF;
          v_final_status := 'executed';
          v_result_summary := jsonb_build_object(
            'action', 'delete',
            'channelId', v_msg_channel::TEXT,
            'messageId', v_message_id::TEXT,
            'seq', v_new_seq
          );
        ELSE
          RAISE EXCEPTION 'invalid chat_post_message action: %', v_chat_action
            USING ERRCODE = 'BZ331';
        END IF;
      END;

    ELSE
      RAISE EXCEPTION 'unsupported pending action tool: %', v_act.tool_name
        USING ERRCODE = 'BZ331';
    END IF;

  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS
      v_err_state = RETURNED_SQLSTATE,
      v_err_msg = MESSAGE_TEXT,
      v_err_hint = PG_EXCEPTION_HINT;
    v_final_status := 'failed';
    v_error_detail := left(
      COALESCE(NULLIF(v_err_state, ''), 'ERR') || ': ' || COALESCE(NULLIF(v_err_msg, ''), 'execution failed'),
      1024
    );
    v_result_summary := jsonb_strip_nulls(jsonb_build_object(
      'sqlstate', NULLIF(v_err_state, ''),
      'hint', NULLIF(v_err_hint, '')
    ));
  END;

  UPDATE public.agent_pending_actions
     SET status = v_final_status,
         result_summary = v_result_summary,
         error_detail = v_error_detail
   WHERE id = v_act.id
     AND user_id = p_user_id
     AND status = 'executing'
   RETURNING * INTO STRICT v_act;

  -- The winning claim holds the action lock through COMMIT. Keep this
  -- outside the domain savepoint so a missing receipt aborts the effect.
  -- Match the Rust confirm-approve envelope using PostgreSQL's canonical UUID.
  IF v_final_status IN ('executed', 'awaiting_org_approval') THEN
    INSERT INTO public.rust_operation_receipts (operation_id, family, command)
    VALUES (
      left(encode(sha256(convert_to('agent-op:confirm-approve:' || v_act.id::text, 'UTF8')), 'hex'), 32)::uuid,
      'agent', 'pending_action.execute'
    )
    RETURNING operation_id INTO STRICT v_operation_id;
  END IF;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, confirmation_id, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_act.agent_grant_id,
    v_act.client_id,
    'http',
    'action.approve.' || v_act.tool_name,
    'agent_pending_action',
    ARRAY[v_act.id::TEXT],
    CASE
      WHEN v_final_status = 'executed' THEN 'ok'
      WHEN v_final_status = 'awaiting_org_approval' THEN 'confirmation_required'
      ELSE 'error'
    END,
    v_act.id,
    jsonb_strip_nulls(jsonb_build_object(
      'final_status', v_final_status,
      'mailbox_id', v_act.target_mailbox_id,
      'error_detail', v_error_detail
    )),
    p_ip
  );

  PERFORM public.app_notify(
    'agent_pending',
    jsonb_build_object(
      'event', v_final_status,
      'user_id', p_user_id,
      'action_id', v_act.id::TEXT
    )::text
  );
  IF v_primary_mb IS NOT NULL THEN
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_primary_mb || ':0:AgentPending');
  END IF;

  RETURN jsonb_strip_nulls(jsonb_build_object(
    'status', v_final_status,
    'actionId', v_act.id::TEXT,
    'actionStatus', v_final_status,
    'decidedAt', to_char(v_act.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'resultSummary', v_result_summary,
    'errorDetail', v_error_detail
  ));
END;
$$;

REVOKE ALL ON FUNCTION public.agent_pending_action_claim_and_execute(bigint,uuid,inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.agent_pending_action_claim_and_execute(bigint,uuid,inet) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/jmap_calendar.sql (jmap_calendar_event_set_create_with_replace)
-- jmap_calendar_event_set_create_with_replace: shared invoker core for event
-- creation with an optional server-generated replacement plan (no defaults).
-- When p_replace_map is NULL or '{}', ordinary create and worker callers retain
-- their existing behavior. When populated, actor/mailbox GUCs, personal mailbox
-- ownership, map structure, and target calendar ownership are validated before
-- entering the per-item subtransaction loop, and each matched UID group is
-- deleted inside the same item savepoint as its replacement INSERT.
CREATE OR REPLACE FUNCTION jmap_calendar_event_set_create_with_replace(
  p_mailbox_id  BIGINT,
  p_actor_id    BIGINT,
  p_actor_email TEXT,
  p_creates     JSONB,
  p_replace_map JSONB
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
  v_key             TEXT;
  v_obj             JSONB;
  v_calendar_id     BIGINT;
  v_event_id        BIGINT;
  v_uid             TEXT;
  v_created         JSONB := '{}'::JSONB;
  v_notCreated      JSONB := '{}'::JSONB;
  v_old_state       BIGINT;
  v_new_state       BIGINT;
  v_attendee        JSONB;
  v_delegated_from  TEXT;
  v_delegator_mbox  BIGINT;
  v_delegator_user  BIGINT;
  v_delegator_name  TEXT;
  v_rrule_err       TEXT;
  v_has_replace_map BOOLEAN := FALSE;
  v_replace_cal_id  BIGINT;
  v_replace_by_uid  JSONB := '{}'::JSONB;
  v_consumed_uids   JSONB := '{}'::JSONB;
  v_guc_actor_txt   TEXT;
  v_guc_mailbox_txt TEXT;
  v_map_uid         TEXT;
  v_map_ids         JSONB;
  v_orig_ids        BIGINT[];
  v_in_delete_phase BOOLEAN;
  v_did_replace     BOOLEAN;
BEGIN
  IF p_replace_map IS NOT NULL AND p_replace_map <> '{}'::JSONB THEN
    IF jsonb_typeof(p_replace_map) <> 'object' THEN
      RAISE EXCEPTION 'Invalid replacement plan'
        USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
    END IF;

    v_guc_actor_txt := NULLIF(current_setting('app.current_user_id', TRUE), '');
    v_guc_mailbox_txt := NULLIF(current_setting('app.current_mailbox_id', TRUE), '');
    IF v_guc_actor_txt IS NULL
       OR v_guc_mailbox_txt IS NULL
       OR v_guc_actor_txt !~ '^[0-9]{1,18}$'
       OR v_guc_mailbox_txt !~ '^[0-9]{1,18}$'
       OR p_actor_id IS DISTINCT FROM v_guc_actor_txt::BIGINT
       OR p_mailbox_id IS DISTINCT FROM v_guc_mailbox_txt::BIGINT THEN
      RAISE EXCEPTION 'Replacement requires matching authenticated actor and mailbox scope'
        USING ERRCODE = 'BZ113', HINT = '{"type":"forbidden"}';
    END IF;

    PERFORM 1 FROM mailboxes
    WHERE id = p_mailbox_id
      AND user_id = p_actor_id
      AND type = 'personal';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Replacement requires verified personal mailbox ownership'
        USING ERRCODE = 'BZ113', HINT = '{"type":"forbidden"}';
    END IF;

    IF (SELECT count(*) FROM jsonb_object_keys(p_replace_map)) <> 2
       OR NOT (p_replace_map ? 'calendarId')
       OR NOT (p_replace_map ? 'byUid')
       OR jsonb_typeof(p_replace_map->'calendarId') NOT IN ('number', 'string')
       OR (p_replace_map->>'calendarId') !~ '^[0-9]{1,18}$'
       OR (p_replace_map->>'calendarId')::BIGINT <= 0
       OR jsonb_typeof(p_replace_map->'byUid') <> 'object' THEN
      RAISE EXCEPTION 'Invalid replacement plan structure'
        USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
    END IF;

    v_replace_cal_id := (p_replace_map->>'calendarId')::BIGINT;
    v_replace_by_uid := p_replace_map->'byUid';

    PERFORM 1 FROM calendars
    WHERE id = v_replace_cal_id
      AND mailbox_id = p_mailbox_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar not found or not owned'
        USING ERRCODE = 'BZ113',
              HINT = jsonb_build_object('type', 'notFound', 'calendar_id', v_replace_cal_id)::TEXT;
    END IF;

    FOR v_map_uid, v_map_ids IN SELECT * FROM jsonb_each(v_replace_by_uid)
    LOOP
      IF v_map_uid = ''
         OR jsonb_typeof(v_map_ids) <> 'array'
         OR jsonb_array_length(v_map_ids) = 0
         OR EXISTS (
           SELECT 1 FROM jsonb_array_elements(v_map_ids) AS e(val)
           WHERE jsonb_typeof(e.val) NOT IN ('number', 'string')
              OR (e.val #>> '{}') !~ '^[0-9]{1,18}$'
              OR (e.val #>> '{}')::BIGINT <= 0
         ) THEN
        RAISE EXCEPTION 'Invalid replacement ID group'
          USING ERRCODE = 'BZ113', HINT = '{"type":"invalidArguments"}';
      END IF;
    END LOOP;

    v_has_replace_map := TRUE;
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  PERFORM 1 FROM calendars
  WHERE mailbox_id = p_mailbox_id
    AND (
      (v_has_replace_map AND id = v_replace_cal_id)
      OR id IN (
        SELECT CASE WHEN (e.obj->>'calendarId') ~ '^[0-9]{1,18}$'
          THEN (e.obj->>'calendarId')::BIGINT END
        FROM jsonb_each(COALESCE(p_creates, '{}'::JSONB)) e(k, obj)
      )
      OR (
        is_default = TRUE
        AND EXISTS (
          SELECT 1 FROM jsonb_each(COALESCE(p_creates, '{}'::JSONB)) e(k, obj)
          WHERE NULLIF(e.obj->>'calendarId', '') IS NULL
        )
      )
    )
  ORDER BY id FOR NO KEY UPDATE;
  v_old_state := entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    v_in_delete_phase := FALSE;
    v_did_replace := FALSE;
    BEGIN
      v_calendar_id := COALESCE((v_obj->>'calendarId')::BIGINT,
        (SELECT id FROM calendars WHERE mailbox_id = p_mailbox_id AND is_default = TRUE LIMIT 1));

      IF v_calendar_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'No default calendar'));
        CONTINUE;
      END IF;

      -- Verify calendar belongs to this account and lock before inserting event
      PERFORM 1 FROM calendars WHERE id = v_calendar_id AND mailbox_id = p_mailbox_id FOR NO KEY UPDATE;
      IF NOT FOUND THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Calendar not found'));
        CONTINUE;
      END IF;

      -- Check calendar delegation when delegatedFrom is set
      v_delegated_from := v_obj->>'delegatedFrom';
      IF v_delegated_from IS NOT NULL AND v_delegated_from != '' THEN
        -- Resolve the delegator by ANY of their addresses (primary ∪ alias ∪ UPN)
        -- through the one address-aware seam (ADR-004) — a delegator addressed by
        -- an alias or UPN previously failed as "Delegator not found". The resolved
        -- person also supplies organizer_name below (no second email-only lookup).
        SELECT ri.primary_mailbox, ri.user_id INTO v_delegator_mbox, v_delegator_user
        FROM resolve_identity(v_delegated_from) ri;

        IF v_delegator_mbox IS NULL THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'invalidArguments', 'description', 'Delegator not found'));
          CONTINUE;
        END IF;

        SELECT display_name INTO v_delegator_name FROM users WHERE id = v_delegator_user;

        -- Acting as the organizer requires an explicit Send As grant.
        IF NOT EXISTS (
          SELECT 1 FROM mailbox_delegates
          WHERE mailbox_id = v_delegator_mbox
            AND user_id = p_actor_id
            AND permission = 'send_as'
        ) THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'forbidden', 'description', 'Not authorized to send on behalf of ' || v_delegated_from));
          CONTINUE;
        END IF;
      END IF;

      -- Reject unsupported RRULE frequencies / sub-day / Easter parts at create time.
      v_rrule_err := validate_rrule(v_obj->>'recurrenceRule');
      IF v_rrule_err IS NOT NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err));
        CONTINUE;
      END IF;

      IF NOT public.calendar_valid_timezone(v_obj->>'timeZone') THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone'));
        CONTINUE;
      END IF;

      v_uid := COALESCE(v_obj->>'uid', gen_random_uuid()::TEXT);

      IF v_has_replace_map
         AND v_calendar_id = v_replace_cal_id
         AND (v_replace_by_uid ? v_uid)
         AND NOT (v_consumed_uids ? v_uid) THEN
        v_orig_ids := ARRAY(
          SELECT (e.val #>> '{}')::BIGINT
          FROM jsonb_array_elements(v_replace_by_uid->v_uid) AS e(val)
        );
        v_in_delete_phase := TRUE;
        DELETE FROM calendar_events ce
        USING calendars c
        WHERE ce.calendar_id = c.id
          AND c.id = v_replace_cal_id
          AND c.mailbox_id = p_mailbox_id
          AND ce.uid = v_uid
          AND ce.id = ANY(v_orig_ids);
        v_in_delete_phase := FALSE;
        v_did_replace := TRUE;
      END IF;

      INSERT INTO calendar_events (
        calendar_id, uid, title, description, location, color,
        start_at, end_at, all_day, timezone, status, transp, classification,
        valarm, rrule, organizer_email, organizer_name, sequence, etag, jmap_state
      ) VALUES (
        v_calendar_id,
        v_uid,
        COALESCE(v_obj->>'title', 'Untitled'),
        v_obj->>'description',
        v_obj->>'location',
        v_obj->>'color',
        COALESCE((v_obj->>'start')::TIMESTAMPTZ, now()),
        COALESCE((v_obj->>'end')::TIMESTAMPTZ, now() + interval '1 hour'),
        COALESCE((v_obj->>'isAllDay')::BOOL, FALSE),
        COALESCE(NULLIF(v_obj->>'timeZone', ''), 'UTC'),
        COALESCE(v_obj->>'status', 'confirmed'),
        -- freeBusyStatus: 'free' → TRANSPARENT; anything else (incl. absent) → OPAQUE/busy.
        CASE WHEN v_obj->>'freeBusyStatus' = 'free' THEN 'TRANSPARENT' ELSE 'OPAQUE' END,
        -- privacy (RFC 8984) → iCal CLASS: private→PRIVATE, secret→CONFIDENTIAL, else PUBLIC.
        CASE v_obj->>'privacy' WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END,
        -- valarm (RFC 8984 alerts): the client sends an array of {trigger:<ISO>, action}
        -- with ABSOLUTE trigger instants; scan_due_reminders() enqueues each element whose
        -- trigger has passed. Stored verbatim as jsonb (NULL when absent).
        v_obj->'valarm',
        v_obj->>'recurrenceRule',
        CASE WHEN v_delegated_from IS NOT NULL AND v_delegated_from != '' THEN v_delegated_from
             ELSE NULLIF(v_obj->'organizer'->>'email', '') END,
        -- organizer_name from the address-aware-resolved delegator (set above),
        -- not a second users.email-only lookup that would miss an alias/UPN.
        CASE WHEN v_delegated_from IS NOT NULL AND v_delegated_from != '' THEN v_delegator_name
             ELSE NULLIF(v_obj->'organizer'->>'name', '') END,
        COALESCE((v_obj->>'sequence')::INT, 0),
        generate_etag(),
        -- Per-row jmap_state must be monotonic within the mailbox: a literal 1 does
        -- not advance MAX(calendar_events.jmap_state) once the mailbox holds events
        -- past state 1 (event_query/itip read that MAX), so a state-polling reader
        -- would miss the create. Stamp MAX+1 (mirrors the jmap_task create fix).
        (SELECT COALESCE(MAX(ce2.jmap_state), 0) + 1
           FROM calendar_events ce2
           JOIN calendars c2 ON c2.id = ce2.calendar_id
          WHERE c2.mailbox_id = p_mailbox_id)
      )
      RETURNING id INTO v_event_id;

      -- Insert attendees if provided
      IF jsonb_typeof(v_obj->'attendees') = 'array' THEN
        FOR v_attendee IN SELECT * FROM jsonb_array_elements(v_obj->'attendees')
        LOOP
          INSERT INTO event_attendees (event_id, email, name, role, status, rsvp)
          VALUES (
            v_event_id,
            v_attendee->>'email',
            v_attendee->>'name',
            COALESCE(v_attendee->>'role', 'required'),
            COALESCE(v_attendee->>'participationStatus', 'needs-action'),
            COALESCE((v_attendee->>'expectReply')::BOOL, TRUE)
          );
        END LOOP;
      END IF;

      -- Bump calendars.jmap_state + push on 'calendar:{mailbox_id}' through the
      -- calendar seam (the JMAP path owns the calendar, so p_mailbox_id is the
      -- owner mailbox here).
      PERFORM notify_calendar_state(p_mailbox_id, v_event_id, v_calendar_id, 'event_created');

      IF v_did_replace THEN
        v_consumed_uids := v_consumed_uids || jsonb_build_object(v_uid, TRUE);
      END IF;

      v_created := v_created || jsonb_build_object(v_key, v_event_id::TEXT);
    EXCEPTION
      WHEN deadlock_detected OR query_canceled OR transaction_rollback THEN
        RAISE;
      WHEN OTHERS THEN
        IF v_in_delete_phase THEN
          RAISE;
        END IF;
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'creation failed'));
    END;
  END LOOP;

  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$;

REVOKE ALL ON FUNCTION public.jmap_calendar_event_set_create_with_replace(bigint, bigint, text, jsonb, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_calendar_event_set_create_with_replace(bigint, bigint, text, jsonb, jsonb) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/calendar_enqueue_imip.sql
-- JMAP only. The request actor is bound again in the detached transaction.
-- Lock the live grant until the queue insert commits. A booking page never
-- calls this function and retains its own message and queue identity.
CREATE OR REPLACE FUNCTION public.calendar_enqueue_imip(
  p_actor_user_id bigint, p_uid text, p_from text, p_recipients text[],
  p_raw_ref text, p_context jsonb
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public SET timezone = 'UTC' AS $$
DECLARE
  v_calendar_id bigint := (p_context->>'calendarId')::bigint;
  v_event_id bigint := (p_context->>'eventId')::bigint;
  v_method text := p_context->>'method';
  v_sequence integer := coalesce((p_context->>'sequence')::integer, 0);
  v_recurrence timestamptz := (p_context->>'recurrenceId')::timestamptz;
  v_dedup_key text;
  v_actor_mbox bigint;
BEGIN
  IF p_actor_user_id IS NULL OR p_actor_user_id IS DISTINCT FROM
       nullif(current_setting('app.current_user_id', true), '')::bigint
     OR v_method IS NULL OR v_method NOT IN ('REQUEST','CANCEL','COUNTER')
     OR coalesce(cardinality(p_recipients), 0) = 0
     OR p_raw_ref IS NULL OR p_raw_ref !~ '^imip/[0-9a-f]{64}[.]eml$' THEN
    RAISE EXCEPTION 'Invalid invitation scope' USING ERRCODE = '42501';
  END IF;
  SELECT m.id INTO v_actor_mbox FROM public.mailboxes m
   WHERE m.user_id = p_actor_user_id AND m.is_primary AND m.enabled FOR KEY SHARE;
  IF NOT FOUND OR NOT EXISTS (
    SELECT 1 FROM public.resolve_identity(p_from) ri WHERE ri.user_id = p_actor_user_id
       OR EXISTS (SELECT 1 FROM public.mailbox_delegates d
                   WHERE d.mailbox_id = ri.primary_mailbox AND d.user_id = p_actor_user_id
                     AND d.permission='send_as' FOR SHARE)
  ) THEN
    RAISE EXCEPTION 'Sender no longer authorized' USING ERRCODE = '42501';
  END IF;

  IF p_context->>'sentBy' IS NOT NULL THEN
    PERFORM 1 FROM public.calendar_acls a
      JOIN public.calendars c ON c.id = a.calendar_id
      JOIN public.calendar_events e ON e.calendar_id = c.id
      JOIN public.mailboxes m ON m.id = c.mailbox_id
     WHERE a.user_id = p_actor_user_id AND a.permission IN ('write','admin')
       AND c.id = v_calendar_id AND e.id = v_event_id AND e.uid = p_uid
       AND e.classification = 'PUBLIC'
       AND lower(p_context->>'sentBy') = lower(p_from)
       AND EXISTS (SELECT 1 FROM public.resolve_identity(p_from) ri
                    WHERE ri.user_id = p_actor_user_id AND ri.primary_mailbox = v_actor_mbox)
       AND lower(coalesce(e.organizer_email, m.email)) = lower(p_context->>'organizerEmail')
       AND EXISTS (SELECT 1 FROM public.resolve_identity(p_context->>'organizerEmail') ri
                    WHERE ri.primary_mailbox = m.id)
       AND ((v_method = 'REQUEST' AND e.sequence = v_sequence AND e.recurrence_override = v_recurrence)
         OR (v_method = 'CANCEL' AND e.recurrence_override IS NULL
             AND v_sequence = (
               SELECT max((log.details->>'sequence')::integer) FROM public.mailbox_audit_log log
                WHERE log.mailbox_id = m.id AND log.action = 'calendar_occurrence_cancelled'
                  AND log.details @> jsonb_build_object('calendarId', c.id, 'masterId', e.id,
                                                        'originalEpoch', extract(epoch FROM v_recurrence)))
             AND v_recurrence = ANY(e.exdate) AND NOT EXISTS (
               SELECT 1 FROM public.calendar_events o WHERE o.calendar_id = c.id
                 AND o.uid = e.uid AND o.recurrence_override = v_recurrence)))
       AND NOT EXISTS (
         SELECT 1 FROM unnest(p_recipients) r(email) WHERE NOT EXISTS (
           SELECT 1 FROM public.event_attendees ea WHERE ea.event_id = e.id
             AND lower(ea.email) = lower(r.email) AND ea.role <> 'resource'))
     FOR SHARE OF a, e;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar grant or occurrence changed' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- One revision per event, method and original instant. COUNTER proposals
  -- may change times without advancing the organizer's sequence.
  v_dedup_key := 'imip:' || encode(sha256(convert_to(jsonb_build_array(
    lower(p_from), p_uid, v_calendar_id, v_event_id, v_method, v_sequence,
    extract(epoch FROM v_recurrence), p_context->'proposal'
  )::text, 'UTF8')), 'hex');
  -- Bound the unindexed dedup_key probe by outbound_queue_mailbox_idx.
  -- Queue attribution comes from the authenticated actor, including SENT-BY.
  PERFORM pg_advisory_xact_lock(hashtextextended(v_dedup_key, 0));
  IF NOT EXISTS (SELECT 1 FROM public.outbound_queue
                  WHERE mailbox_id = v_actor_mbox AND dedup_key = v_dedup_key) THEN
    INSERT INTO public.outbound_queue(mailbox_id, message_id, from_addr, rcpt_addrs, raw_ref, status, dedup_key)
    VALUES (v_actor_mbox, p_uid, p_from, p_recipients, p_raw_ref, 'pending', v_dedup_key);
    RETURN true;
  END IF;
  RETURN false;
END;
$$;

ALTER FUNCTION public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb) TO setjoin_app, setjoin_worker;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

CREATE OR REPLACE TRIGGER mailboxes_delegated_sent_policy_guard
BEFORE INSERT OR UPDATE OF delegated_sent_policy,
  message_copy_for_sent_as_enabled, message_copy_for_send_on_behalf_enabled
ON public.mailboxes
FOR EACH ROW
EXECUTE FUNCTION public.mail_policy_write_guard();

DO $postcondition$
DECLARE
  v_fn record;
  v_table regclass;
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V025 leaked schema CREATE';
  END IF;
  IF (SELECT count(*) FROM pg_catalog.pg_attribute a
      JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
      WHERE a.attrelid='public.mailboxes'::regclass AND NOT a.attisdropped
        AND a.attname IN ('message_copy_for_sent_as_enabled','message_copy_for_send_on_behalf_enabled')
        AND a.atttypid='boolean'::regtype AND a.attnotnull
        AND pg_catalog.pg_get_expr(d.adbin,d.adrelid)='true') <> 2 THEN
    RAISE EXCEPTION 'V025 invalid delegated Sent defaults';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger t
    WHERE t.tgrelid='public.mailboxes'::regclass AND t.tgname='mailboxes_delegated_sent_policy_guard'
      AND t.tgfoid='public.mail_policy_write_guard()'::regprocedure AND t.tgenabled='O'
      AND (SELECT count(*) FROM pg_catalog.pg_attribute a
           WHERE a.attrelid=t.tgrelid AND a.attnum=ANY(t.tgattr) AND NOT a.attisdropped
             AND a.attname IN ('delegated_sent_policy','message_copy_for_sent_as_enabled',
                               'message_copy_for_send_on_behalf_enabled'))=3
  ) THEN
    RAISE EXCEPTION 'V025 requires the administrative Sent policy guard';
  END IF;
  FOREACH v_table IN ARRAY ARRAY['public.mailboxes'::regclass,'public.mailbox_delegates'::regclass] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_class c
      WHERE c.oid=v_table AND c.relrowsecurity AND c.relforcerowsecurity
        AND NOT pg_catalog.pg_has_role('setjoin_app',c.relowner,'MEMBER')
        AND NOT pg_catalog.has_table_privilege('public',c.oid,'SELECT,INSERT,UPDATE,DELETE')
    ) THEN
      RAISE EXCEPTION 'V025 requires isolated FORCE RLS on %', v_table;
    END IF;
  END LOOP;
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.mail_policy_write_guard()'::regprocedure, false, true, false, false, false),
    ('public.mail_sent_policy(public.mailboxes,text)'::regprocedure, true, false, false, false, false),
    ('public.mail_submit_identity(bigint,bigint,text,text,boolean)'::regprocedure, false, true, false, false, false),
    ('public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz)'::regprocedure, false, true, true, false, true),
    ('public.mail_sent_finalize(bigint,bigint,jsonb,timestamptz)'::regprocedure, false, true, false, false, true),
    ('public.send_read_receipt(bigint,bigint,text,boolean)'::regprocedure, true, false, false, true, false),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)'::regprocedure, true, false, false, true, true),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)'::regprocedure, false, true, false, false, true),
    ('public.mail_inline_submit(bigint,bigint,text,jsonb,jsonb)'::regprocedure, false, true, false, false, true),
    ('public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)'::regprocedure, false, true, false, true, true),
    ('public.jmap_mailbox_get(bigint,bigint[],text[])'::regprocedure, true, false, false, true, false),
    ('public.agent_pending_action_claim_and_execute(bigint,uuid,inet)'::regprocedure, true, false, false, true, true),
    ('public.jmap_calendar_event_set_create_with_replace(bigint,bigint,text,jsonb,jsonb)'::regprocedure, true, false, false, true, true),
    ('public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb)'::regprocedure, true, true, true, false, true)
  ) AS expected(fn,app_allowed,worker_owned,is_definer,temp_last,utc) LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p
      WHERE p.oid=v_fn.fn AND p.prosecdef=v_fn.is_definer
        AND p.proowner=CASE WHEN v_fn.worker_owned THEN 'setjoin_worker'::regrole ELSE current_user::regrole END
        AND cardinality(p.proconfig)=CASE WHEN v_fn.utc THEN 2 ELSE 1 END
        AND CASE WHEN v_fn.temp_last THEN 'search_path=pg_catalog, public, pg_temp'
                 ELSE 'search_path=pg_catalog, public' END = ANY(p.proconfig)
        AND (NOT v_fn.utc OR EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc'))
        AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE')=v_fn.app_allowed
        AND pg_catalog.has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
    ) THEN
      RAISE EXCEPTION 'V025 unexpected owner, settings or privileges for %', v_fn.fn;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (25);

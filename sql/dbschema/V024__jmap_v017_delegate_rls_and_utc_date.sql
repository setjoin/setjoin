-- #1527-B2. The migration runner owns the transaction.
DO $preflight$
BEGIN
  IF current_user <> session_user OR current_user IN ('setjoin_app','setjoin_worker')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V024 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
    RAISE EXCEPTION 'V024 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23] THEN
    RAISE EXCEPTION 'V024 requires the V023 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                    AND rolbypassrls AND NOT rolsuper)
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','USAGE')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_worker','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_owner','MEMBER')
     OR pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V024 requires isolated application and worker roles';
  END IF;
  -- The canonical V017 files restate these grants. Never expand a narrower ACL.
  IF NOT pg_catalog.has_function_privilege('setjoin_app','public.message_to_jmap_email(public.messages)','EXECUTE')
     OR NOT pg_catalog.has_function_privilege('setjoin_app','public.jmap_email_set_create(bigint,jsonb)','EXECUTE') THEN
    RAISE EXCEPTION 'V024 requires the V017 application grants';
  END IF;
END;
$preflight$;

SELECT pg_catalog.set_config('search_path', 'public', true);

-- V017's owner policy also admits owner reads. Only legacy mailbox-only
-- calls may translate a mailbox to a user. A delegated target is not the actor.
ALTER POLICY mailbox_delegates_read ON public.mailbox_delegates
USING (
  user_id = (SELECT NULLIF(current_setting('app.current_user_id',true),'')::bigint)
  OR (
    (SELECT NULLIF(current_setting('app.current_user_id',true),'')) IS NULL
    AND EXISTS (
      SELECT 1 FROM public.mailboxes mb
      WHERE mb.id = (SELECT NULLIF(current_setting('app.current_mailbox_id',true),'')::bigint)
        AND mb.user_id IS NOT NULL
        AND (mb.id = mailbox_delegates.mailbox_id OR mb.user_id = mailbox_delegates.user_id)
    )
  )
);

-- Keep V017's owner-only USING for deletion and bind the grantor on writes.
ALTER POLICY mailbox_delegates_owner_write ON public.mailbox_delegates
WITH CHECK (
  granted_by = (SELECT NULLIF(current_setting('app.current_user_id',true),'')::bigint)
  AND EXISTS (
    SELECT 1 FROM public.mailboxes mb
    WHERE mb.id = mailbox_delegates.mailbox_id AND mb.user_id = mailbox_delegates.granted_by
  )
);

-- The restrictive policy complements the mailbox check. A decrypt audit runs
-- in a separate transaction, so recheck the grant before releasing plaintext.
CREATE POLICY mailbox_audit_log_jmap_read ON public.mailbox_audit_log
AS RESTRICTIVE FOR INSERT TO setjoin_app
WITH CHECK (
  action NOT IN ('email_get','email_decrypt_read') OR (
    actor_user_id = (SELECT NULLIF(current_setting('app.current_user_id',true),'')::bigint)
    AND EXISTS (
      SELECT 1 FROM public.mailboxes mb
      JOIN public.users actor ON actor.id = mailbox_audit_log.actor_user_id AND actor.enabled
      WHERE mb.id = mailbox_audit_log.mailbox_id AND mb.enabled
        AND (mb.user_id = actor.id OR public.rls_mailbox_delegate_for_current_user(
          mb.id, ARRAY['read','send_as','send_on_behalf','full_access']))
    )
    AND (action <> 'email_decrypt_read' OR EXISTS (
      SELECT 1 FROM public.messages m
      WHERE m.mailbox_id = mailbox_audit_log.mailbox_id AND m.id = mailbox_audit_log.message_id
        AND NOT m.is_deleted AND m.crypto_type = 'smime-encrypted'
    ))
  )
);

-- The mailbox default and cron reset must use the same day as both send overloads.
ALTER TABLE public.mailboxes ALTER COLUMN sending_quota_reset_at
  SET DEFAULT ((CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date);
ALTER FUNCTION public.reset_sending_quotas() SET timezone = 'UTC';
ALTER FUNCTION public.reset_sending_quotas() SET search_path = pg_catalog, public, pg_temp;

-- Source: sql/reducers/send.sql (V024 quota settings)
-- V024: both send paths charge the same UTC quota day, including deferred dispatch.
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz) SET timezone = 'UTC';
ALTER FUNCTION public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb) SET timezone = 'UTC';

-- Source: sql/reducers/jmap_email_submission.sql (V024 submission settings)
-- V024: resolve the worker's unqualified names and scheduled timestamps consistently.
ALTER FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) SET search_path = pg_catalog, public, pg_temp;
ALTER FUNCTION public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb) SET timezone = 'UTC';

-- Source: sql/reducers/message_to_jmap_email.sql
-- message_to_jmap_email.sql
--
-- The single-source JMAP Email projection (RFC 8621 §4) for ONE messages row.
--
-- Two reducers build a FULL Email object for the same row and MUST stay identical:
--   * jmap_email_get            (Email/get)
--   * jmap_email_query_deleted  (Email/deletedQuery — embeds full Email objects
--                                inline in its `list`, so a trash-view client reads
--                                them without an Email/get round-trip)
-- They were two hand-maintained jsonb_build_object() blocks and HAD DRIFTED: the
-- deleted projection was missing pinnedAt, isExternal, senderDisplayName,
-- isNameSpoof, isFirstTime, flagDueAt, flagReminderAt (and, before it was folded
-- in here, the S/MIME verdict block was a copy-pasted "mirror"). Net effect: an
-- email showed spoof/attachment/flag/pin badges while live, then lost those keys
-- the moment it entered the trash listing. Single-sourcing makes the drift
-- un-expressible: both callers emit exactly these keys for a given row.
--
-- SCOPE: only fields that come PURELY from the messages row live here. Request- or
-- cross-table-dependent fields stay in the caller and are `||`-merged on top:
--   * mailboxIds   — computed from message_tags in get; hard-coded '{}' in deleted
--                    (a soft-deleted message is detached from its tags).
--   * inlineImages / attachments — per-request message_attachments scans, guarded
--                    by p_properties in jmap_email_get.
--
-- Pin timestamptz JSON output to UTC for both live and deleted Email projections.
CREATE OR REPLACE FUNCTION message_to_jmap_email(p_row messages)
RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public SET timezone = 'UTC' AS $$
BEGIN
  RETURN jsonb_build_object(
    'id', p_row.id::TEXT,
    'blobId', p_row.raw_ref,
    'threadId', p_row.thread_id,
    'keywords', jsonb_build_object(
      '$seen', p_row.is_read,
      '$flagged', p_row.is_flagged,
      '$answered', p_row.is_answered,
      '$draft', p_row.is_draft
    ),
    'size', p_row.size_bytes,
    'receivedAt', p_row.received_at,
    'sentAt', p_row.sent_at,
    'hasAttachment', p_row.has_attachments,
    'priority', p_row.priority,
    'sensitivity', p_row.sensitivity,
    'readReceiptRequested', p_row.read_receipt_requested,
    'deliveryReceiptRequested', p_row.delivery_receipt_requested,
    'voteOptions', p_row.vote_options,
    'scheduledAt', p_row.scheduled_at,
    'pinnedAt', p_row.pinned_at,
    'preview', left(p_row.body_text, 256),
    'bodyText', CASE WHEN octet_length(p_row.body_text) <= 1048576
      THEN p_row.body_text
      ELSE left(p_row.body_text, 1048576) || E'\n\n[truncated — download raw message to view full content]'
    END,
    'bodyHTML', CASE WHEN p_row.body_html IS NOT NULL AND octet_length(p_row.body_html) <= 1048576
      THEN p_row.body_html
      WHEN p_row.body_html IS NOT NULL
      THEN left(p_row.body_html, 1048576)
      ELSE NULL
    END,
    'subject', p_row.subject,
    'from', jsonb_build_array(jsonb_build_object(
      'name', p_row.from_name,
      'email', p_row.from_addr
    )),
    'to', p_row.to_addrs,
    'cc', p_row.cc_addrs,
    'bcc', p_row.bcc_addrs,
    'replyTo', CASE WHEN p_row.reply_to IS NOT NULL
      THEN jsonb_build_array(jsonb_build_object('email', p_row.reply_to)) END,
    'messageId', jsonb_build_array(p_row.message_id),
    'isExternal', p_row.is_external,
    'sender', CASE WHEN p_row.sender_addr IS NOT NULL THEN
      jsonb_build_array(jsonb_build_object('email',p_row.sender_addr)) END,
    'senderDisplayName', p_row.sender_display_name,
    'isNameSpoof', p_row.is_name_spoof,
    'isFirstTime', p_row.is_first_time,
    -- Follow-up flag (A2): due + reminder instants (A6's scan fires them; here we
    -- only expose the stored value).
    'flagDueAt', to_jsonb(p_row.flag_due_at),
    'flagReminderAt', to_jsonb(p_row.flag_reminder_at),
    -- S/MIME verdict (A8): graded inbound signature result + signer identity.
    -- NULL when the smime_verify toggle is off or the message is unsigned.
    'cryptoType', p_row.crypto_type,
    'smimeStatus', p_row.smime_status,
    'smimeSignerEmail', p_row.smime_signer_email,
    'smimeSignerCn', p_row.smime_signer_cn,
    'smimeIssuerCn', p_row.smime_issuer_cn
  );
END;
$$ LANGUAGE plpgsql STABLE;

-- V017 execution boundary (also enforced after role provisioning).
REVOKE ALL ON FUNCTION public.message_to_jmap_email(public.messages) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.message_to_jmap_email(public.messages) TO setjoin_app, setjoin_worker;

-- Source: sql/reducers/jmap_email.sql (jmap_email_get)
CREATE OR REPLACE FUNCTION jmap_email_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[],
  p_properties TEXT[] DEFAULT NULL
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor      BIGINT := NULLIF(current_setting('app.current_user_id', true), '')::bigint;
  v_result    JSONB := '[]'::JSONB;
  -- messages%ROWTYPE (not RECORD): a concrete composite so it can be passed to
  -- message_to_jmap_email(p_row messages) — a RECORD can't cast to a named type.
  v_row       messages%ROWTYPE;
  v_state     BIGINT;
  v_obj       JSONB;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  -- A selected mailbox alone must not override a supplied actor or a revoked grant.
  SELECT mb.jmap_email_state INTO v_state
  FROM public.mailboxes mb
  WHERE mb.id = p_mailbox_id AND (
    public.rls_caller_is_privileged() OR (
      mb.id = NULLIF(current_setting('app.current_mailbox_id', true), '')::bigint
      AND mb.enabled AND public.mailbox_lifecycle_access_allowed(mb.id)
      AND ((v_actor IS NULL AND mb.user_id IS NOT NULL) OR (
        EXISTS (SELECT 1 FROM public.users u WHERE u.id = v_actor AND u.enabled)
        AND (mb.user_id = v_actor OR public.rls_mailbox_delegate_for_current_user(
          mb.id, ARRAY['read','send_as','send_on_behalf','full_access']))
      ))
    )
  );
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  FOR v_row IN
    SELECT m.*
    FROM messages m
    WHERE m.mailbox_id = p_mailbox_id
      AND m.id = ANY(p_ids)
      AND NOT m.is_deleted
    ORDER BY m.received_at DESC
  LOOP
    -- Shared row-derived projection (single-sourced with jmap_email_query_deleted
    -- in reducers/message_to_jmap_email.sql), then `||`-merge the request-guarded
    -- extras that are cross-table / p_properties-dependent and stay caller-local.
    v_obj := message_to_jmap_email(v_row) || jsonb_build_object(
      -- ponytail: CASE guard skips the join when mailboxIds not requested; ceiling is
      -- still a per-row subquery — promote to a lateral join if batch sizes grow large.
      'mailboxIds', CASE WHEN p_properties IS NULL OR 'mailboxIds' = ANY(p_properties)
        THEN COALESCE((
          SELECT jsonb_object_agg(mt.tag_id::TEXT, true)
          FROM message_tags mt
          WHERE mt.message_id = v_row.id AND mt.received_at = v_row.received_at
        ), '{}'::JSONB)
        ELSE NULL
      END,
      -- ponytail: CASE guard skips the attachment scan when inlineImages not requested;
      -- ceiling is still a per-row subquery — promote to lateral if batch sizes grow.
      'inlineImages', CASE WHEN p_properties IS NULL OR 'inlineImages' = ANY(p_properties)
        THEN (
          SELECT jsonb_object_agg('cid:' || ma.content_id, ma.blob_sha256)
          FROM message_attachments ma
          WHERE ma.message_id = v_row.id
            AND ma.received_at = v_row.received_at
            AND ma.disposition = 'inline'
            AND ma.content_id IS NOT NULL
        )
        ELSE NULL
      END,
      -- Read-only attachment list (RFC 8621 EmailBodyPart subset). Guarded like
      -- inlineImages so the per-row scan only runs when requested.
      'attachments', CASE WHEN p_properties IS NULL OR 'attachments' = ANY(p_properties)
        THEN (
          SELECT COALESCE(jsonb_agg(jsonb_build_object(
            'blobId', ma.blob_sha256,
            'type', ma.content_type,
            'name', ma.filename,
            'cid', ma.content_id,
            'disposition', ma.disposition,
            'size', ma.size_bytes
          ) ORDER BY ma.id), '[]'::JSONB)
          FROM message_attachments ma
          WHERE ma.message_id = v_row.id
            AND ma.received_at = v_row.received_at
        )
        ELSE NULL
      END
    );
    -- Property projection: when p_properties is given, keep only requested keys
    -- (id is always retained as the object identity). NULL => full object (legacy).
    -- ponytail: jsonb_each filter; upgrade to a jsonb_path_exists index if hotpath.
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

REVOKE ALL ON FUNCTION public.jmap_email_get(bigint,bigint[],text[]) FROM PUBLIC;

-- Source: sql/reducers/jmap_email.sql (jmap_email_set_create)
CREATE OR REPLACE FUNCTION jmap_email_set_create(
  p_mailbox_id BIGINT,
  p_creates    JSONB
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_created      JSONB := '{}'::JSONB;
  v_notCreated   JSONB := '{}'::JSONB;
  v_old_state    BIGINT;
  v_new_state    BIGINT;
  v_created_ids  BIGINT[] := '{}'::BIGINT[];
  v_created_tags BIGINT[] := '{}'::BIGINT[];
  v_idx          INT;
  v_creation_id  TEXT;
  v_obj          JSONB;
  v_from         JSONB;
  v_to           JSONB;
  v_subject      TEXT;
  v_body_values  JSONB;
  v_text_body    TEXT;
  v_html_body    TEXT;
  v_mailbox_ids  JSONB;
  v_first_tag_id BIGINT;
  v_tag_id       BIGINT;
  v_message_id   TEXT;
  v_raw_msg      TEXT;
  v_size_bytes   BIGINT;
  v_msg_id       BIGINT;
  v_attachments  JSONB;
  v_attach_bytes BIGINT;
  v_att          JSONB;
  v_now          TIMESTAMPTZ := now();
  v_from_addr    TEXT;
  v_from_name    TEXT;
  v_to_addrs     JSONB := '[]'::JSONB;
  v_cc_addrs     JSONB := '[]'::JSONB;
  v_bcc_addrs    JSONB := '[]'::JSONB;
  v_reply_to     TEXT;
  v_priority     INT := 0;
  v_sensitivity  TEXT;
  v_read_rr      BOOL := FALSE;
  v_deliver_rr   BOOL := FALSE;
  v_scheduled_at TIMESTAMPTZ;
  v_vote_options JSONB;
  v_vote_response TEXT;
  v_reply_to_arr JSONB;
  v_parent       RECORD;
  v_actor bigint := NULLIF(current_setting('app.current_user_id',true),'')::bigint;
BEGIN
  SELECT jmap_email_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  v_new_state := v_old_state;

  FOR v_creation_id, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    BEGIN
      -- Parse envelope
      v_from_addr := NULL;
      v_from_name := NULL;
      v_reply_to := NULL;
      v_text_body := NULL;
      v_html_body := NULL;
      v_to_addrs := '[]';
      v_from := COALESCE(v_obj->'from', '[]'::JSONB);
      v_to := COALESCE(v_obj->'to', '[]'::JSONB);
      v_subject := v_obj->>'subject';
      v_body_values := v_obj->'bodyValues';
      v_mailbox_ids := v_obj->'mailboxIds';
      v_reply_to_arr := COALESCE(v_obj->'replyTo', '[]'::JSONB);
      v_priority := COALESCE((v_obj->>'priority')::INT, 0);
      v_sensitivity := v_obj->>'sensitivity';
      v_read_rr := COALESCE((v_obj->>'readReceiptRequested')::BOOL, FALSE);
      v_deliver_rr := COALESCE((v_obj->>'deliveryReceiptRequested')::BOOL, FALSE);
      v_scheduled_at := (v_obj->>'scheduledAt')::TIMESTAMPTZ;
      v_vote_options := v_obj->'voteOptions';
      v_vote_response := v_obj->>'voteResponse';

      IF v_mailbox_ids IS NULL OR jsonb_typeof(v_mailbox_ids) != 'object' THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidArguments', 'description', 'mailboxIds required'));
        CONTINUE;
      END IF;

      -- Extract text body
      IF v_body_values ? 'text' THEN
        v_text_body := v_body_values->'text'->>'value';
      END IF;
      IF v_body_values ? 'html' THEN
        v_html_body := v_body_values->'html'->>'value';
      END IF;

      -- Build from
      IF jsonb_array_length(v_from)>1 THEN
        RAISE EXCEPTION 'Only one originator is allowed' USING ERRCODE='BZ301';
      END IF;
      IF jsonb_array_length(v_from) > 0 THEN
        v_from_addr := v_from->0->>'email';
        v_from_name := v_from->0->>'name';
      END IF;
      IF v_from_addr IS NULL THEN
        SELECT u.email INTO v_from_addr
        FROM users u
        JOIN mailboxes mb ON mb.user_id = u.id
        WHERE mb.id = p_mailbox_id
        LIMIT 1;
      END IF;

      -- Build to/cc/bcc/reply-to
      IF jsonb_array_length(v_to) > 0 THEN
        v_to_addrs := v_to;
      END IF;
      v_cc_addrs := COALESCE(v_obj->'cc', '[]'::JSONB);
      v_bcc_addrs := COALESCE(v_obj->'bcc', '[]'::JSONB);
      IF jsonb_array_length(v_reply_to_arr) > 0 THEN
        v_reply_to := v_reply_to_arr->0->>'email';
      END IF;

      -- Resolve first mailboxId to tag ID for folder_id
      SELECT key::BIGINT INTO v_first_tag_id
      FROM jsonb_each(v_mailbox_ids)
      WHERE key::BIGINT IN (SELECT id FROM tags WHERE mailbox_id = p_mailbox_id)
      LIMIT 1;

      IF v_first_tag_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidArguments', 'description', 'mailboxIds empty'));
        CONTINUE;
      END IF;

      SELECT * INTO v_parent FROM public.resolve_reply_parent(p_mailbox_id, v_obj->'inReplyTo');

      -- Generate Message-ID
      v_message_id := '<' || gen_random_uuid()::TEXT || '@mailserver>';

      -- Build RFC 5322 raw message with all headers
      v_raw_msg := 'Message-ID: ' || v_message_id || E'\r\n';
      -- email_header_value() strips CR/LF from every user-controlled value below → no
      -- RFC 5322 header injection (a bare CR/LF would otherwise inject arbitrary headers
      -- or split the message; the vote-response path can carry attacker CRLF from a
      -- received vote header).
      IF v_from_name IS NOT NULL AND v_from_name != '' THEN
        v_raw_msg := v_raw_msg || 'From: ' || email_header_value(v_from_name) || ' <' || email_header_value(v_from_addr) || '>' || E'\r\n';
      ELSE
        v_raw_msg := v_raw_msg || 'From: ' || email_header_value(v_from_addr) || E'\r\n';
      END IF;

      IF v_parent.message_id IS NOT NULL THEN
        v_raw_msg := v_raw_msg || 'In-Reply-To: ' || email_header_value(v_parent.message_id) || E'\r\n';
      END IF;

      -- To header
      v_raw_msg := v_raw_msg || 'To: ' || email_header_value(COALESCE((
        SELECT string_agg(
          COALESCE((r->>'name')::text, (r->>'email')::text) || ' <' || (r->>'email')::text || '>',
          ', '
        )
        FROM jsonb_array_elements(v_to_addrs) AS r
      ), '')) || E'\r\n';

      -- Cc header
      IF jsonb_array_length(v_cc_addrs) > 0 THEN
        v_raw_msg := v_raw_msg || 'Cc: ' || email_header_value(COALESCE((
          SELECT string_agg(
            COALESCE((r->>'name')::text, (r->>'email')::text) || ' <' || (r->>'email')::text || '>',
            ', '
          )
          FROM jsonb_array_elements(v_cc_addrs) AS r
        ), '')) || E'\r\n';
      END IF;

      -- Reply-To header
      IF v_reply_to IS NOT NULL AND v_reply_to != '' THEN
        v_raw_msg := v_raw_msg || 'Reply-To: ' || email_header_value(v_reply_to) || E'\r\n';
      END IF;

      -- Priority header
      IF v_priority = 1 THEN
        v_raw_msg := v_raw_msg || 'X-Priority: 1 (High)' || E'\r\n';
        v_raw_msg := v_raw_msg || 'Importance: high' || E'\r\n';
      ELSIF v_priority = -1 THEN
        v_raw_msg := v_raw_msg || 'X-Priority: 5 (Low)' || E'\r\n';
        v_raw_msg := v_raw_msg || 'Importance: low' || E'\r\n';
      END IF;

      -- Sensitivity header
      IF v_sensitivity IS NOT NULL THEN
        v_raw_msg := v_raw_msg || 'Sensitivity: ' || email_header_value(v_sensitivity) || E'\r\n';
      END IF;

      -- Read receipt header
      IF v_read_rr THEN
        v_raw_msg := v_raw_msg || 'Disposition-Notification-To: ' || email_header_value(v_from_addr) || E'\r\n';
      END IF;

      -- Voting buttons header
      IF v_vote_options IS NOT NULL AND jsonb_array_length(v_vote_options) > 0 THEN
        v_raw_msg := v_raw_msg || 'X-Mailserver-Voting: ' ||
          email_header_value(array_to_string(ARRAY(SELECT jsonb_array_elements_text(v_vote_options)), ';')) || E'\r\n';
      END IF;

      -- Vote response header
      IF v_vote_response IS NOT NULL AND v_vote_response != '' THEN
        v_raw_msg := v_raw_msg || 'X-Mailserver-Vote-Response: ' || email_header_value(v_vote_response) || E'\r\n';
      END IF;

      v_raw_msg := v_raw_msg || 'Subject: ' || email_header_value(v_subject) || E'\r\n';
      v_raw_msg := v_raw_msg || 'Date: ' || to_char(v_now AT TIME ZONE 'UTC', 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n';

      IF v_html_body IS NOT NULL AND v_html_body != '' THEN
        v_raw_msg := v_raw_msg || 'Content-Type: multipart/alternative; boundary="boundary_' || v_creation_id || '"' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || '--boundary_' || v_creation_id || E'\r\n';
        v_raw_msg := v_raw_msg || 'Content-Type: text/plain; charset=utf-8' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || COALESCE(v_text_body, '') || E'\r\n';
        v_raw_msg := v_raw_msg || '--boundary_' || v_creation_id || E'\r\n';
        v_raw_msg := v_raw_msg || 'Content-Type: text/html; charset=utf-8' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || v_html_body || E'\r\n';
        v_raw_msg := v_raw_msg || '--boundary_' || v_creation_id || '--' || E'\r\n';
      ELSE
        v_raw_msg := v_raw_msg || 'Content-Type: text/plain; charset=utf-8' || E'\r\n';
        v_raw_msg := v_raw_msg || E'\r\n';
        v_raw_msg := v_raw_msg || COALESCE(v_text_body, '');
      END IF;

      -- Outbound attachments: the blob bytes are NOT in v_raw_msg (the wire MIME with
      -- the bytes is assembled in Go at submission — only Go can read MinIO). The
      -- message still accounts for the attachment bytes for quota + has_attachments.
      --
      -- er5-s12 (occ_913c9852b75a06f007751b04, resource-exhaustion
      -- .attachment-size-trust): blobId IS the sha256 of an ALREADY-UPLOADED
      -- blob (message_attachments.blob_sha256 FKs blobs.sha256), so the
      -- authoritative size is blobs.size_bytes — the client-declared "size"
      -- is untrusted request input. Summing the declaration let a create
      -- understate the 25MiB message cap and the mailbox quota (declare 0 or
      -- a negative size on an oversized blob) and defer the real bytes to the
      -- submission assembler. Every attachment must declare EXACTLY its
      -- blob's real size, and the accounting below sums blobs.size_bytes,
      -- never the declaration. A garbled (non-numeric) declaration raises
      -- inside the predicate and lands in the per-creation invalidArguments
      -- handler below, same as before; a blobId with no uploaded blob row is
      -- refused here with a clear SetError instead of the opaque FK failure
      -- at the message_attachments INSERT.
      v_attachments  := COALESCE(v_obj->'attachments', '[]'::JSONB);
      -- Mailbox lock serializes this final check against grant mutations.
      IF NOT public.rls_caller_is_privileged() AND NOT EXISTS (
        SELECT 1 FROM public.mailboxes mb JOIN public.users actor ON actor.id=v_actor AND actor.enabled
        WHERE mb.id=p_mailbox_id AND mb.enabled AND public.mailbox_lifecycle_access_allowed(mb.id)
          AND (mb.user_id=v_actor OR EXISTS (
            SELECT 1 FROM public.mailbox_delegates d WHERE d.mailbox_id=mb.id
              AND d.user_id=v_actor AND d.permission='full_access'))
      ) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,jsonb_build_object('type','forbidden'));
        CONTINUE;
      END IF;
      IF NOT public.rls_caller_is_privileged()
         AND EXISTS (SELECT 1 FROM public.mailboxes WHERE id=p_mailbox_id AND user_id IS DISTINCT FROM v_actor)
         AND EXISTS (
           SELECT 1 FROM jsonb_array_elements(v_attachments) part
           WHERE NOT public.blob_uploaded_by(v_actor,part->>'blobId')
             AND NOT EXISTS (
               SELECT 1 FROM public.messages src JOIN public.message_attachments a
                 ON (a.message_id,a.received_at)=(src.id,src.received_at)
               WHERE src.mailbox_id=p_mailbox_id AND NOT src.is_deleted
                 AND a.blob_sha256=part->>'blobId' AND src.id=(part->>'sourceMessageId')::bigint
                 AND src.received_at=(part->>'sourceReceivedAt')::timestamptz
             )
         ) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,jsonb_build_object('type','forbidden'));
        CONTINUE;
      END IF;
      v_attach_bytes := COALESCE(
        (SELECT SUM(b.size_bytes) FROM jsonb_array_elements(v_attachments) a
           JOIN blobs b ON b.sha256 = a->>'blobId'), 0);
      v_size_bytes := octet_length(v_raw_msg) + v_attach_bytes;

      -- Per-message caps (trust boundary — enforce at the source, not at send).
      IF jsonb_array_length(v_attachments) > 100 THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'tooManyAttachments', 'description', 'at most 100 attachments per message'));
        CONTINUE;
      END IF;
      -- er5-s12 (cont.): the size-trust refusal keeps the pre-existing
      -- refusal precedence (count cap first, then size-trust, then the total
      -- size cap): every attachment must reference an uploaded blob and
      -- declare its EXACT size — the declaration itself is never summed or
      -- persisted (see above).
      IF EXISTS (
        SELECT 1 FROM jsonb_array_elements(v_attachments) a
          LEFT JOIN blobs b ON b.sha256 = a->>'blobId'
         WHERE b.sha256 IS NULL
            OR COALESCE((a->>'size')::BIGINT, -1) IS DISTINCT FROM b.size_bytes
      ) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'invalidAttachments', 'description',
            'every attachment must reference an uploaded blob and declare its exact size'));
        CONTINUE;
      END IF;
      IF v_size_bytes > 26214400 THEN  -- 25 MiB/message (Gmail parity)
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'tooLarge', 'description', 'message exceeds the 25 MB size limit'));
        CONTINUE;
      END IF;

      -- Quota enforcement — reject if over limit
      IF NOT check_quota(p_mailbox_id, v_size_bytes) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
          jsonb_build_object('type', 'overQuota', 'description', 'mailbox is over quota'));
        CONTINUE;
      END IF;

      -- Insert message with all new fields
      INSERT INTO messages (
        mailbox_id, folder_id,
        message_id, subject, from_addr, from_name,
        to_addrs, cc_addrs, bcc_addrs, reply_to,
        in_reply_to, reply_parent_id, reply_parent_received_at,
        body_text, body_html,
        size_bytes, has_attachments,
        thread_id, raw_ref, sent_at,
        is_read, is_draft, submission_handed_off, imap_uid,
        priority, sensitivity, read_receipt_requested, delivery_receipt_requested,
        vote_options, scheduled_at,
        held, received_at
      ) VALUES (
        p_mailbox_id, v_first_tag_id,
        v_message_id, v_subject, v_from_addr, v_from_name,
        v_to_addrs, v_cc_addrs, v_bcc_addrs, v_reply_to,
        v_parent.message_id, v_parent.id, v_parent.received_at,
        v_text_body, v_html_body,
        v_size_bytes, (jsonb_array_length(v_attachments) > 0),
        COALESCE(v_parent.thread_id,
          compute_thread_id(v_message_id, v_obj->>'inReplyTo', v_obj->>'references', p_mailbox_id)),
        v_raw_msg, COALESCE(v_scheduled_at, v_now),
        FALSE, TRUE, FALSE, next_imap_uid_for_tag(v_first_tag_id),
        v_priority, v_sensitivity, v_read_rr, v_deliver_rr,
        v_vote_options, v_scheduled_at,
        FALSE, v_now
      ) RETURNING id INTO v_msg_id;

      -- Rust assembles wire MIME from these composite-keyed live blob references.
      FOR v_att IN SELECT * FROM jsonb_array_elements(v_attachments)
      LOOP
        INSERT INTO message_attachments
          (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
        VALUES (
          v_msg_id, v_now,
          v_att->>'blobId',
          COALESCE(v_att->>'type', 'application/octet-stream'),
          v_att->>'name',
          v_att->>'cid',
          COALESCE(v_att->>'disposition', 'attachment'),
          -- er5-s12: persist the blob's authoritative size (equality with the
          -- declaration is already enforced above; the blob is the authority).
          COALESCE((SELECT b.size_bytes FROM blobs b WHERE b.sha256 = v_att->>'blobId'), 0)
        );
      END LOOP;

      -- Add tags
      FOR v_tag_id IN
        SELECT key::BIGINT FROM jsonb_each(v_mailbox_ids)
        WHERE key::BIGINT IN (SELECT id FROM tags WHERE mailbox_id = p_mailbox_id)
      LOOP
        -- Verify tag belongs to p_mailbox_id's mailbox (R3: ownership check)
        PERFORM 1 FROM tags
        WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
        IF NOT FOUND THEN
          RAISE EXCEPTION 'Tag not found'
            USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden","tag_id":"' || v_tag_id || '"}';
        END IF;

        INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (v_msg_id, v_now, v_tag_id, 'user', v_tag_id = v_first_tag_id);
      END LOOP;

      v_created_ids  := array_append(v_created_ids,  v_msg_id);
      v_created_tags := array_append(v_created_tags, v_first_tag_id);
      v_created := v_created || jsonb_build_object(v_creation_id,
        jsonb_build_object('id', v_msg_id::TEXT));

    EXCEPTION WHEN OTHERS THEN
      IF SQLSTATE = 'BZ002' THEN
        RAISE;  -- Re-raise security violations (tag ownership)
      END IF;
      v_notCreated := v_notCreated || jsonb_build_object(v_creation_id,
        jsonb_build_object('type', 'invalidArguments', 'description', SQLERRM));
    END;
  END LOOP;

  -- Batch-collapse (#554): ONE bump + N precise 'created' journal rows + ONE push (no resync sentinel).
  IF array_length(v_created_ids, 1) IS NOT NULL THEN
    v_new_state := bump_email_state(p_mailbox_id);
    FOR v_idx IN 1..array_length(v_created_ids, 1) LOOP
      PERFORM append_email_change(
        p_mailbox_id, v_new_state, v_created_ids[v_idx], 'created', v_created_tags[v_idx]
      );
    END LOOP;
    PERFORM app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  END IF;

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
REVOKE ALL ON FUNCTION public.jmap_email_set_create(bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.jmap_email_set_create(bigint,jsonb) TO setjoin_app, setjoin_worker;

-- PG15+ requires schema CREATE for the new function owner.
GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- Source: sql/reducers/mail_inline_prepare.sql
CREATE OR REPLACE FUNCTION public.mail_inline_prepare(
  p_mailbox_id bigint, p_user_id bigint, p_creation jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_email jsonb := p_creation->'inlineEmail';
  v_identity jsonb;
  v_part jsonb;
  v_parts jsonb := '[]';
  v_size bigint;
  v_raw text;
  v_text text := COALESCE(v_email#>>'{bodyValues,text,value}','');
  v_html text := v_email#>>'{bodyValues,html,value}';
  v_boundary text := 'sj-'||gen_random_uuid()::text;
  v_mid text := '<'||gen_random_uuid()::text||'@mailserver>';
  v_to text;
  v_cc text;
BEGIN
  IF jsonb_typeof(v_email) IS DISTINCT FROM 'object'
     OR p_creation-ARRAY['inlineEmail','delegateMode','sendAt','onSendUndoWindowSeconds'] <> '{}'
     OR v_email-ARRAY['from','to','cc','bcc','subject','bodyValues','attachments'] <> '{}'
     OR COALESCE(p_creation->>'delegateMode','') NOT IN ('send_as','send_on_behalf')
     OR jsonb_array_length(v_email->'from') IS DISTINCT FROM 1
     OR jsonb_array_length(v_email->'attachments')>100 THEN
    RAISE EXCEPTION 'Invalid inline submission' USING ERRCODE='BZ301';
  END IF;
  IF (p_creation ? 'sendAt' AND (
        jsonb_typeof(p_creation->'sendAt') <> 'string'
        OR p_creation->>'sendAt' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$'
        OR NOT pg_input_is_valid(p_creation->>'sendAt','timestamptz')))
     OR (p_creation ? 'onSendUndoWindowSeconds' AND (
        jsonb_typeof(p_creation->'onSendUndoWindowSeconds') <> 'number'
        OR p_creation->>'onSendUndoWindowSeconds' !~ '^[0-9]+$'
        OR NOT pg_input_is_valid(p_creation->>'onSendUndoWindowSeconds','integer'))) THEN
    RAISE EXCEPTION 'Invalid scheduling fields' USING ERRCODE='BZ301';
  END IF;
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,
    v_email#>>'{from,0,email}',p_creation->>'delegateMode',false);
  FOR v_part IN SELECT value FROM jsonb_array_elements(v_email->'attachments') LOOP
    IF jsonb_typeof(v_part->'size') IS DISTINCT FROM 'number'
       OR v_part->>'size' !~ '^[0-9]+$' OR NOT pg_input_is_valid(v_part->>'size','bigint')
       OR (v_part ?| ARRAY['sourceMessageId','sourceReceivedAt'] AND (
         COALESCE(v_part->>'sourceMessageId','') !~ '^[1-9][0-9]*$'
         OR NOT pg_input_is_valid(v_part->>'sourceMessageId','bigint')
         OR COALESCE(v_part->>'sourceReceivedAt','') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$'
         OR NOT pg_input_is_valid(v_part->>'sourceReceivedAt','timestamptz'))) THEN
      RAISE EXCEPTION 'Invalid attachment size or source key' USING ERRCODE='BZ301';
    END IF;
    SELECT b.size_bytes INTO v_size FROM public.blobs b WHERE b.sha256=v_part->>'blobId'
      AND (public.blob_uploaded_by(p_user_id,b.sha256) OR (
        public.mail_attachment_readable(b.sha256,p_user_id,p_mailbox_id)
        AND EXISTS (SELECT 1 FROM public.messages src
          JOIN public.message_attachments ma ON (ma.message_id,ma.received_at)=(src.id,src.received_at)
          WHERE src.mailbox_id=p_mailbox_id AND NOT src.is_deleted AND ma.blob_sha256=b.sha256
            AND src.id=(v_part->>'sourceMessageId')::bigint
            AND src.received_at=(v_part->>'sourceReceivedAt')::timestamptz)));
    IF NOT FOUND OR v_size IS DISTINCT FROM (v_part->>'size')::bigint THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    IF COALESCE(v_part->>'disposition','attachment') NOT IN ('attachment','inline')
       OR COALESCE(v_part->>'type','') ~ '[[:cntrl:]]' OR COALESCE(v_part->>'cid','') ~ '[[:cntrl:]]'
       OR COALESCE(v_part->>'name','') ~ '[[:cntrl:]]' THEN
      RAISE EXCEPTION 'Invalid MIME metadata' USING ERRCODE='BZ301';
    END IF;
    v_parts := v_parts||jsonb_build_object('blob_sha256',v_part->>'blobId','size_bytes',v_size,
      'content_type',COALESCE(v_part->>'type','application/octet-stream'),
      'filename',COALESCE(v_part->>'name','attachment'),'content_id',COALESCE(v_part->>'cid',''),
      'disposition',COALESCE(v_part->>'disposition','attachment'));
  END LOOP;
  SELECT string_agg(public.email_header_value(value->>'email'),', ') INTO v_to FROM jsonb_array_elements(v_email->'to');
  SELECT string_agg(public.email_header_value(value->>'email'),', ') INTO v_cc FROM jsonb_array_elements(v_email->'cc');
  v_raw := 'Message-ID: '||v_mid||E'\r\nDate: '||to_char(now() AT TIME ZONE 'UTC','Dy, DD Mon YYYY HH24:MI:SS +0000')||E'\r\n'
    ||'Subject: '||public.email_header_value(COALESCE(v_email->>'subject',''))||E'\r\n'
    ||COALESCE('To: '||v_to||E'\r\n','')||COALESCE('Cc: '||v_cc||E'\r\n','')||E'MIME-Version: 1.0\r\n';
  IF v_html IS NULL THEN
    v_raw := v_raw||E'Content-Type: text/plain; charset=utf-8\r\n\r\n'||v_text;
  ELSE
    v_raw := v_raw||'Content-Type: multipart/alternative; boundary="'||v_boundary||E'"\r\n\r\n--'
      ||v_boundary||E'\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'||v_text||E'\r\n--'
      ||v_boundary||E'\r\nContent-Type: text/html; charset=utf-8\r\n\r\n'||v_html||E'\r\n--'||v_boundary||'--';
  END IF;
  RETURN jsonb_build_object('authority',v_identity,'attachments',v_parts,'message_id',v_mid,
    'raw_ref',public.mail_render_wire(v_raw,v_identity),'input',encode(sha256(convert_to(p_creation::text,'UTF8')),'hex'));
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_inline_prepare(bigint,bigint,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_inline_prepare(bigint,bigint,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_inline_prepare(bigint,bigint,jsonb) TO setjoin_worker;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

DO $postcondition$
DECLARE
  v_table regclass;
  v_fn record;
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE') THEN
    RAISE EXCEPTION 'V024 leaked schema CREATE';
  END IF;
  FOREACH v_table IN ARRAY ARRAY[
    'public.users'::regclass, 'public.mailboxes'::regclass, 'public.mailbox_delegates'::regclass,
    'public.messages'::regclass, 'public.message_attachments'::regclass,
    'public.user_smime_certs'::regclass, 'public.mailbox_audit_log'::regclass
  ] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_class c
      WHERE c.oid = v_table AND c.relrowsecurity AND c.relforcerowsecurity
        AND NOT pg_catalog.pg_has_role('setjoin_app',c.relowner,'MEMBER')
        AND NOT pg_catalog.has_table_privilege('public',c.oid,'SELECT,INSERT,UPDATE,DELETE')
    ) THEN
      RAISE EXCEPTION 'V024 requires isolated FORCE RLS on %', v_table;
    END IF;
  END LOOP;

  -- Preserve V017's invoker ACLs. Only the worker can prepare or submit wire.
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.reset_sending_quotas()'::regprocedure, true, true, true),
    ('public.jmap_email_get(bigint,bigint[],text[])'::regprocedure, true, true, false),
    ('public.jmap_email_set_create(bigint,jsonb)'::regprocedure, true, true, false),
    ('public.message_to_jmap_email(public.messages)'::regprocedure, true, false, true),
    ('public.mail_inline_prepare(bigint,bigint,jsonb)'::regprocedure, false, false, false),
    ('public.mail_attachment_readable(text,bigint,bigint)'::regprocedure, false, false, false),
    ('public.mail_submit_identity(bigint,bigint,text,text,boolean)'::regprocedure, false, false, false),
    ('public.mail_source_fingerprint(bigint,bigint,timestamptz)'::regprocedure, false, false, false),
    ('public.mail_source_fingerprint(bigint,bigint,timestamptz,text)'::regprocedure, false, false, false),
    ('public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)'::regprocedure, false, true, true),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)'::regprocedure, true, true, true),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)'::regprocedure, false, false, true)
  ) AS expected(fn,app_allowed,temp_last,utc) LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid = v_fn.fn AND NOT p.prosecdef
        AND p.proowner = CASE WHEN v_fn.app_allowed THEN current_user::regrole ELSE 'setjoin_worker'::regrole END
        AND CASE WHEN v_fn.temp_last THEN 'search_path=pg_catalog, public, pg_temp'
                 ELSE 'search_path=pg_catalog, public' END = ANY(p.proconfig)
        AND (NOT v_fn.utc OR EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg) = 'timezone=utc'))
        AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE') = v_fn.app_allowed
        AND pg_catalog.has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
    ) THEN
      RAISE EXCEPTION 'V024 unexpected owner, settings or privileges for %', v_fn.fn;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (24);

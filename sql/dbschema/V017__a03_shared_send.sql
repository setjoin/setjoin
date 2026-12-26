-- A03 (#974). The migration runner owns the transaction.

DO $preflight$
BEGIN
  IF (
    SELECT pg_catalog.array_agg(version ORDER BY version)
    FROM public.schema_migrations
  ) IS DISTINCT FROM
    ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]
  THEN
    RAISE EXCEPTION
      'V017 requires applied schema_migrations prefix [1..16]';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles
    WHERE rolname = 'setjoin_worker'
      AND rolbypassrls
      AND NOT rolsuper
  ) OR NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_roles
    WHERE rolname = 'setjoin_app'
      AND NOT rolbypassrls
      AND NOT rolsuper
  ) THEN
    RAISE EXCEPTION 'V017 requires verified runtime roles';
  END IF;
END $preflight$;

ALTER TABLE public.mailboxes
  ADD COLUMN delegated_sent_policy text
    NOT NULL DEFAULT 'both',
  ADD CONSTRAINT mailboxes_delegated_sent_policy_check
    CHECK (
      delegated_sent_policy IN (
        'both',
        'shared_only',
        'delegate_only'
      )
    );

ALTER TABLE public.messages
  ADD COLUMN sender_addr text;

ALTER TABLE public.mailbox_delegates
  ADD COLUMN grant_instance uuid
    NOT NULL DEFAULT gen_random_uuid();

ALTER TABLE public.scheduled_actions
  ADD COLUMN send_handed_off_at timestamptz,
  ADD CONSTRAINT scheduled_actions_send_handoff_kind_check
    CHECK (
      send_handed_off_at IS NULL
      OR action_kind = 'send'
    );

DROP POLICY mailbox_delegates_owner_write
  ON public.mailbox_delegates;

CREATE POLICY mailbox_delegates_owner_write
ON public.mailbox_delegates
FOR ALL
USING (
  EXISTS (
    SELECT 1
    FROM public.mailboxes mb
    WHERE mb.id = mailbox_delegates.mailbox_id
      AND mb.user_id IS NOT NULL
      AND mb.user_id = (
        SELECT NULLIF(
          current_setting('app.current_user_id', true),
          ''
        )::bigint
      )
  )
)
WITH CHECK (
  EXISTS (
    SELECT 1
    FROM public.mailboxes mb
    WHERE mb.id = mailbox_delegates.mailbox_id
      AND mb.user_id IS NOT NULL
      AND mb.user_id = (
        SELECT NULLIF(
          current_setting('app.current_user_id', true),
          ''
        )::bigint
      )
  )
);

CREATE OR REPLACE FUNCTION public.mail_approval_evidence_guard() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  -- Application-role owner holds have no worker evidence. Reviewer and expiry
  -- transitions may change status but cannot replace a prepared submission.
  IF TG_OP='UPDATE' AND OLD.consumer_type='mail.external_send' AND OLD.payload ? 'evidence' THEN
    IF NEW.payload IS DISTINCT FROM OLD.payload OR NEW.requester_user_id IS DISTINCT FROM OLD.requester_user_id
        OR NEW.consumer_type IS DISTINCT FROM OLD.consumer_type THEN
      RAISE EXCEPTION 'Immutable submission evidence' USING ERRCODE='42501';
    END IF;
  ELSIF NEW.consumer_type='mail.external_send' AND NEW.payload ? 'evidence'
      AND NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'Worker preparation required' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.smtp_submit_resolved(
  p_user_id bigint, p_mailbox_id bigint, p_raw_ref text, p_message_id text, p_selector text,
  p_to jsonb, p_cc jsonb, p_subject text, p_in_reply_to text, p_references text,
  p_body_text text, p_body_html text, p_size bigint, p_has_attachments boolean,
  p_envelope jsonb, p_mode text, p_header_from text, p_actor_email text, p_mail_grant text
) RETURNS TABLE(message_id bigint, subject_user_id bigint, subject_mailbox_id bigint, publication_enrolled boolean) LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_identity jsonb;
  v_sent bigint;
  v_to jsonb;
  v_cc jsonb;
  v_bcc jsonb;
BEGIN
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,p_selector,p_mode,true);
  IF p_mode NOT IN ('send_as','send_on_behalf')
      OR lower(v_identity->>'wire_from') IS DISTINCT FROM lower(p_header_from)
      OR (p_mode='send_as' AND v_identity->>'grant_instance' IS DISTINCT FROM p_mail_grant)
      OR (p_mode='send_on_behalf' AND v_identity->>'sender_addr' IS DISTINCT FROM p_actor_email) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  -- SMTP RCPT TO is authoritative. Preserve recipient display names only for
  -- addresses that were actually present on the corresponding visible header.
  WITH recipients AS (
    SELECT lower(btrim(addr)) email,min(n) ord
    FROM jsonb_array_elements_text(p_envelope) WITH ORDINALITY r(addr,n) GROUP BY lower(btrim(addr))
  ), resolved AS (
    SELECT email,ord,
      (SELECT value FROM jsonb_array_elements(p_to) WHERE lower(btrim(value->>'email'))=email LIMIT 1) t,
      (SELECT value FROM jsonb_array_elements(p_cc) WHERE lower(btrim(value->>'email'))=email LIMIT 1) c
    FROM recipients
  )
  SELECT COALESCE(jsonb_agg(t ORDER BY ord) FILTER(WHERE t IS NOT NULL),'[]'),
         COALESCE(jsonb_agg(c ORDER BY ord) FILTER(WHERE t IS NULL AND c IS NOT NULL),'[]'),
         COALESCE(jsonb_agg(jsonb_build_object('email',email) ORDER BY ord)
           FILTER(WHERE t IS NULL AND c IS NULL),'[]')
    INTO v_to,v_cc,v_bcc FROM resolved;
  PERFORM set_config('app.webhook_origin','smtp_submission',true);
  PERFORM set_config('app.webhook_envelope_rcpts',p_envelope::text,true);
  v_sent := public.send(p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_selector,
    v_to,v_cc,v_bcc,p_subject,p_in_reply_to,p_references,p_body_text,p_body_html,
    p_size,p_has_attachments,NULL,false,false,NULL,NULL,p_mode,jsonb_build_object('authority',v_identity,
      'prepared_wire',encode(sha256(convert_to(p_raw_ref,'UTF8')),'hex')));
  IF v_sent IS NULL THEN
    RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false;
  ELSE
    RETURN QUERY SELECT v_sent,mb.user_id,mb.id,mb.user_id IS NOT NULL
      FROM public.mailboxes mb WHERE mb.id=p_mailbox_id;
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION mailbox_delegate_grant(
  p_actor_user_id BIGINT,
  p_mailbox_id    BIGINT,
  p_grantee_email TEXT,
  p_permission    TEXT
) RETURNS VOID AS $$
DECLARE
  v_grantee_uid BIGINT;
BEGIN
  PERFORM 1 FROM public.users WHERE id=p_actor_user_id AND enabled FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;
  PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id AND user_id=p_actor_user_id AND enabled AND public.mailbox_lifecycle_access_allowed(id) FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;
  -- Permission must be one of the existing mailbox_delegates levels (D1: the
  -- table's CHECK set is THE model; no new enum).
  IF p_permission IS NULL
     OR p_permission NOT IN ('read','send_as','send_on_behalf','full_access','manage_calendar') THEN
    RAISE EXCEPTION 'Invalid delegate permission level'
      USING ERRCODE = 'BZ115',
            HINT = jsonb_build_object('type','sharing_invalid_permission',
                                      'permission', COALESCE(p_permission,''))::TEXT;
  END IF;

  -- Grantee resolved address-aware (primary ∪ alias ∪ UPN) through the one
  -- seam (ADR-004), never a hand-join.
  SELECT user_id INTO v_grantee_uid FROM resolve_identity(p_grantee_email);
  IF v_grantee_uid IS NULL THEN
    RAISE EXCEPTION 'Grantee not found'
      USING ERRCODE = 'BZ114',
            HINT = jsonb_build_object('type','sharing_grantee_not_found')::TEXT;
  END IF;

  -- R3: ownership in the same statement as the mutation (no TOCTOU).
  -- ON CONFLICT DO NOTHING → idempotent re-grant (FOUND=false, no audit).
  INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by)
  SELECT p_mailbox_id, v_grantee_uid, p_permission, p_actor_user_id
  WHERE EXISTS (SELECT 1 FROM mailboxes
                 WHERE id = p_mailbox_id AND user_id = p_actor_user_id AND enabled AND public.mailbox_lifecycle_access_allowed(id))
  ON CONFLICT (mailbox_id, user_id, permission) DO NOTHING;

  IF NOT FOUND THEN
    IF NOT EXISTS (SELECT 1 FROM mailboxes
                    WHERE id = p_mailbox_id AND user_id = p_actor_user_id AND enabled AND public.mailbox_lifecycle_access_allowed(id)) THEN
      RAISE EXCEPTION 'Mailbox not found'
        USING ERRCODE = 'BZ114',
              HINT = jsonb_build_object('type','sharing_not_owner',
                                        'mailbox_id', p_mailbox_id)::TEXT;
    END IF;
    RETURN;  -- owner re-granting an existing row: idempotent no-op
  END IF;

  -- D8: one immutable audit row per grant, tier core.
  PERFORM audit_write(
    p_actor_user_id, 'mailbox_delegate_granted', 'mailbox_delegate', p_mailbox_id,
    NULL,
    jsonb_build_object('mailbox_id', p_mailbox_id,
                       'grantee_user_id', v_grantee_uid,
                       'permission', p_permission),
    NULL, NULL, 'core');
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION mailbox_delegate_revoke(
  p_actor_user_id   BIGINT,
  p_mailbox_id      BIGINT,
  p_grantee_user_id BIGINT
) RETURNS VOID AS $$
DECLARE
  v_removed JSONB;
BEGIN
  PERFORM 1 FROM public.users WHERE id=p_actor_user_id AND enabled FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;
  PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id AND user_id=p_actor_user_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;
  WITH removed AS (
    DELETE FROM mailbox_delegates md
    WHERE md.mailbox_id = p_mailbox_id
      AND md.user_id = p_grantee_user_id
      AND EXISTS (SELECT 1 FROM mailboxes
                   WHERE id = p_mailbox_id AND user_id = p_actor_user_id)
    RETURNING md.permission
  )
  SELECT jsonb_agg(permission) INTO v_removed FROM removed;

  IF v_removed IS NULL THEN
    IF NOT EXISTS (SELECT 1 FROM mailboxes
                    WHERE id = p_mailbox_id AND user_id = p_actor_user_id) THEN
      RAISE EXCEPTION 'Mailbox not found'
        USING ERRCODE = 'BZ114',
              HINT = jsonb_build_object('type','sharing_not_owner',
                                        'mailbox_id', p_mailbox_id)::TEXT;
    END IF;
    RETURN;  -- owner, nothing to revoke: idempotent
  END IF;

  -- D8: one immutable audit row per revoke, tier core.
  PERFORM audit_write(
    p_actor_user_id, 'mailbox_delegate_revoked', 'mailbox_delegate', p_mailbox_id,
    jsonb_build_object('mailbox_id', p_mailbox_id,
                       'grantee_user_id', p_grantee_user_id,
                       'permissions', v_removed),
    NULL,
    NULL, NULL, 'core');
  PERFORM public.emit_scope_revoked(
    p_grantee_user_id, 'mailbox', p_mailbox_id, 'delegate_revoked', NULL
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.mail_grant_instance_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.grant_instance := gen_random_uuid();
    RETURN NEW;
  END IF;

  IF NEW.grant_instance IS DISTINCT FROM OLD.grant_instance
     OR NEW.mailbox_id IS DISTINCT FROM OLD.mailbox_id
     OR NEW.user_id IS DISTINCT FROM OLD.user_id
     OR NEW.permission IS DISTINCT FROM OLD.permission
  THEN
    RAISE EXCEPTION 'delegate grant identity is immutable'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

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
    IF NEW.delegated_sent_policy = 'both' THEN
      RETURN NEW;
    END IF;

    RAISE EXCEPTION
      'mailboxes must be created with the default Sent policy'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.delegated_sent_policy
       IS NOT DISTINCT FROM OLD.delegated_sent_policy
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

CREATE OR REPLACE FUNCTION public.scheduled_send_write_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_send boolean;
BEGIN
  v_send := NEW.action_kind = 'send';

  IF TG_OP = 'UPDATE' THEN
    v_send := v_send OR OLD.action_kind = 'send';
  END IF;

  -- message_schedule runs as the worker only after checking the bound owner.
  IF v_send AND NOT public.rls_caller_is_privileged() AND (
       TG_OP <> 'INSERT' OR current_user <> 'setjoin_worker' OR NEW.action_kind <> 'send'
       OR NEW.mailbox_id IS DISTINCT FROM NULLIF(current_setting('app.current_mailbox_id',true),'')::bigint
       OR NEW.send_handed_off_at IS NOT NULL OR NEW.status <> 'pending'
       OR NEW.payload - ARRAY['message_id','received_at','undo'] <> '{}'::jsonb
       OR NOT EXISTS (SELECT 1 FROM public.mailboxes mb WHERE mb.id=NEW.mailbox_id
         AND mb.user_id=NULLIF(current_setting('app.current_user_id',true),'')::bigint AND mb.enabled)
     ) THEN
    RAISE EXCEPTION
      'scheduled send writes require a worker'
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'UPDATE'
     AND OLD.action_kind = 'send'
     AND OLD.send_handed_off_at IS NOT NULL
     AND (
       NEW.send_handed_off_at
         IS DISTINCT FROM OLD.send_handed_off_at
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.mailbox_id IS DISTINCT FROM OLD.mailbox_id
       OR NEW.action_kind IS DISTINCT FROM OLD.action_kind
       OR NEW.payload IS DISTINCT FROM OLD.payload
       OR NEW.dedup_key IS DISTINCT FROM OLD.dedup_key
     )
  THEN
    RAISE EXCEPTION 'scheduled handoff is immutable'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.mail_delegation_admin_allowed(
  p_actor_user_id bigint, p_mailbox_id bigint
) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1 FROM public.mailboxes mb
    WHERE mb.id=p_mailbox_id AND EXISTS (
        SELECT 1
        FROM public.admin_role_assignments a
        JOIN public.admin_role_groups g
          ON g.id = a.role_group_id
        JOIN public.users u
          ON u.id = a.user_id
         AND u.enabled
        WHERE a.user_id = p_actor_user_id
          AND 'sharing.manage' = ANY(g.permissions)
          AND (
            a.expires_at IS NULL
            OR a.expires_at > clock_timestamp()
          )
          AND public.admin_assignment_active(
            a.eligible,
            CASE WHEN a.activated_until>clock_timestamp() THEN a.activated_until END
          )
          AND a.scope_type IS NULL
          AND (
            COALESCE(a.domain_override, g.domain_scope)
              IS NULL
            OR COALESCE(a.domain_override, g.domain_scope)
              = mb.domain_id
          )
      )
      AND NOT EXISTS (SELECT 1 FROM public.mailbox_lifecycle l
        WHERE l.mailbox_id=mb.id AND l.binding_state='retained')
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.mail_delegation_get(
  p_actor_user_id bigint, p_mailbox_id bigint
) RETURNS jsonb LANGUAGE sql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
SELECT jsonb_build_object('policy',mb.delegated_sent_policy,'delegates',
   COALESCE((SELECT jsonb_agg(jsonb_build_object('userId',md.user_id::text,
     'permission',md.permission) ORDER BY md.user_id,md.permission)
     FROM public.mailbox_delegates md WHERE md.mailbox_id=mb.id),'[]'::jsonb))
 FROM public.mailboxes mb WHERE mb.id=p_mailbox_id
   AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id)
$$;

CREATE OR REPLACE FUNCTION public.mail_delegation_policy_set(
  p_actor_user_id bigint, p_mailbox_id bigint, p_policy text, p_reason text
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_previous text := current_setting('app.current_user_id',true);
  v_previous_policy_actor text := current_setting('app.mail_policy_actor',true);
  v_old text;
BEGIN
  IF NULLIF(btrim(p_reason),'') IS NULL OR p_policy IS NULL
     OR p_policy NOT IN ('both','shared_only','delegate_only') THEN
    RAISE EXCEPTION 'Policy and audit reason required' USING ERRCODE='BZ301';
  END IF;
  PERFORM set_config('app.current_user_id',p_actor_user_id::text,true);
  PERFORM set_config('app.mail_policy_actor',p_actor_user_id::text,true);
  SELECT delegated_sent_policy INTO v_old FROM public.mailboxes
  WHERE id=p_mailbox_id AND public.mail_delegation_admin_allowed(p_actor_user_id,id) FOR UPDATE;
  UPDATE public.mailboxes SET delegated_sent_policy=p_policy
  WHERE id=p_mailbox_id AND public.mail_delegation_admin_allowed(p_actor_user_id,id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;
  IF v_old IS DISTINCT FROM p_policy THEN
    PERFORM public.audit_write(p_actor_user_id,'delegated_sent_policy_changed','mailbox',p_mailbox_id,
      jsonb_build_object('policy',v_old),jsonb_build_object('policy',p_policy),NULL,p_reason,'core');
    PERFORM public.notify_state_change(p_mailbox_id,NULL,NULL,'updated');
  END IF;
  PERFORM set_config('app.mail_policy_actor',COALESCE(v_previous_policy_actor,''),true);
  PERFORM set_config('app.current_user_id',COALESCE(v_previous,''),true);
EXCEPTION WHEN OTHERS THEN
  PERFORM set_config('app.mail_policy_actor',COALESCE(v_previous_policy_actor,''),true);
  PERFORM set_config('app.current_user_id',COALESCE(v_previous,''),true);
  RAISE;
END;
$$;

CREATE OR REPLACE FUNCTION public.mail_delegation_admin_grant(
  p_actor_user_id bigint, p_mailbox_id bigint, p_grantee_email text, p_permission text, p_reason text
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_grantee_uid BIGINT;
BEGIN
  IF NULLIF(btrim(p_reason),'') IS NULL THEN
    RAISE EXCEPTION 'Audit reason required' USING ERRCODE='BZ301';
  END IF;
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id) AND enabled AND public.mailbox_lifecycle_access_allowed(p_mailbox_id) FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;
  -- Permission must be one of the existing mailbox_delegates levels (D1: the
  -- table's CHECK set is THE model; no new enum).
  IF p_permission IS NULL
     OR p_permission NOT IN ('read','send_as','send_on_behalf','full_access','manage_calendar') THEN
    RAISE EXCEPTION 'Invalid delegate permission level'
      USING ERRCODE = 'BZ115',
            HINT = jsonb_build_object('type','sharing_invalid_permission',
                                      'permission', COALESCE(p_permission,''))::TEXT;
  END IF;

  -- Grantee resolved address-aware (primary ∪ alias ∪ UPN) through the one
  -- seam (ADR-004), never a hand-join.
  SELECT user_id INTO v_grantee_uid FROM resolve_identity(p_grantee_email);
  IF v_grantee_uid IS NULL THEN
    RAISE EXCEPTION 'Grantee not found'
      USING ERRCODE = 'BZ114',
            HINT = jsonb_build_object('type','sharing_grantee_not_found')::TEXT;
  END IF;

  -- R3: ownership in the same statement as the mutation (no TOCTOU).
  -- ON CONFLICT DO NOTHING → idempotent re-grant (FOUND=false, no audit).
  INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by)
  SELECT p_mailbox_id, v_grantee_uid, p_permission, p_actor_user_id
  WHERE EXISTS (SELECT 1 FROM mailboxes
                 WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id) AND enabled AND public.mailbox_lifecycle_access_allowed(p_mailbox_id))
  ON CONFLICT (mailbox_id, user_id, permission) DO NOTHING;

  IF NOT FOUND THEN
    IF NOT EXISTS (SELECT 1 FROM mailboxes
                    WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id) AND enabled AND public.mailbox_lifecycle_access_allowed(p_mailbox_id)) THEN
      RAISE EXCEPTION 'Mailbox not found'
        USING ERRCODE = 'BZ114',
              HINT = jsonb_build_object('type','sharing_not_owner',
                                        'mailbox_id', p_mailbox_id)::TEXT;
    END IF;
    RETURN;  -- administrator re-granting an existing row: idempotent no-op
  END IF;

  -- D8: one immutable audit row per grant, tier core.
  PERFORM audit_write(
    p_actor_user_id, 'mailbox_delegate_granted', 'mailbox_delegate', p_mailbox_id,
    NULL,
    jsonb_build_object('mailbox_id', p_mailbox_id,
                       'grantee_user_id', v_grantee_uid,
                       'permission', p_permission),
    NULL, p_reason, 'core');
END;
$$;

CREATE OR REPLACE FUNCTION public.mail_delegation_admin_revoke(
  p_actor_user_id bigint, p_mailbox_id bigint, p_grantee_user_id bigint, p_reason text
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_removed JSONB;
BEGIN
  IF NULLIF(btrim(p_reason),'') IS NULL THEN
    RAISE EXCEPTION 'Audit reason required' USING ERRCODE='BZ301';
  END IF;
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id) FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ114';
  END IF;
  WITH removed AS (
    DELETE FROM mailbox_delegates md
    WHERE md.mailbox_id = p_mailbox_id
      AND md.user_id = p_grantee_user_id
      AND EXISTS (SELECT 1 FROM mailboxes
                   WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id))
    RETURNING md.permission
  )
  SELECT jsonb_agg(permission) INTO v_removed FROM removed;

  IF v_removed IS NULL THEN
    IF NOT EXISTS (SELECT 1 FROM mailboxes
                    WHERE id = p_mailbox_id AND user_id IS NULL
                      AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id)) THEN
      RAISE EXCEPTION 'Mailbox not found'
        USING ERRCODE = 'BZ114',
              HINT = jsonb_build_object('type','sharing_not_owner',
                                        'mailbox_id', p_mailbox_id)::TEXT;
    END IF;
    RETURN;  -- administrator, nothing to revoke: idempotent
  END IF;

  -- D8: one immutable audit row per revoke, tier core.
  PERFORM audit_write(
    p_actor_user_id, 'mailbox_delegate_revoked', 'mailbox_delegate', p_mailbox_id,
    jsonb_build_object('mailbox_id', p_mailbox_id,
                       'grantee_user_id', p_grantee_user_id,
                       'permissions', v_removed),
    NULL,
    NULL, p_reason, 'core');
  PERFORM public.emit_scope_revoked(
    p_grantee_user_id, 'mailbox', p_mailbox_id, 'delegate_revoked', NULL
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.mail_attachment_readable(
  p_sha text, p_user_id bigint, p_mailbox_id bigint
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1 FROM public.message_attachments ma
    JOIN public.messages m ON (m.id, m.received_at) = (ma.message_id, ma.received_at)
    JOIN public.mailboxes mb ON mb.id = m.mailbox_id
    JOIN public.users actor ON actor.id = p_user_id AND actor.enabled
    WHERE mb.id = p_mailbox_id AND ma.blob_sha256 = p_sha
      AND NOT m.is_deleted AND mb.enabled AND public.mailbox_lifecycle_access_allowed(mb.id)
      AND (mb.user_id = p_user_id OR EXISTS (
        SELECT 1 FROM public.mailbox_delegates md
        WHERE md.mailbox_id = mb.id AND md.user_id = p_user_id
          AND md.permission IN ('read','send_as','send_on_behalf','full_access')
      ))
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.mail_source_fingerprint(
  p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz, p_reply_header text
) RETURNS text LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
SELECT encode(sha256(convert_to(jsonb_build_array(m.id,extract(epoch FROM m.received_at),
  m.mailbox_id,m.message_id,m.from_addr,m.subject,m.to_addrs,m.cc_addrs,m.bcc_addrs,
  p_reply_header,m.references_hdr,m.body_text,m.body_html,m.crypto_type,m.raw_ref,m.has_attachments,
  (SELECT jsonb_agg(jsonb_build_array(a.blob_sha256,a.filename,a.content_type,
     a.content_id,a.disposition,a.size_bytes) ORDER BY a.id)
     FROM public.message_attachments a WHERE a.message_id=m.id AND a.received_at=m.received_at)
)::text,'UTF8')),'hex')
FROM public.messages m WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id
  AND m.received_at=p_received_at AND NOT m.is_deleted
$$;

CREATE OR REPLACE FUNCTION public.mail_source_fingerprint(
  p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz
) RETURNS text LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
SELECT public.mail_source_fingerprint(m.mailbox_id,m.id,m.received_at,m.in_reply_to)
FROM public.messages m WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id
  AND m.received_at=p_received_at AND NOT m.is_deleted
$$;

CREATE OR REPLACE FUNCTION public.mail_policy_fingerprint(
  p_mailbox_id bigint
) RETURNS text LANGUAGE sql STABLE SECURITY INVOKER
SET timezone = 'UTC' SET search_path = pg_catalog, public AS $$
SELECT encode(sha256(convert_to(jsonb_build_array(
  current_setting('app.skip_rules',true) IS NOT DISTINCT FROM 'true',
  current_setting('app.skip_dlp',true) IS NOT DISTINCT FROM 'true',
  (SELECT jsonb_agg(to_jsonb(f) ORDER BY f.key) FROM public.feature_toggles f
    WHERE f.key IN ('feature.dlp','approval.mail_external')),
  (SELECT jsonb_agg(to_jsonb(dp) ORDER BY dp.priority,dp.id)
     FROM public.dlp_policies dp WHERE dp.enabled
       AND (dp.domain_id IS NULL OR dp.domain_id=mb.domain_id)
       AND (dp.applies_to_all OR EXISTS (SELECT 1 FROM public.dlp_policy_targets t
         WHERE t.policy_id=dp.id AND t.mailbox_id=p_mailbox_id))),
  (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.priority,r.id) FROM public.rules r
    WHERE r.enabled AND r.is_transport_rule AND r.run_on IN ('server','both')),
  (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.priority,a.id) FROM public.approval_policies a
    WHERE a.enabled AND a.consumer_type='mail.external_send')
)::text,'UTF8')), 'hex')
FROM public.mailboxes mb WHERE mb.id=p_mailbox_id
$$;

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
      AND ((v_mode='send_as' AND v_shared IS NOT NULL AND d.permission IN ('send_as','full_access'))
        OR (v_mode='send_on_behalf' AND v_behalf AND d.permission='send_on_behalf'))
    ORDER BY (d.permission=v_mode) DESC LIMIT 1;
    IF v_grant.grant_instance IS NULL OR (v_personal IS NULL AND v_box.delegated_sent_policy <> 'shared_only') THEN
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

CREATE OR REPLACE FUNCTION public.mail_render_wire(
  p_raw text, p_identity jsonb
) RETURNS text LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_sep text := substring(p_raw FROM E'\\r?\\n\\r?\\n');
  v_at integer := strpos(p_raw,v_sep);
  v_line text;
  v_drop boolean := false;
  v_header text;
BEGIN
  IF v_sep IS NULL THEN
    RAISE EXCEPTION 'Unverified delegated wire' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  v_header := 'From: "'||replace(replace(public.email_header_value(p_identity->>'wire_from_name'),
    chr(92),chr(92)||chr(92)),'"',chr(92)||'"')||'" <'||public.email_header_value(p_identity->>'wire_from')||E'>\r\n';
  IF p_identity->>'sender_addr' IS NOT NULL THEN
    v_header := v_header||'Sender: '||public.email_header_value(p_identity->>'sender_addr')||E'\r\n';
  END IF;
  FOREACH v_line IN ARRAY string_to_array(replace(left(p_raw,v_at-1),E'\r\n',E'\n'),E'\n') LOOP
    IF v_line ~ E'[\r\n]' THEN
      RAISE EXCEPTION 'Invalid wire header' USING ERRCODE='BZ301';
    END IF;
    IF v_line !~ '^[[:blank:]]' THEN
      v_drop := v_line ~* '^(from|sender|bcc|resent-[^:]*|return-path|disposition-notification-to)[[:blank:]]*:';
    END IF;
    IF NOT v_drop THEN v_header := v_header||v_line||E'\r\n'; END IF;
  END LOOP;
  RETURN v_header||E'\r\n'||substr(p_raw,v_at+length(v_sep));
END;
$$;

CREATE OR REPLACE FUNCTION public.mail_deliver_attributed(
  p_held_group       BIGINT,
  p_expected_member  BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_from_name       TEXT,
  p_rcpt_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs       JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_sent_at         TIMESTAMPTZ,
  p_spf_result      TEXT,
  p_dkim_result     TEXT,
  p_dmarc_result    TEXT,
  p_spam_score      REAL,
  p_spam_headers    JSONB,
  p_vote_response   TEXT,
  p_crypto_type     TEXT,
  p_is_external       BOOL,
  p_sender_display_name TEXT,
  p_is_name_spoof     BOOL,
  p_depth           INT,
  p_list_id         TEXT,
  p_smime_status        TEXT,
  p_smime_signer_email  TEXT,
  p_smime_signer_cn     TEXT,
  p_smime_issuer_cn     TEXT,
  p_is_encrypted        BOOLEAN, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  -- Attachment-metadata source: the sender's own message (draft id + its
  -- received_at) to copy message_attachments rows FROM, onto THIS delivered
  -- copy's own (message_id, received_at) key. NULL for callers with no such
  -- source (genuine external-inbound SMTP — no prior message_attachments rows
  -- exist to copy from; vacation auto-reply / NDR / DSN system messages).
  p_source_message_id   BIGINT,
  p_source_received_at  TIMESTAMPTZ,
  p_source_mailbox_id bigint,
  p_sender_addr text
) RETURNS BIGINT SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_mailbox         RECORD;
  v_folder_id       BIGINT;
  v_inbox_tag_id    BIGINT;
  v_spam_tag_id     BIGINT;
  v_message_id      BIGINT;
  v_received_at     TIMESTAMPTZ;
  v_thread_id       TEXT;
  v_imap_uid        BIGINT;
  v_spam_threshold  REAL := 5.0;
  v_member          RECORD;
  v_vacation        RECORD;
  v_domain          TEXT;
  v_is_local        BOOL;
  v_sender_is_internal BOOL;
  v_send_reply      BOOL;
  v_reply_text      TEXT;
  v_reply_html      TEXT;
  v_is_muted        BOOL := FALSE;
  v_muted_tag_id    BIGINT;
  v_is_first_time   BOOL := TRUE;
  v_group_id        BIGINT;
  v_delivered_id    BIGINT;
  v_member_copy     BIGINT;
BEGIN
  -- 1. Resolve the target mailbox (alias → mailbox, or direct mailbox email)
  SELECT mb.* INTO v_mailbox
  FROM mailboxes mb
  JOIN aliases a ON a.mailbox_id = mb.id
  WHERE lower(a.email) = lower(p_rcpt_addr)
    AND mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';

  IF v_mailbox.id IS NULL THEN
    -- lower(email) match, index-backed by mailboxes_email_lower_idx: a mailbox
    -- stored with any uppercase (the unique index is on lower(email), so mixed
    -- case is allowed) must still be deliverable — case-sensitive '=' left such
    -- addresses silently undeliverable.
    SELECT * INTO v_mailbox FROM mailboxes
    WHERE lower(email) = lower(p_rcpt_addr)
      AND mailbox_lifecycle_delivery_mode(id) <> 'rejecting';
  END IF;

  IF v_mailbox.id IS NULL THEN
    v_domain := split_part(p_rcpt_addr, '@', 2);
    SELECT mb.* INTO v_mailbox
    FROM mailboxes mb
    JOIN domains d ON d.catch_all_mailbox_id = mb.id
    WHERE lower(d.name) = lower(v_domain)
      AND mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';
  END IF;

  IF v_mailbox.id IS NULL THEN
    RAISE EXCEPTION 'no mailbox for %', p_rcpt_addr
      USING ERRCODE = 'BZ007', HINT = jsonb_build_object('type', 'no_mailbox', 'rcpt', p_rcpt_addr)::TEXT;
  END IF;

  -- Cycle guard: abort if recursion depth exceeds 10 (max nested groups).
  IF p_depth > 10 THEN
    RAISE EXCEPTION 'delivery_loop: distribution group nesting exceeded max depth';
  END IF;

  -- 1a. Distribution group expansion (detected via satellite table, not type enum)
  SELECT id INTO v_group_id FROM distribution_groups WHERE mailbox_id = v_mailbox.id;

  IF p_held_group IS NOT NULL AND
     ((p_expected_member IS NULL AND v_group_id IS DISTINCT FROM p_held_group)
      OR (p_expected_member IS NOT NULL AND v_mailbox.id IS DISTINCT FROM p_expected_member)) THEN
    RAISE EXCEPTION 'held group delivery target changed' USING ERRCODE = 'BZ108';
  END IF;

  IF v_group_id IS NOT NULL THEN
    FOR v_member IN
      SELECT m.mailbox_id AS id FROM expand_group(v_group_id) m ORDER BY m.mailbox_id
    LOOP
      -- Per-member subtransaction: one member's over-quota (BZ001) / no-mailbox (BZ007)
      -- must NOT roll back delivery to the whole list (a 300-10,000-user static list
      -- almost always has one over-quota or disabled member). Skip + WARN the failing
      -- member; the rest still receive. expand_group already filters disabled/receive-
      -- disabled members, so the common residual failure here is over-quota.
      BEGIN
        -- Deliver individually to each member's primary email
        v_member_copy := public.mail_deliver_attributed(
          p_held_group, v_member.id,
          p_raw_ref, p_message_id, p_from_addr, p_from_name,
          (SELECT email FROM mailboxes WHERE id = v_member.id),
          p_to_addrs, p_cc_addrs, '[]'::JSONB, p_subject,
          p_in_reply_to, p_references_hdr, p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, p_sent_at,
          p_spf_result, p_dkim_result, p_dmarc_result,
          p_spam_score, p_spam_headers,
          p_vote_response, p_crypto_type,
          p_is_external, p_sender_display_name, p_is_name_spoof,
          p_depth + 1, p_list_id,
          p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn,
          -- SP1: thread encrypted-at-rest flag through to each member copy. Omitting it
          -- defaulted FALSE → members kept CLEARTEXT body cols even when the send was
          -- encrypted (raw_ref ciphertext but plaintext-at-rest body cache leak).
          p_is_encrypted => p_is_encrypted,
          -- Thread the attachment-metadata source through group fan-out too, so a
          -- distribution-group send with attachments doesn't regress the same way.
          p_source_message_id => p_source_message_id,
          p_source_received_at => p_source_received_at,
          p_source_mailbox_id => p_source_mailbox_id, p_sender_addr => p_sender_addr
        );
        IF v_member_copy IS NOT NULL THEN
          v_delivered_id := v_member_copy;
        END IF;
      EXCEPTION WHEN OTHERS THEN
        RAISE WARNING 'distribution group % fan-out: delivery to member % skipped: %',
          v_group_id, v_member.id, SQLERRM;
      END;
    END LOOP;
    -- Keep ordinary group delivery's NULL result. Only moderation consumes
    -- a surviving leaf copy as evidence, never a group mailbox ID.
    RETURN CASE WHEN p_held_group IS NOT NULL THEN v_delivered_id END;
  END IF;

  -- Canonical lock order: mailboxes FOR UPDATE before check_quota()/tags/messages/journal.
  PERFORM 1 FROM mailboxes WHERE id = v_mailbox.id FOR UPDATE;

  -- 2. Quota check (advisory early-exit; atomic enforcement at step 7b)
  IF NOT check_quota(v_mailbox.id, p_size_bytes) THEN
    RAISE EXCEPTION 'mailbox % is over quota', v_mailbox.id
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  -- 3. Spam threshold
  SELECT (value #>> '{}')::REAL INTO v_spam_threshold
  FROM system_config WHERE key = 'spam_threshold';
  v_spam_threshold := coalesce(v_spam_threshold, 5.0);

  -- 4. Target tag (Inbox or Spam) — tag system with exclusivity
  v_inbox_tag_id := get_tag_id('Inbox', v_mailbox.id);
  v_spam_tag_id  := get_tag_id('Spam', v_mailbox.id);

  IF v_inbox_tag_id IS NULL THEN
    RAISE EXCEPTION 'mailbox % has no Inbox tag', v_mailbox.id
      USING ERRCODE = 'BZ008', HINT = jsonb_build_object('type', 'missing_inbox', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  IF v_mailbox.spam_folder_enabled
    AND p_spam_score IS NOT NULL
    AND p_spam_score >= v_spam_threshold THEN
    v_folder_id := COALESCE(v_spam_tag_id, v_inbox_tag_id);
  ELSE
    v_folder_id := v_inbox_tag_id;
  END IF;

  -- 5. Thread ID
  v_thread_id := compute_thread_id(p_message_id, p_in_reply_to, p_references_hdr, v_mailbox.id);

  -- 5b. First-time sender check (skip if feature toggle disabled)
  -- is_first_time defaults to TRUE; set to FALSE if a prior message from
  -- the same from_addr exists in this mailbox.
  IF current_setting('app.skip_external_sender_first_time', true) IS DISTINCT FROM 'true' THEN
    -- messages.from_addr is stored case-preserved (the gateway does not lowercase it),
    -- so compare case-insensitively. Comparing stored case vs lower(p_from_addr) made
    -- every message from a mixed-case sender (e.g. John.Doe@Example.com) look first-time,
    -- firing the external-sender banner every time and defeating its purpose.
    v_is_first_time := NOT EXISTS(
      SELECT 1 FROM messages
      WHERE mailbox_id = v_mailbox.id
        AND lower(from_addr) = lower(p_from_addr)
      LIMIT 1
    );
  END IF;

  -- 5a. Mute / Ignore Conversation (Gmail "Mute"): a muted thread carries the
  -- Muted tag on ≥1 of its messages, applied via Email/set or the mute_thread
  -- rule action in rule_engine.sql. A reply to such a thread skips the Inbox
  -- (auto-archived — step 7 tags it Muted only, no Inbox location), so the
  -- conversation stays quiet but remains in All Mail / search.
  v_muted_tag_id := get_tag_id('Muted', v_mailbox.id);
  IF v_muted_tag_id IS NOT NULL THEN
    v_is_muted := EXISTS(
      SELECT 1 FROM message_tags mt
      JOIN tags t ON t.id = mt.tag_id
      JOIN messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
      WHERE m.thread_id = v_thread_id
        AND m.mailbox_id = v_mailbox.id
        AND t.name = 'Muted'
    );

    -- Breakout: an explicit To/Cc recipient overrides the mute (the reply is
    -- directed at this user, so it should reach the Inbox).
    IF v_is_muted AND EXISTS (
      SELECT 1 FROM jsonb_array_elements(COALESCE(p_to_addrs, '[]'::jsonb)) AS elem
      WHERE lower(btrim(elem->>'email')) = lower(btrim(p_rcpt_addr))
      UNION ALL
      SELECT 1 FROM jsonb_array_elements(COALESCE(p_cc_addrs, '[]'::jsonb)) AS elem
      WHERE lower(btrim(elem->>'email')) = lower(btrim(p_rcpt_addr))
    ) THEN
      v_is_muted := FALSE;
    END IF;
  END IF;

  -- 6. IMAP UID
  v_imap_uid := next_imap_uid_for_tag(v_folder_id);

  -- 7. Insert message (folder_id kept for backward compat, synced by primary tag trigger)
  INSERT INTO messages (
    mailbox_id, folder_id,
    message_id, subject, from_addr, from_name,
    to_addrs, cc_addrs, bcc_addrs,
    in_reply_to, references_hdr,
    body_text, body_html,
    size_bytes, has_attachments,
    thread_id, raw_ref, sent_at,
    spf_result, dkim_result, dmarc_result,
    spam_score, spam_headers,
    vote_response, crypto_type,
    is_external, sender_display_name, sender_addr, is_name_spoof, is_first_time,
    imap_uid, imap_modseq,
    held, received_at,
    list_id,
    smime_status, smime_signer_email, smime_signer_cn, smime_issuer_cn
  ) VALUES (
    v_mailbox.id, v_folder_id,
    p_message_id, p_subject, p_from_addr, p_from_name,
    p_to_addrs, p_cc_addrs, '[]'::JSONB,
    p_in_reply_to, p_references_hdr,
    -- SP1 encrypted-at-rest: store NO cleartext for the encrypted recipient copy.
    -- raw_ref carries the ciphertext; the FTS trigger blanks body_tsv from a NULL
    -- body_text. subject stays (S/MIME headers are unencrypted).
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_text END,
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_html END,
    p_size_bytes, p_has_attachments,
    v_thread_id, p_raw_ref, p_sent_at,
    p_spf_result, p_dkim_result, p_dmarc_result,
    p_spam_score, p_spam_headers,
    -- SP1: tie the at-rest crypto discriminator to the SAME flag that nulls the
    -- body cols (p_is_encrypted) so they can never diverge. Without this the
    -- encrypted recipient copy stored body=NULL but crypto_type=NULL, and the
    -- decrypt-on-read gate (mail_decrypt.go: cryptoType=='smime-encrypted') +
    -- the V029 FTS guard both silently skipped it → blank, unreadable mail.
    -- When NOT encrypted, preserve the inbound-detected p_crypto_type.
    p_vote_response, CASE WHEN p_is_encrypted THEN 'smime-encrypted' ELSE p_crypto_type END,
    p_is_external, p_sender_display_name, p_sender_addr, p_is_name_spoof, v_is_first_time,
    v_imap_uid, COALESCE(v_mailbox.jmap_email_state, 0) + 2,
    v_mailbox.litigation_hold, now(),
    normalize_list_id(p_list_id),
    p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn
  ) RETURNING id, received_at INTO v_message_id, v_received_at;

  -- 7a. Add tag (trigger enforces location exclusivity and updates counters)
  IF v_is_muted THEN
    -- No location tag → All Mail only; add Muted label for tracking
    PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Muted', v_mailbox.id, 'deliver', FALSE);
  ELSE
    PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ,
      CASE WHEN v_folder_id = v_spam_tag_id THEN 'Spam' ELSE 'Inbox' END,
      v_mailbox.id, 'deliver', TRUE);

    -- Focused/Other split: only for a message that actually landed in Inbox
    -- (not Spam). classify_focus (deterministic, first-match-wins) decides; a
    -- TRUE verdict adds the 'Other' tag (absence = Focused). The Other tag's
    -- counters come free from the message_tags counter trigger.
    IF v_folder_id = v_inbox_tag_id
       AND classify_focus(v_mailbox.id, p_from_addr, p_is_external, v_is_first_time, p_list_id) THEN
      PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Other', v_mailbox.id, 'deliver', FALSE);
    END IF;
  END IF;

  -- 7a2. Copy attachment metadata (message_attachments rows) from the source
  -- message (the sender's own draft) onto THIS delivered copy's own (message_id,
  -- received_at) key. jmap_email_get / message_to_jmap_email project attachments
  -- and inlineImages by joining message_attachments on (message_id, received_at)
  -- per copy — without this, a locally-delivered copy (send() → deliver() for a
  -- local recipient) carried has_attachments=TRUE but zero message_attachments
  -- rows: Email/get showed attachments:[] / inlineImages:null and cid: images
  -- rendered as raw text. Mirrors the copy jmap_email_submission_set already does
  -- onto the SENT copy. p_source_message_id is NULL for callers with nothing to
  -- copy from (see the parameter's doc comment above).
  IF p_source_message_id IS NOT NULL AND p_has_attachments THEN
    INSERT INTO message_attachments
      (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
    SELECT v_message_id, v_received_at, ma.blob_sha256, ma.content_type, ma.filename,
           ma.content_id, ma.disposition, ma.size_bytes
    FROM message_attachments ma
    WHERE ma.message_id = p_source_message_id AND ma.received_at = p_source_received_at
      AND EXISTS (SELECT 1 FROM public.messages src WHERE src.id=ma.message_id
        AND src.received_at=ma.received_at AND src.mailbox_id=p_source_mailbox_id);
  END IF;

  -- 7b. Atomic quota enforcement (serialized via row lock, prevents TOCTOU race)
  UPDATE mailboxes
  SET used_bytes = used_bytes + p_size_bytes
  WHERE id = v_mailbox.id
    AND used_bytes + p_size_bytes <= quota_bytes;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'mailbox % is over quota (needed % bytes, available %)',
      v_mailbox.id, p_size_bytes,
      (SELECT quota_bytes - used_bytes FROM mailboxes WHERE id = v_mailbox.id)
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  -- 7c. Domain-level quota enforcement
  DECLARE
    v_domain_quota BIGINT;
    v_domain_used  BIGINT;
  BEGIN
    SELECT d.quota_bytes, COALESCE(SUM(mb.used_bytes), 0) + p_size_bytes
    INTO v_domain_quota, v_domain_used
    FROM domains d
    LEFT JOIN mailboxes mb ON mb.domain_id = d.id
    WHERE d.id = v_mailbox.domain_id
    GROUP BY d.id, d.quota_bytes;

    IF v_domain_quota IS NOT NULL AND v_domain_used > v_domain_quota THEN
      RAISE EXCEPTION 'domain % is over quota (needed % bytes, available %)',
        v_mailbox.domain_id, p_size_bytes,
        v_domain_quota - v_domain_used + p_size_bytes
        USING ERRCODE = 'BZ009', HINT = jsonb_build_object('type', 'domain_over_quota', 'domain_id', v_mailbox.domain_id)::TEXT;
    END IF;
  END;

  -- 8. Rules (test-isolation GUC only; feature.rules_engine retired in V311)
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    PERFORM apply_rules(v_message_id, now()::TIMESTAMPTZ, v_mailbox.id, 'server');
  END IF;

  -- 10. Retention + journal (best-effort: journal failure must not abort delivery;
  --     skip tag_retention if a delivery rule 'discard'ed the message at step 8).
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true'
     AND EXISTS (
       SELECT 1 FROM messages
        WHERE id = v_message_id AND received_at = v_received_at AND mailbox_id = v_mailbox.id
     ) THEN
    PERFORM tag_retention(v_message_id, v_received_at, v_mailbox.id);
  END IF;
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    BEGIN
      PERFORM journal_if_policy_matches(
        p_message_id, p_from_addr, p_rcpt_addr, p_raw_ref,
        v_mailbox.domain_id, 'inbound'
      );
    EXCEPTION WHEN OTHERS THEN
      -- Journal enqueue failure is logged but does not block delivery.
      NULL;
    END;
  END IF;

  -- 11. Vacation auto-reply (test-isolation GUC only; feature.vacation retired in V311)
  IF current_setting('app.skip_vacation', true) IS DISTINCT FROM 'true' THEN
    SELECT * INTO v_vacation FROM vacation_settings
    WHERE mailbox_id = v_mailbox.id
      AND enabled = TRUE
      AND (start_date IS NULL OR start_date <= CURRENT_DATE)
      AND (end_date IS NULL OR end_date >= CURRENT_DATE);

    -- RFC 3834: never auto-reply to spam, mailing-list traffic, or a null/empty
    -- return-path. Auto-replying to spam (almost always a forged third party) is
    -- backscatter that gets the server blacklisted; list mail must not be answered;
    -- an empty Return-Path means a bounce/null sender. v_folder_id = v_spam_tag_id
    -- catches the spam-foldered case; the p_spam_score check also catches a high-spam
    -- message that stayed in Inbox because spam_folder_enabled is off.
    IF v_vacation.mailbox_id IS NOT NULL
       AND v_folder_id IS DISTINCT FROM v_spam_tag_id
       AND NOT (p_spam_score IS NOT NULL AND p_spam_score >= v_spam_threshold)
       AND p_list_id IS NULL
       AND p_from_addr IS NOT NULL AND p_from_addr <> '' THEN
    -- Rate limit: one reply per sender per day
    IF NOT EXISTS (
      SELECT 1 FROM vacation_replies
      WHERE sender_email = lower(p_from_addr)
        AND mailbox_id = v_mailbox.id
        AND replied_at > now() - interval '1 day'
    ) THEN
      -- Sender locality (independent of the legacy only_contacts gate): a sender is
      -- internal when their address is a local mailbox or on a local domain.
      v_domain := split_part(lower(p_from_addr), '@', 2);
      SELECT EXISTS(SELECT 1 FROM mailboxes WHERE email = lower(p_from_addr))
          OR EXISTS(SELECT 1 FROM domains WHERE lower(name) = v_domain AND is_local)
        INTO v_sender_is_internal;

      -- Decide whether to reply at all.
      v_send_reply := TRUE;

      -- Legacy only_contacts gate: when set, never reply to non-local senders.
      IF v_vacation.only_contacts AND NOT v_sender_is_internal THEN
        v_send_reply := FALSE;
      END IF;

      -- A5 external-audience gate (only applies to EXTERNAL senders):
      --   'none'     → never auto-reply to external senders
      --   'contacts' → reply only when the sender is in the OWNER's address book
      --   'all'      → reply to every external sender
      IF v_send_reply AND NOT v_sender_is_internal THEN
        IF v_vacation.external_audience = 'none' THEN
          v_send_reply := FALSE;
        ELSIF v_vacation.external_audience = 'contacts' THEN
          v_send_reply := EXISTS (
            SELECT 1
            FROM contacts c
            JOIN addressbooks ab ON ab.id = c.addressbook_id
            WHERE ab.mailbox_id = v_mailbox.id
              AND EXISTS (
                SELECT 1 FROM jsonb_array_elements(c.emails) e
                WHERE lower(e->>'address') = lower(p_from_addr)
              )
          );
        END IF;
        -- 'all' leaves v_send_reply = TRUE.
      END IF;

      IF v_send_reply THEN
        -- Body selection: external sender uses the external body when present;
        -- internal senders (and a blank external body) fall back to the internal body.
        IF v_sender_is_internal OR v_vacation.body_external IS NULL THEN
          v_reply_text := COALESCE(v_vacation.body_text, '');
          v_reply_html := COALESCE(v_vacation.body_html, v_vacation.body_text);
        ELSE
          v_reply_text := COALESCE(v_vacation.body_external, '');
          v_reply_html := COALESCE(v_vacation.body_external_html, v_vacation.body_external);
        END IF;

        PERFORM send(
          NULL, v_mailbox.id, 'internal://vacation-reply',
          '<vacation-' || v_mailbox.id || '-' || extract(epoch from now())::bigint || '@mailserver>',
          v_mailbox.email,
          jsonb_build_array(jsonb_build_object('email', lower(p_from_addr))),
          '[]'::jsonb, '[]'::jsonb,
          coalesce(v_vacation.subject, 'Out of office'),
          p_message_id, '',
          v_reply_text,
          v_reply_html,
          0, FALSE, NULL
        );

        INSERT INTO vacation_replies (sender_email, mailbox_id, vacation_start, replied_at)
        VALUES (lower(p_from_addr), v_mailbox.id, COALESCE(v_vacation.start_date, CURRENT_DATE), now())
        ON CONFLICT (sender_email, mailbox_id, vacation_start) DO UPDATE SET replied_at = now();
      END IF;
    END IF;
  END IF;
  END IF; -- app.skip_vacation

  -- 12. Trace
  PERFORM trace(p_message_id, 'received', p_from_addr, p_rcpt_addr,
    NULL, jsonb_build_object('mailbox_id', v_mailbox.id, 'spam_score', p_spam_score));

  -- 13. Notify & 14. Push intent: skip if an inbound rule 'discard'ed the message
  --     at step 8 (delete_draft_message already emitted the precise 'destroyed' delta).
  IF EXISTS (
    SELECT 1 FROM messages
     WHERE id = v_message_id
       AND received_at = v_received_at
       AND mailbox_id = v_mailbox.id
  ) THEN
    PERFORM notify_state_change(v_mailbox.id, v_folder_id, v_message_id, 'created');

    -- 14. Push intent (QoL #9): enqueue for the mail-push worker when the feature is
    -- ON, the message did not land in Spam, and the thread isn't muted. The worker
    -- (pushjobs) re-checks push_should_notify (prefs / VIP / DND) before dispatching
    -- — this is only the cheap in-txn enqueue. Idempotent per delivered row via
    -- UNIQUE (mailbox_id, message_id).
    IF v_folder_id IS DISTINCT FROM v_spam_tag_id
       AND NOT v_is_muted THEN
      INSERT INTO push_intents (mailbox_id, message_id, received_at)
      VALUES (v_mailbox.id, v_message_id, v_received_at)
      ON CONFLICT (mailbox_id, message_id) DO NOTHING;
    END IF;
  ELSIF p_held_group IS NOT NULL THEN
    RETURN NULL; -- discarded by an inbound rule
  END IF;

  RETURN v_message_id;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.deliver_internal(
  p_held_group       BIGINT,
  p_expected_member  BIGINT,
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_from_name       TEXT,
  p_rcpt_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs       JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_sent_at         TIMESTAMPTZ,
  p_spf_result      TEXT,
  p_dkim_result     TEXT,
  p_dmarc_result    TEXT,
  p_spam_score      REAL,
  p_spam_headers    JSONB,
  p_vote_response   TEXT DEFAULT NULL,
  p_crypto_type     TEXT DEFAULT NULL,
  p_is_external       BOOL DEFAULT FALSE,
  p_sender_display_name TEXT DEFAULT NULL,
  p_is_name_spoof     BOOL DEFAULT FALSE,
  p_depth           INT DEFAULT 0,
  p_list_id         TEXT DEFAULT NULL,
  p_smime_status        TEXT DEFAULT NULL,
  p_smime_signer_email  TEXT DEFAULT NULL,
  p_smime_signer_cn     TEXT DEFAULT NULL,
  p_smime_issuer_cn     TEXT DEFAULT NULL,
  p_is_encrypted        BOOLEAN DEFAULT FALSE, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  -- Attachment-metadata source: the sender's own message (draft id + its
  -- received_at) to copy message_attachments rows FROM, onto THIS delivered
  -- copy's own (message_id, received_at) key. NULL for callers with no such
  -- source (genuine external-inbound SMTP — no prior message_attachments rows
  -- exist to copy from; vacation auto-reply / NDR / DSN system messages).
  p_source_message_id   BIGINT DEFAULT NULL,
  p_source_received_at  TIMESTAMPTZ DEFAULT NULL
) RETURNS BIGINT AS $$
DECLARE
  v_source_mailbox_id bigint;
BEGIN
  IF p_source_message_id IS NOT NULL THEN
    SELECT mailbox_id INTO v_source_mailbox_id FROM public.messages
    WHERE id=p_source_message_id AND received_at=p_source_received_at;
  END IF;
  RETURN public.mail_deliver_attributed(
    p_held_group, p_expected_member, p_raw_ref, p_message_id,
    p_from_addr, p_from_name, p_rcpt_addr, p_to_addrs,
    p_cc_addrs, p_bcc_addrs, p_subject, p_in_reply_to,
    p_references_hdr, p_body_text, p_body_html, p_size_bytes,
    p_has_attachments, p_sent_at, p_spf_result, p_dkim_result,
    p_dmarc_result, p_spam_score, p_spam_headers, p_vote_response,
    p_crypto_type, p_is_external, p_sender_display_name, p_is_name_spoof,
    p_depth, p_list_id, p_smime_status, p_smime_signer_email,
    p_smime_signer_cn, p_smime_issuer_cn, p_is_encrypted, p_source_message_id,
    p_source_received_at,
    v_source_mailbox_id, NULL);
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.mail_outbound_evaluate(
  p_user_id bigint, p_mailbox_id bigint, p_snapshot jsonb, p_phase text
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_msg public.messages%ROWTYPE;
  v_rule public.rules%ROWTYPE;
  v_action jsonb;
  v_params jsonb;
  v_addr text;
  v_forward jsonb := '[]';
  v_headers jsonb := '{}';
  v_footer text;
  v_deadline timestamptz := clock_timestamp() + interval '500 milliseconds';
BEGIN
  IF p_snapshot#>>'{authority,actor_user_id}' IS DISTINCT FROM p_user_id::text
     OR p_snapshot#>>'{authority,submission_mailbox_id}' IS DISTINCT FROM p_mailbox_id::text
     OR p_phase NOT IN ('prepare','schedule','dispatch','approval_replay') THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  v_msg := jsonb_populate_record(NULL::public.messages,p_snapshot);
  v_msg.mailbox_id := p_mailbox_id;
  v_msg.is_draft := false;
  v_msg.is_deleted := false;
  v_msg.received_at := now();
  IF jsonb_typeof(v_msg.to_addrs) IS DISTINCT FROM 'array'
     OR jsonb_typeof(v_msg.cc_addrs) IS DISTINCT FROM 'array'
     OR jsonb_typeof(v_msg.bcc_addrs) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'Invalid envelope' USING ERRCODE='BZ301';
  END IF;
  FOR v_rule IN SELECT r.* FROM public.rules r WHERE r.enabled AND r.is_transport_rule
    AND r.run_on IN ('server','both') ORDER BY r.priority,r.id
  LOOP
    IF clock_timestamp()>v_deadline THEN
      RAISE EXCEPTION 'Rule evaluation timed out' USING ERRCODE='57014';
    END IF;
    CONTINUE WHEN public.rule_conditions_match(v_msg,v_rule.conditions,NULL) IS NOT TRUE;
    FOR v_action IN SELECT value FROM jsonb_array_elements(v_rule.actions) LOOP
      v_params := v_action->'params';
      v_addr := lower(btrim(v_params->>'address'));
      IF v_action->>'type' IN ('bcc','redirect','forward_to')
         AND public.rule_forwarding_address_valid(v_params->'address') IS NOT TRUE THEN
        RAISE EXCEPTION 'Invalid transport recipient' USING ERRCODE='BZ005';
      END IF;
      CASE v_action->>'type'
        WHEN 'bcc' THEN
          IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(v_msg.to_addrs||v_msg.cc_addrs||v_msg.bcc_addrs)
              WHERE lower(btrim(value->>'email'))=v_addr) THEN
            v_msg.bcc_addrs := v_msg.bcc_addrs || jsonb_build_object('email',v_addr);
          END IF;
        WHEN 'redirect' THEN
          v_msg.to_addrs := jsonb_build_array(jsonb_build_object('email',v_addr));
          v_msg.cc_addrs := '[]';
          v_msg.bcc_addrs := '[]';
        WHEN 'forward_to' THEN
          v_forward := v_forward || jsonb_build_array(v_addr);
        WHEN 'add_header' THEN
          v_headers := v_headers || jsonb_build_object('X-Rule-'||v_rule.id,
            public.email_header_value(v_params->>'value'));
        WHEN 'append_footer' THEN
          v_footer := v_params->>'text';
          IF v_footer IS NULL OR v_msg.has_attachments OR v_msg.body_html IS NOT NULL THEN
            RAISE EXCEPTION 'Cannot rewrite prepared MIME' USING ERRCODE='BZ005';
          END IF;
          IF strpos(COALESCE(v_msg.body_text,''),v_footer)=0 THEN
            v_msg.body_text := COALESCE(v_msg.body_text,'')||E'\r\n\r\n'||v_footer;
          END IF;
        ELSE
          RAISE EXCEPTION 'Unsupported outbound action' USING ERRCODE='BZ005';
      END CASE;
    END LOOP;
    EXIT WHEN v_rule.stop_processing;
  END LOOP;
  IF (v_headers <> '{}' OR v_msg.body_text IS DISTINCT FROM p_snapshot->>'body_text')
     AND (v_msg.crypto_type IS NOT NULL OR strpos(v_msg.raw_ref,E'\r\n\r\n')=0) THEN
    RAISE EXCEPTION 'Cannot rewrite sealed MIME' USING ERRCODE='BZ005';
  END IF;
  IF v_msg.body_text IS DISTINCT FROM p_snapshot->>'body_text' THEN
    v_msg.raw_ref := split_part(v_msg.raw_ref,E'\r\n\r\n',1)||E'\r\n\r\n'||v_msg.body_text;
  END IF;
  FOR v_addr,v_footer IN SELECT key,value FROM jsonb_each_text(v_headers) LOOP
    v_msg.raw_ref := v_addr||': '||v_footer||E'\r\n'||v_msg.raw_ref;
  END LOOP;
  RETURN p_snapshot || jsonb_build_object('to_addrs',v_msg.to_addrs,'cc_addrs',v_msg.cc_addrs,
    'bcc_addrs',v_msg.bcc_addrs,'body_text',v_msg.body_text,'raw_ref',v_msg.raw_ref,
    'forward',v_forward,'spam_headers',v_headers);
END;
$$;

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
  v_raw := 'Message-ID: '||v_mid||E'\r\nDate: '||to_char(now(),'Dy, DD Mon YYYY HH24:MI:SS TZH')||E'00\r\n'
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

CREATE OR REPLACE FUNCTION mail_work_record_first_response(
  p_mailbox_id bigint,p_actor_user_id bigint,p_thread_id text,p_sent_message_id bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_work mail_thread_work%ROWTYPE; v_event_id uuid:=gen_random_uuid();
  v_before jsonb; v_after jsonb; v_seconds bigint; v_state bigint; v_display text;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM mailboxes WHERE id = p_mailbox_id AND user_id IS NULL) THEN
    RETURN jsonb_build_object('recorded', false, 'why', 'not_shared_mailbox');
  END IF;
  IF p_thread_id IS NULL OR octet_length(p_thread_id) NOT BETWEEN 1 AND 256 OR p_sent_message_id IS NULL THEN
    RAISE EXCEPTION 'invalid first-response evidence' USING ERRCODE='BZ301';
  END IF;
  IF p_actor_user_id IS NOT NULL AND NOT mail_work_can_collaborate(p_mailbox_id,p_actor_user_id) THEN
    RAISE EXCEPTION 'shared-mail response permission required' USING ERRCODE='BZ005';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM messages WHERE mailbox_id=p_mailbox_id AND id=p_sent_message_id
      AND thread_id=p_thread_id AND NOT is_draft AND NOT is_deleted) THEN
    RAISE EXCEPTION 'sent response evidence not found' USING ERRCODE='BZ007';
  END IF;
  SELECT * INTO v_work FROM mail_thread_work WHERE mailbox_id=p_mailbox_id AND thread_id=p_thread_id FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('recorded',false,'why','work_absent'); END IF;
  IF v_work.first_response_at IS NOT NULL THEN
    RETURN jsonb_build_object('recorded',false,'why','already_recorded','eventId',v_work.last_event_id);
  END IF;
  v_before:=to_jsonb(v_work)-ARRAY['mailbox_id'];
  v_seconds:=mail_work_business_seconds(v_work.first_activity_at,statement_timestamp(),v_work.sla_policy_snapshot);
  v_work.first_response_at:=statement_timestamp(); v_work.last_activity_at:=statement_timestamp();
  v_work.generation:=v_work.generation+1; v_work.last_event_id:=v_event_id;
  UPDATE mail_thread_work SET first_response_at=v_work.first_response_at,last_activity_at=v_work.last_activity_at,
    generation=v_work.generation,last_event_id=v_event_id WHERE mailbox_id=p_mailbox_id AND thread_id=p_thread_id;
  v_after:=(to_jsonb(v_work)-ARRAY['mailbox_id'])||jsonb_build_object('first_response_seconds',v_seconds);
  SELECT COALESCE(NULLIF(display_name,''),'System') INTO v_display FROM users WHERE id=p_actor_user_id;
  INSERT INTO mail_thread_work_events(id,mailbox_id,thread_id,generation,event_type,actor_user_id,
    actor_display_snapshot,before_state,after_state,reason)
  VALUES(v_event_id,p_mailbox_id,p_thread_id,v_work.generation,'first_response',p_actor_user_id,
    COALESCE(v_display,'System'),v_before,v_after,'First eligible shared-mail response submitted');
  INSERT INTO mail_work_outbox(event_id,consumer_kind,dedupe_key,payload)
  VALUES(v_event_id,'metric',v_event_id||':metric',jsonb_build_object('version',1,
    'mailboxId',p_mailbox_id::text,'threadId',p_thread_id,'eventId',v_event_id,
    'eventType','first_response','generation',v_work.generation::text,'recipientUserIds','[]'::jsonb));
  v_state:=notify_mailwork_state(p_mailbox_id,'work',p_thread_id,'updated');
  RETURN jsonb_build_object('recorded',true,'eventId',v_event_id,'state',v_state::text,
    'generation',v_work.generation::text,'businessSeconds',v_seconds);
END $$;

CREATE OR REPLACE FUNCTION mail_work_record_first_response(
  p_mailbox_id bigint,p_actor_user_id bigint,p_thread_id text,p_handoff_id uuid,
  p_audit_id bigint,p_audit_occurred_at timestamptz,p_canonical_mailbox_id bigint,
  p_canonical_message_id bigint,p_canonical_received_at timestamptz
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,public AS $$
DECLARE v_work mail_thread_work%ROWTYPE; v_event_id uuid:=gen_random_uuid();
  v_before jsonb; v_after jsonb; v_seconds bigint; v_state bigint; v_display text;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM mailboxes WHERE id = p_mailbox_id AND user_id IS NULL) THEN
    RETURN jsonb_build_object('recorded', false, 'why', 'not_shared_mailbox');
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.mailbox_audit_log a
    JOIN public.messages m ON m.mailbox_id=p_canonical_mailbox_id
      AND m.id=p_canonical_message_id AND m.received_at=p_canonical_received_at
      AND m.submission_handed_off AND NOT m.is_draft AND NOT m.is_deleted
    JOIN public.message_tags mt ON (mt.message_id,mt.received_at)=(m.id,m.received_at)
    JOIN public.tags t ON t.id=mt.tag_id AND t.mailbox_id=m.mailbox_id AND t.name='Sent'
    WHERE a.mailbox_id=p_mailbox_id AND a.actor_user_id=p_actor_user_id
      AND a.id=p_audit_id AND a.occurred_at=p_audit_occurred_at AND a.action='delegated_send'
      AND a.details->>'thread_id'=p_thread_id AND a.details->>'wire_message_id'=m.message_id
      AND a.details->>'handoff_id'=p_handoff_id::text AND a.message_id IS NOT DISTINCT FROM (a.details->>'shared_message_id')::bigint
      AND (a.details->>'canonical_message_id')::bigint=m.id
      AND a.details->>'canonical_mailbox_id'=m.mailbox_id::text
      AND (a.details->>'canonical_received_at')::timestamptz=m.received_at
  ) THEN
    RAISE EXCEPTION 'Invalid handoff evidence' USING ERRCODE='BZ007';
  END IF;
  SELECT * INTO v_work FROM mail_thread_work WHERE mailbox_id=p_mailbox_id AND thread_id=p_thread_id FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('recorded',false,'why','work_absent'); END IF;
  IF v_work.first_response_at IS NOT NULL THEN
    RETURN jsonb_build_object('recorded',false,'why','already_recorded','eventId',v_work.last_event_id);
  END IF;
  v_before:=to_jsonb(v_work)-ARRAY['mailbox_id'];
  v_seconds:=mail_work_business_seconds(v_work.first_activity_at,statement_timestamp(),v_work.sla_policy_snapshot);
  v_work.first_response_at:=statement_timestamp(); v_work.last_activity_at:=statement_timestamp();
  v_work.generation:=v_work.generation+1; v_work.last_event_id:=v_event_id;
  UPDATE mail_thread_work SET first_response_at=v_work.first_response_at,last_activity_at=v_work.last_activity_at,
    generation=v_work.generation,last_event_id=v_event_id WHERE mailbox_id=p_mailbox_id AND thread_id=p_thread_id;
  v_after:=(to_jsonb(v_work)-ARRAY['mailbox_id'])||jsonb_build_object('first_response_seconds',v_seconds);
  SELECT COALESCE(NULLIF(display_name,''),'System') INTO v_display FROM users WHERE id=p_actor_user_id;
  INSERT INTO mail_thread_work_events(id,mailbox_id,thread_id,generation,event_type,actor_user_id,
    actor_display_snapshot,before_state,after_state,reason)
  VALUES(v_event_id,p_mailbox_id,p_thread_id,v_work.generation,'first_response',p_actor_user_id,
    COALESCE(v_display,'System'),v_before,v_after,'First eligible shared-mail response submitted');
  INSERT INTO mail_work_outbox(event_id,consumer_kind,dedupe_key,payload)
  VALUES(v_event_id,'metric',v_event_id||':metric',jsonb_build_object('version',1,
    'mailboxId',p_mailbox_id::text,'threadId',p_thread_id,'eventId',v_event_id,
    'eventType','first_response','generation',v_work.generation::text,'recipientUserIds','[]'::jsonb));
  v_state:=notify_mailwork_state(p_mailbox_id,'work',p_thread_id,'updated');
  RETURN jsonb_build_object('recorded',true,'eventId',v_event_id,'state',v_state::text,
    'generation',v_work.generation::text,'businessSeconds',v_seconds);
END $$;

CREATE OR REPLACE FUNCTION webhook_mail_committed_publish(
  p_submission_mailbox_id bigint,
  p_message_mailbox_id bigint,
  p_message_pk bigint,
  p_message_received_at timestamptz,
  p_handoff_id uuid,
  p_event_type text,
  p_origin text,
  p_envelope_from text,
  p_envelope_to text,
  p_recipient_ordinal integer
) RETURNS TABLE(
  publication_enrolled boolean,
  subject_user_id bigint,
  subject_mailbox_id bigint
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,public AS $$
DECLARE
  v_message_id bigint;
  v_user_id bigint;
  v_mailbox_id bigint;
  v_event_id text;
BEGIN
  IF p_event_type='mail.received' THEN
    IF p_origin<>'smtp_inbound' OR p_recipient_ordinal<>1 THEN
      RAISE EXCEPTION 'unsupported received-mail publication origin'
        USING ERRCODE='BZ301';
    END IF;
  ELSIF p_event_type='mail.sent' THEN
    IF p_origin NOT IN ('smtp_submission','jmap_submission','approval_replay','scheduled_send')
       OR p_recipient_ordinal<1 OR p_recipient_ordinal>10000 THEN
      RAISE EXCEPTION 'unsupported sent-mail publication origin'
        USING ERRCODE='BZ301';
    END IF;
  ELSE
    RAISE EXCEPTION 'unsupported mail webhook event type'
      USING ERRCODE='BZ301';
  END IF;

  IF p_message_pk IS NULL OR p_envelope_from IS NULL OR p_envelope_to IS NULL
     OR octet_length(p_envelope_from)>4096 OR octet_length(p_envelope_to) NOT BETWEEN 1 AND 4096 THEN
    RAISE EXCEPTION 'invalid mail webhook publication payload'
      USING ERRCODE='BZ301';
  END IF;

  SELECT m.id,mb.user_id,mb.id INTO v_message_id,v_user_id,v_mailbox_id
  FROM public.messages m
  JOIN public.mailboxes mb ON mb.id=p_submission_mailbox_id
  JOIN public.mailbox_audit_log a ON a.mailbox_id=mb.id AND a.message_id IS NOT DISTINCT FROM (a.details->>'shared_message_id')::bigint
      AND (a.details->>'canonical_message_id')::bigint=m.id
    AND a.occurred_at=p_message_received_at AND a.action='delegated_send'
    AND a.details->>'handoff_id'=p_handoff_id::text
    AND a.details->>'canonical_mailbox_id'=m.mailbox_id::text
    AND a.details->>'wire_message_id'=m.message_id
  WHERE m.mailbox_id=p_message_mailbox_id AND m.id=p_message_pk
    AND m.received_at=p_message_received_at AND m.submission_handed_off AND NOT m.is_deleted
    AND p_event_type='mail.sent' FOR UPDATE OF m;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invalid handoff evidence' USING ERRCODE='BZ007';
  END IF;
  IF v_user_id IS NULL THEN
    RETURN QUERY SELECT false,v_user_id,v_mailbox_id;
    RETURN;
  END IF;

  -- A sent fact is valid only after the committed message has reached Sent.
  -- Inbound copies never acquire this tag through the smtp_inbound wrapper.
  IF p_event_type='mail.sent' AND NOT EXISTS (
    SELECT 1
      FROM message_tags mt
      JOIN tags t ON t.id=mt.tag_id AND t.mailbox_id=p_message_mailbox_id AND mt.received_at=p_message_received_at
     WHERE mt.message_id=v_message_id AND t.name='Sent'
  ) THEN
    RAISE EXCEPTION 'mail.sent publication requires a Sent message'
      USING ERRCODE='BZ301';
  END IF;

  IF p_event_type='mail.received' THEN
    v_event_id := 'mail-received-' || v_message_id::text;
  ELSE
    v_event_id := 'mail-sent-' || v_message_id::text || '-' || p_recipient_ordinal::text;
  END IF;

  INSERT INTO webhook_publications(
    event_id,event_type,source,audience,subject_user_id,subject_mailbox_id,payload)
  VALUES(
    v_event_id,p_event_type,'mailserver/gateway','mailbox',v_user_id,v_mailbox_id,
    jsonb_build_object('from',p_envelope_from,'to',p_envelope_to)
  ) ON CONFLICT(event_id) DO NOTHING;

  RETURN QUERY SELECT true,v_user_id,v_mailbox_id;
END $$;

CREATE OR REPLACE FUNCTION message_to_jmap_email(p_row messages)
RETURNS JSONB AS $$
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
      v_raw_msg := v_raw_msg || 'Date: ' || to_char(v_now, 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n';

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

CREATE OR REPLACE FUNCTION mail_draft_submission_authorize(
  p_mailbox_id bigint,p_actor_user_id bigint,p_draft_session_id uuid,
  p_expected_epoch bigint,p_expected_revision bigint,p_message_id bigint,p_received_at timestamptz
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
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
      AND d.user_id=p_actor_user_id AND d.permission IN ('send_as','send_on_behalf','full_access')) THEN
    RAISE EXCEPTION 'shared draft send permission was revoked' USING ERRCODE='BZ005';
  END IF;
  UPDATE mail_draft_collaboration SET state='submitted',lease_holder_user_id=NULL,lease_expires_at=NULL,
    generation=generation+1,updated_at=statement_timestamp() WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id
    AND lease_holder_user_id=p_actor_user_id AND message_id=p_message_id AND received_at=p_received_at;
  PERFORM notify_mailwork_state(p_mailbox_id,'draft',p_draft_session_id::text,'updated');
  RETURN true;
END $$;

CREATE OR REPLACE FUNCTION enqueue_scheduled_action(
    p_kind       TEXT,
    p_fire_at    TIMESTAMPTZ,
    p_payload    JSONB,
    p_mailbox_id BIGINT,
    p_dedup_key  TEXT DEFAULT NULL
) RETURNS UUID AS $$
DECLARE
    v_id UUID := gen_random_uuid();
BEGIN
    IF p_kind IS NULL OR p_kind NOT IN ('send','snooze','remind','dsn','chat_send') THEN
        RAISE EXCEPTION 'Unknown action_kind %', p_kind
            USING ERRCODE = 'BZ036',
                  HINT = jsonb_build_object('type','bad_action_kind','kind',p_kind)::TEXT;
    END IF;

    IF p_fire_at IS NULL THEN
        RAISE EXCEPTION 'fire_at is required'
            USING ERRCODE = 'BZ037',
                  HINT = jsonb_build_object('type','fire_at_required')::TEXT;
    END IF;

    INSERT INTO public.scheduled_actions (id, action_kind, fire_at, payload, mailbox_id, dedup_key)
    VALUES (v_id, p_kind, p_fire_at, COALESCE(p_payload, '{}'::JSONB), p_mailbox_id,
            COALESCE(p_dedup_key, CASE WHEN p_kind IN ('send', 'chat_send') THEN v_id::TEXT END));

    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION message_schedule(
    p_mailbox_id    BIGINT,
    p_message_id    BIGINT,
    p_send_at       TIMESTAMPTZ DEFAULT NULL,
    p_undo_window_s INT DEFAULT NULL,
    p_extra_payload JSONB DEFAULT NULL
) RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE
    v_actor bigint := NULLIF(current_setting('app.current_user_id',true),'')::bigint;
    v_worker boolean := public.rls_caller_is_privileged();
    v_msg            RECORD;
    v_scheduled_tag  BIGINT;
    v_drafts_tag     BIGINT;
    v_received_at    TIMESTAMPTZ;
    v_effective_send TIMESTAMPTZ;
    v_is_undo        BOOLEAN;
    v_action_id      UUID;
BEGIN
    -- The compatibility entry point accepts no worker evidence from an app
    -- session. Require both scoped GUCs and a live owner under the parent locks.
    IF NOT v_worker THEN
      p_extra_payload := '{}';
      IF v_actor IS NULL OR p_mailbox_id IS DISTINCT FROM NULLIF(current_setting('app.current_mailbox_id',true),'')::bigint
         OR NOT EXISTS (SELECT 1 FROM public.users WHERE id=v_actor AND enabled FOR SHARE) THEN
        RAISE EXCEPTION 'Owner scope required' USING ERRCODE='BZ003';
      END IF;
    END IF;
    PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id
      AND (v_worker OR (user_id=v_actor AND enabled AND public.mailbox_lifecycle_access_allowed(id))) FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ003';
    END IF;

    -- A local ID alone is ambiguous if it occurs in multiple partitions.
    SELECT m.id, m.received_at, m.is_draft, m.scheduled_at, m.submission_handed_off INTO v_msg
      FROM public.messages m
     WHERE m.id = p_message_id AND m.mailbox_id = p_mailbox_id
       AND m.received_at = (
           SELECT min(c.received_at) FROM public.messages c
            WHERE c.mailbox_id = p_mailbox_id AND c.id = p_message_id HAVING count(*) = 1
       )
     FOR UPDATE;

    IF v_msg.id IS NULL THEN
        RAISE EXCEPTION 'Message not found'
            USING ERRCODE = 'BZ020', HINT = jsonb_build_object('type', 'message_not_found', 'message_id', p_message_id)::TEXT;
    END IF;

    v_received_at := v_msg.received_at;
    IF NOT v_worker THEN
      PERFORM public.mail_submit_identity(v_actor,p_mailbox_id,m.from_addr,'owner',false)
        FROM public.messages m WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id
          AND m.received_at=v_received_at AND NOT m.is_deleted AND m.submission_handed_off IS FALSE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Unsent owner copy required' USING ERRCODE='BZ003';
      END IF;
    END IF;

    SELECT id INTO v_scheduled_tag FROM public.tags WHERE mailbox_id = p_mailbox_id AND name = 'Scheduled';
    SELECT id INTO v_drafts_tag    FROM public.tags WHERE mailbox_id = p_mailbox_id AND name = 'Drafts';

    -- Determine effective send time and whether this is an undo-send window.
    IF p_undo_window_s IS NOT NULL AND p_undo_window_s > 0 THEN
        v_effective_send := now() + make_interval(secs => p_undo_window_s);
        v_is_undo := TRUE;
    ELSIF p_send_at IS NOT NULL AND p_send_at > now() THEN
        v_effective_send := p_send_at;
        v_is_undo := COALESCE((p_extra_payload->>'undo')::boolean,false);
    ELSE
        -- Immediate send: no deferred action needed.
        v_effective_send := NULL;
        v_is_undo := FALSE;
    END IF;

    IF v_effective_send IS NOT NULL THEN
        IF public.rule_replay_eligible(p_mailbox_id, p_message_id, v_received_at,
                v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off, true) THEN
            RAISE invalid_parameter_value USING MESSAGE = 'Message has already been submitted';
        END IF;

        -- First fact: move the draft to the Scheduled tag (snooze exclusive group).
        IF v_drafts_tag IS NOT NULL THEN
            DELETE FROM public.message_tags
            WHERE message_id = p_message_id
              AND received_at = v_received_at
              AND tag_id = v_drafts_tag;
        END IF;

        INSERT INTO public.message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (p_message_id, v_received_at, v_scheduled_tag, 'schedule', TRUE)
        ON CONFLICT (message_id, received_at, tag_id) DO UPDATE
            SET added_by = EXCLUDED.added_by, is_primary = EXCLUDED.is_primary;

        -- Second fact: enqueue the deferred `send` action. dedup_key defaults to the
        -- action id (egress idempotency). payload carries the message reference + the
        -- undo flag so the submission view can derive undoSendBefore.
        -- Only worker submissions supply envelope and actor metadata.
        -- No caller can replace the resolved copy or the undo decision.
        IF jsonb_typeof(p_extra_payload) IS DISTINCT FROM 'object' THEN
            p_extra_payload := '{}'::jsonb;
        END IF;
        v_action_id := public.enqueue_scheduled_action(
            'send', v_effective_send,
            p_extra_payload || jsonb_build_object(
                'message_id', p_message_id, 'received_at', v_received_at, 'undo', v_is_undo),
            p_mailbox_id);

        -- An old draft can predate the submission outcome column.
        UPDATE public.messages SET submission_handed_off = false
         WHERE mailbox_id = p_mailbox_id AND id = p_message_id AND received_at = v_received_at
           AND submission_handed_off IS NULL;
    END IF;

    RETURN jsonb_build_object(
        'messageId', p_message_id::TEXT,
        'scheduled', v_effective_send IS NOT NULL,
        'sendAt', v_effective_send,
        'undo', v_is_undo,
        'actionId', v_action_id
    );
END;
$$;

CREATE OR REPLACE FUNCTION message_cancel(
    p_mailbox_id BIGINT,
    p_message_id BIGINT
) RETURNS JSONB AS $$
DECLARE
    v_msg           RECORD;
    v_scheduled_tag BIGINT;
    v_drafts_tag    BIGINT;
    v_received_at   TIMESTAMPTZ;
    v_cancelled INT;
    v_actor bigint := NULLIF(current_setting('app.current_user_id',true),'')::bigint;
    v_action public.scheduled_actions%ROWTYPE;
    v_owner bigint;
    v_memory boolean := false;
BEGIN
    SELECT min(m.received_at) INTO v_received_at FROM public.messages m
     WHERE m.id = p_message_id AND m.mailbox_id = p_mailbox_id HAVING count(*) = 1;
    IF NOT FOUND AND EXISTS (SELECT 1 FROM public.scheduled_actions WHERE mailbox_id=p_mailbox_id
        AND action_kind='send' AND payload->>'message_id'=p_message_id::text AND send_handed_off_at IS NOT NULL) THEN
      RETURN jsonb_build_object('cancelled',false,'messageId',p_message_id::text);
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Message not found'
            USING ERRCODE = 'BZ020', HINT = jsonb_build_object('type', 'message_not_found', 'message_id', p_message_id)::TEXT;
    END IF;

    -- Match the instant even if the caller uses a different time zone.
    -- Claim the action before locking the copy, in the same order as dispatch.
    SELECT * INTO v_action FROM public.scheduled_actions a
     WHERE a.mailbox_id=p_mailbox_id AND a.action_kind='send' AND a.status IN ('pending','enqueued')
       AND a.send_handed_off_at IS NULL
       AND a.payload @> jsonb_build_object('message_id',p_message_id)
       AND CASE WHEN pg_input_is_valid(a.payload->>'received_at','timestamptz')
                THEN (a.payload->>'received_at')::timestamptz END=v_received_at
     ORDER BY a.id LIMIT 1 FOR UPDATE;
    IF NOT FOUND OR v_action.send_handed_off_at IS NOT NULL THEN
      RETURN jsonb_build_object('cancelled',false,'messageId',p_message_id::text);
    END IF;
    IF v_actor IS NULL AND public.rls_caller_is_privileged() THEN
      SELECT user_id INTO v_actor FROM public.mailboxes WHERE id=p_mailbox_id;
    END IF;
    PERFORM 1 FROM public.users WHERE id=v_actor AND enabled FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    SELECT user_id INTO v_owner FROM public.mailboxes WHERE id=p_mailbox_id AND enabled
      AND public.mailbox_lifecycle_access_allowed(id) FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    IF v_actor IS DISTINCT FROM v_owner AND NOT EXISTS (SELECT 1 FROM public.mailbox_delegates d
        WHERE d.mailbox_id=p_mailbox_id AND d.user_id=v_actor AND d.permission='full_access') THEN
      IF v_action.payload->>'version' IS DISTINCT FROM '17'
         OR v_action.payload->>'submit_only' IS DISTINCT FROM 'true'
         OR v_action.payload->>'actor_user_id' IS DISTINCT FROM v_actor::text
         OR NOT EXISTS (SELECT 1 FROM public.mailbox_delegates d
           WHERE d.mailbox_id=p_mailbox_id AND d.user_id=v_actor
             AND d.permission IN ('send_as','send_on_behalf')
             AND d.permission=v_action.payload#>>'{authority,mode}'
             AND d.grant_instance::text=v_action.payload#>>'{authority,grant_instance}') THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_memory := true;
    END IF;
    -- A second pending action is cancellable even if another action already
    -- handed this copy off. Never retag or retire that completed copy.
    SELECT m.is_draft, m.scheduled_at, m.submission_handed_off INTO v_msg
      FROM public.messages m
     WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id AND m.received_at=v_received_at FOR UPDATE;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('cancelled',false,'messageId',p_message_id::text);
    END IF;
    DELETE FROM public.scheduled_actions a
     WHERE a.id=v_action.id AND a.send_handed_off_at IS NULL AND a.mailbox_id = p_mailbox_id AND a.action_kind = 'send'
       AND a.status IN ('pending','enqueued')
       AND a.payload @> jsonb_build_object('message_id', p_message_id)
       AND CASE WHEN pg_input_is_valid(a.payload->>'received_at','timestamptz')
                THEN (a.payload->>'received_at')::timestamptz END = v_received_at;
    GET DIAGNOSTICS v_cancelled = ROW_COUNT;
    IF v_cancelled = 0 THEN
        RETURN jsonb_build_object('cancelled', false, 'messageId', p_message_id::text);
    END IF;

    -- Multiple schedules can refer to the same copy. Removing a remaining
    -- action never retracts a handoff that already committed.
    IF public.rule_replay_eligible(p_mailbox_id,p_message_id,v_received_at,
        v_msg.is_draft,v_msg.scheduled_at,v_msg.submission_handed_off,true) THEN
      RETURN jsonb_build_object('cancelled',true,'messageId',p_message_id::text);
    END IF;
    IF v_memory THEN
      IF NOT EXISTS (SELECT 1 FROM public.messages m JOIN public.mailboxes mb ON mb.id=m.mailbox_id
        WHERE m.id=p_message_id AND m.received_at=v_received_at AND m.mailbox_id=p_mailbox_id
          AND NOT m.held AND NOT mb.litigation_hold AND NOT m.submission_handed_off FOR UPDATE OF m) THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      PERFORM public.delete_draft_message(p_message_id,v_received_at,p_mailbox_id,true);
      RETURN jsonb_build_object('cancelled',true,'restore','memory','messageId',p_message_id::text);
    END IF;

    UPDATE public.messages SET submission_handed_off = false
     WHERE mailbox_id = p_mailbox_id AND id = p_message_id AND received_at = v_received_at
       AND submission_handed_off IS NULL;

    SELECT id INTO v_scheduled_tag FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Scheduled';
    SELECT id INTO v_drafts_tag    FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Drafts';

    -- Remove the Scheduled tag.
    DELETE FROM message_tags
    WHERE message_id = p_message_id
      AND received_at = v_received_at
      AND tag_id = v_scheduled_tag;

    -- Restore the Drafts tag.
    IF v_drafts_tag IS NOT NULL THEN
        INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (p_message_id, v_received_at, v_drafts_tag, 'user', TRUE)
        ON CONFLICT (message_id, received_at, tag_id) DO NOTHING;
    END IF;

    -- The Scheduled→Drafts tag swap is a visibility change. The counter trigger
    -- only bumps the per-tag tags.jmap_state; it does NOT advance
    -- mailboxes.jmap_email_state or push. Route through the single owner so WS/IMAP
    -- consumers on 'tag:{mailbox_id}' see the move without a manual refresh (mirrors
    -- the message_schedule caller in jmap_email_submission.sql).
    PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    RETURN jsonb_build_object(
        'cancelled', true, 'restore','draft',
        'messageId', p_message_id::TEXT
    );
END;
$$ LANGUAGE plpgsql;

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
        AND user_id=p_user_id AND permission IN ('send_as','send_on_behalf','full_access')) THEN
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
  IF v_delegated AND v_mailbox.delegated_sent_policy='delegate_only'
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

CREATE OR REPLACE FUNCTION mail_external_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text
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
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

  SELECT payload,revision,requester_user_id INTO v_p,v_approved_revision,v_submitter FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'mail.external_send'
     AND status = v_status AND decided_by_user_id = p_actor;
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
    v_rcpts := COALESCE(NULLIF(v_p->'p_webhook_envelope_rcpts','null'::jsonb),
      COALESCE(v_p->'p_to_addrs','[]'::jsonb)
        || COALESCE(v_p->'p_cc_addrs','[]'::jsonb)
        || COALESCE(v_p->'p_bcc_addrs','[]'::jsonb));
    v_origin := v_p->>'p_webhook_origin';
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

CREATE OR REPLACE FUNCTION smtp_submission_send(
  p_user_id bigint,
  p_mailbox_id bigint,
  p_raw_ref text,
  p_message_id text,
  p_from_addr text,
  p_to_addrs jsonb,
  p_cc_addrs jsonb,
  p_bcc_addrs jsonb,
  p_subject text,
  p_in_reply_to text,
  p_references_hdr text,
  p_body_text text,
  p_body_html text,
  p_size_bytes bigint,
  p_has_attachments boolean,
  p_send_at timestamptz,
  p_envelope_rcpts jsonb
) RETURNS TABLE(
  message_id bigint,
  subject_user_id bigint,
  subject_mailbox_id bigint,
  publication_enrolled boolean
) LANGUAGE plpgsql VOLATILE AS $$
DECLARE
  v_message_id bigint;
  v_recipient text;
  v_ordinal bigint;
  v_publication record;
  v_subject_user_id bigint;
  v_subject_mailbox_id bigint;
  v_enrolled boolean := false;
BEGIN
  IF jsonb_typeof(p_envelope_rcpts)<>'array' OR jsonb_array_length(p_envelope_rcpts)=0 THEN
    RAISE EXCEPTION 'SMTP submission requires envelope recipients'
      USING ERRCODE='BZ301';
  END IF;

  PERFORM set_config('app.webhook_origin','smtp_submission',true);
  PERFORM set_config('app.webhook_envelope_rcpts',p_envelope_rcpts::text,true);
  v_message_id := send(
    p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_from_addr,
    p_to_addrs,p_cc_addrs,p_bcc_addrs,p_subject,p_in_reply_to,p_references_hdr,
    p_body_text,p_body_html,p_size_bytes,p_has_attachments,p_send_at);

  IF v_message_id IS NULL THEN
    RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false;
    RETURN;
  END IF;

  IF EXISTS (SELECT 1 FROM public.mailboxes WHERE id=p_mailbox_id AND user_id IS DISTINCT FROM p_user_id) THEN
    -- The extended dispatch has already published against the submitting mailbox.
    RETURN QUERY SELECT v_message_id,mb.user_id,mb.id,mb.user_id IS NOT NULL
      FROM public.mailboxes mb WHERE mb.id=p_mailbox_id;
    RETURN;
  END IF;
  FOR v_recipient,v_ordinal IN
    SELECT value,ordinality
      FROM jsonb_array_elements_text(p_envelope_rcpts) WITH ORDINALITY
  LOOP
    SELECT * INTO v_publication
      FROM webhook_mail_committed_publish(
        v_message_id,'mail.sent','smtp_submission',p_from_addr,v_recipient,v_ordinal::integer);
    v_subject_user_id := v_publication.subject_user_id;
    v_subject_mailbox_id := v_publication.subject_mailbox_id;
    v_enrolled := v_enrolled OR v_publication.publication_enrolled;
  END LOOP;

  RETURN QUERY SELECT v_message_id,v_subject_user_id,v_subject_mailbox_id,v_enrolled;
END $$;

CREATE OR REPLACE FUNCTION public.mail_inline_submit(
  p_mailbox_id bigint, p_user_id bigint, p_creation_id text, p_creation jsonb, p_prepared jsonb
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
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
  SELECT delegated_sent_policy='delegate_only' AND NOT COALESCE(v_at>now(),false)
    INTO v_private FROM public.mailboxes WHERE id=p_mailbox_id;
  RETURN jsonb_build_object(p_creation_id,jsonb_build_object(
    'id',CASE WHEN v_private THEN p_prepared->>'message_id' ELSE COALESCE(v_sent::text,p_prepared->>'message_id') END,
    'emailId',CASE WHEN NOT v_private THEN v_sent::text END,
    'undoStatus',CASE WHEN v_at>now() AND v_sent IS NOT NULL THEN 'pending' ELSE 'final' END,
    'sendAt',v_at,'heldForApproval',v_sent IS NULL));
END;
$$;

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
      SELECT v_identity->>'mode'<>'owner' AND delegated_sent_policy='delegate_only'
        INTO v_private FROM public.mailboxes WHERE id=p_mailbox_id;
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

CREATE OR REPLACE FUNCTION public.mail_submission_held(
  p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT mb.litigation_hold OR COALESCE((
    SELECT p.action='hold' FROM public.retention_policies p
    WHERE p.domain_id=mb.domain_id OR (p.domain_id IS NULL AND p.is_default)
    ORDER BY (p.domain_id IS NOT NULL) DESC,p.id LIMIT 1
  ),false) OR EXISTS (
    SELECT 1 FROM public.messages m
    LEFT JOIN public.message_retention_tags t ON (t.message_id,t.received_at)=(m.id,m.received_at)
    LEFT JOIN public.retention_policies p ON p.id=t.policy_id
    WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id AND m.received_at=p_received_at
      AND (m.held OR p.action='hold')
  )
  FROM public.mailboxes mb WHERE mb.id=p_mailbox_id
$$;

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
        AND NOT m.held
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

CREATE OR REPLACE FUNCTION agent_pending_action_claim_and_execute(
  p_user_id BIGINT,
  p_action_id UUID,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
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

        -- send() returns the canonical id. D-only evidence belongs to D.
        IF v_is_owner OR v_mb_row.delegated_sent_policy<>'delegate_only' THEN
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
        v_permanent         BOOLEAN := COALESCE((v_payload->>'permanent')::BOOLEAN, FALSE);
        v_node              public.drive_nodes%ROWTYPE;
        v_space             public.drive_spaces%ROWTYPE;
      BEGIN
        IF v_node_id IS NULL THEN
          RAISE EXCEPTION 'nodeId is required' USING ERRCODE = 'BZ331';
        END IF;

        SELECT * INTO v_node
          FROM public.drive_nodes
         WHERE id = v_node_id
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

CREATE OR REPLACE FUNCTION blob_has_live_reference(p_sha256 text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = current_user
           AND (rolbypassrls OR rolsuper)
    ) THEN
        RAISE EXCEPTION 'blob_has_live_reference: caller role % lacks BYPASSRLS privilege', current_user
            USING ERRCODE = 'BZ003',
                  HINT = '{"type":"forbidden","reason":"bypassrls_required"}'::text;
    END IF;

    IF p_sha256 IS NULL OR p_sha256 !~ '^[0-9a-f]{64}$' THEN
        RETURN false;
    END IF;

    RETURN EXISTS (
        SELECT 1 FROM public.message_attachments ma
         WHERE ma.blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.retired_approval_records ar
         WHERE ar.blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.chat_link_previews clp
         WHERE clp.image_blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.users u
         WHERE u.avatar_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.contacts c
         WHERE c.avatar_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.messages m
         WHERE m.raw_ref = p_sha256
           AND length(m.raw_ref) = 64
           AND m.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.outbound_queue oq
         WHERE oq.raw_ref = p_sha256
           AND length(oq.raw_ref) = 64
           AND oq.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.outbound_queue_hot oqh
         WHERE oqh.raw_ref = p_sha256
           AND length(oqh.raw_ref) = 64
           AND oqh.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.journal_queue jq
         WHERE jq.raw_ref = p_sha256
           AND length(jq.raw_ref) = 64
           AND jq.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.held_inbound_messages him
         WHERE him.raw_ref = p_sha256
           AND length(him.raw_ref) = 64
           AND him.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.scheduled_actions sa
         WHERE sa.action_kind='send' AND sa.status IN ('pending','enqueued','processing')
           AND sa.payload->>'prepared_raw_ref' = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.approval_requests ar
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved') AND ar.payload ? 'evidence'
           AND ar.payload->>'p_raw_ref' = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.ediscovery_searches es
         WHERE es.export_ref IS NOT NULL
           AND es.export_ref = p_sha256
           AND length(es.export_ref) = 64
           AND es.export_ref ~ '^[0-9a-f]{64}$'
    );
END;
$$;

CREATE OR REPLACE FUNCTION blob_gc_live_sources(p_sha256 text)
RETURNS text[]
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_sources text[] := ARRAY[]::text[];
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = current_user
           AND (rolbypassrls OR rolsuper)
    ) THEN
        RAISE EXCEPTION 'blob_gc_live_sources: caller role % lacks BYPASSRLS privilege', current_user
            USING ERRCODE = 'BZ003',
                  HINT = '{"type":"forbidden","reason":"bypassrls_required"}'::text;
    END IF;

    IF p_sha256 IS NULL OR p_sha256 !~ '^[0-9a-f]{64}$' THEN
        RETURN v_sources;
    END IF;

    IF EXISTS (SELECT 1 FROM public.message_attachments ma WHERE ma.blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'message_attachments.blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.retired_approval_records ar WHERE ar.blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'retired_approval_records.blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.chat_link_previews clp WHERE clp.image_blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'chat_link_previews.image_blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.users u WHERE u.avatar_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'users.avatar_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.contacts c WHERE c.avatar_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'contacts.avatar_sha256');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.messages m
         WHERE m.raw_ref = p_sha256 AND length(m.raw_ref) = 64 AND m.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'messages.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.outbound_queue oq
         WHERE oq.raw_ref = p_sha256 AND length(oq.raw_ref) = 64 AND oq.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'outbound_queue.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.outbound_queue_hot oqh
         WHERE oqh.raw_ref = p_sha256 AND length(oqh.raw_ref) = 64 AND oqh.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'outbound_queue_hot.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.journal_queue jq
         WHERE jq.raw_ref = p_sha256 AND length(jq.raw_ref) = 64 AND jq.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'journal_queue.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.held_inbound_messages him
         WHERE him.raw_ref = p_sha256 AND length(him.raw_ref) = 64 AND him.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'held_inbound_messages.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.scheduled_actions sa
         WHERE sa.action_kind='send' AND sa.status IN ('pending','enqueued','processing') AND sa.payload->>'prepared_raw_ref' = p_sha256
    ) THEN
        v_sources := array_append(v_sources, 'scheduled_actions.payload');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.approval_requests ar
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved') AND ar.payload ? 'evidence' AND ar.payload->>'p_raw_ref' = p_sha256
    ) THEN
        v_sources := array_append(v_sources, 'approval_requests.payload');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.ediscovery_searches es
         WHERE es.export_ref IS NOT NULL
           AND es.export_ref = p_sha256
           AND length(es.export_ref) = 64
           AND es.export_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'ediscovery_searches.export_ref');
    END IF;

    RETURN v_sources;
END;
$$;

CREATE OR REPLACE FUNCTION blob_live_catalog()
RETURNS TABLE (
    sha256     text,
    minio_ref  text,
    size_bytes bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    WITH live_shas(sha256) AS (
        SELECT ma.blob_sha256 FROM public.message_attachments ma
        UNION
        SELECT ar.blob_sha256 FROM public.retired_approval_records ar
         WHERE ar.blob_sha256 IS NOT NULL
        UNION
        SELECT clp.image_blob_sha256 FROM public.chat_link_previews clp
         WHERE clp.image_blob_sha256 IS NOT NULL
        UNION
        SELECT u.avatar_sha256 FROM public.users u
         WHERE u.avatar_sha256 IS NOT NULL
        UNION
        SELECT c.avatar_sha256 FROM public.contacts c
         WHERE c.avatar_sha256 IS NOT NULL
        UNION
        SELECT m.raw_ref FROM public.messages m
         WHERE length(m.raw_ref) = 64 AND m.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT oq.raw_ref FROM public.outbound_queue oq
         WHERE length(oq.raw_ref) = 64 AND oq.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT oqh.raw_ref FROM public.outbound_queue_hot oqh
         WHERE length(oqh.raw_ref) = 64 AND oqh.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT jq.raw_ref FROM public.journal_queue jq
         WHERE length(jq.raw_ref) = 64 AND jq.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT him.raw_ref FROM public.held_inbound_messages him
         WHERE length(him.raw_ref) = 64 AND him.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT sa.payload->>'prepared_raw_ref' FROM public.scheduled_actions sa
         WHERE sa.action_kind='send' AND sa.status IN ('pending','enqueued','processing')
           AND sa.payload->>'prepared_raw_ref' ~ '^[0-9a-f]{64}$'
        UNION
        SELECT ar.payload->>'p_raw_ref' FROM public.approval_requests ar
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved') AND ar.payload ? 'evidence'
           AND ar.payload->>'p_raw_ref' ~ '^[0-9a-f]{64}$'
        UNION
        SELECT es.export_ref FROM public.ediscovery_searches es
         WHERE es.export_ref IS NOT NULL
           AND length(es.export_ref) = 64
           AND es.export_ref ~ '^[0-9a-f]{64}$'
    )
    SELECT b.sha256, b.minio_ref, b.size_bytes
      FROM live_shas l
      JOIN public.blobs b ON b.sha256 = l.sha256
      LEFT JOIN public.blob_gc_state s ON s.blob_sha256 = b.sha256
     WHERE COALESCE(s.gc_state, 'active') <> 'purging'
     ORDER BY b.sha256;
$$;

CREATE TRIGGER mailbox_delegates_grant_instance_guard
BEFORE INSERT OR UPDATE
ON public.mailbox_delegates
FOR EACH ROW
EXECUTE FUNCTION public.mail_grant_instance_guard();

CREATE TRIGGER mailboxes_delegated_sent_policy_guard
BEFORE INSERT OR UPDATE OF delegated_sent_policy
ON public.mailboxes
FOR EACH ROW
EXECUTE FUNCTION public.mail_policy_write_guard();

CREATE TRIGGER scheduled_actions_send_write_guard
BEFORE INSERT OR UPDATE
ON public.scheduled_actions
FOR EACH ROW
EXECUTE FUNCTION public.scheduled_send_write_guard();

CREATE TRIGGER approval_requests_mail_evidence_guard
BEFORE INSERT OR UPDATE ON public.approval_requests
FOR EACH ROW EXECUTE FUNCTION public.mail_approval_evidence_guard();

DO $ownership$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE');
  v_row record;
  v_fn regprocedure;
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  FOR v_row IN SELECT * FROM (VALUES
    ('public.mail_approval_evidence_guard()',false,false),
    ('public.smtp_submit_resolved(bigint,bigint,text,text,text,jsonb,jsonb,text,text,text,text,text,bigint,boolean,jsonb,text,text,text,text)',false,false),
    ('public.mailbox_delegate_grant(bigint,bigint,text,text)',true,false),
    ('public.mailbox_delegate_revoke(bigint,bigint,bigint)',true,false),
    ('public.mail_grant_instance_guard()',false,false),
    ('public.mail_policy_write_guard()',false,false),
    ('public.scheduled_send_write_guard()',false,false),
    ('public.mail_delegation_admin_allowed(bigint,bigint)',false,false),
    ('public.mail_delegation_get(bigint,bigint)',false,false),
    ('public.mail_delegation_policy_set(bigint,bigint,text,text)',false,false),
    ('public.mail_delegation_admin_grant(bigint,bigint,text,text,text)',false,false),
    ('public.mail_delegation_admin_revoke(bigint,bigint,bigint,text)',false,false),
    ('public.mail_attachment_readable(text,bigint,bigint)',false,false),
    ('public.mail_source_fingerprint(bigint,bigint,timestamptz,text)',false,false),
    ('public.mail_source_fingerprint(bigint,bigint,timestamptz)',false,false),
    ('public.mail_policy_fingerprint(bigint)',false,false),
    ('public.mail_submit_identity(bigint,bigint,text,text,boolean)',false,false),
    ('public.mail_render_wire(text,jsonb)',false,false),
    ('public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text)',false,false),
    ('public.deliver_internal(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz)',false,false),
    ('public.mail_outbound_evaluate(bigint,bigint,jsonb,text)',false,false),
    ('public.mail_sent_finalize(bigint,bigint,jsonb,timestamptz)',false,false),
    ('public.mail_inline_stage(bigint,bigint,jsonb,boolean)',false,false),
    ('public.mail_inline_prepare(bigint,bigint,jsonb)',false,false),
    ('public.mail_work_record_first_response(bigint,bigint,text,bigint)',false,true),
    ('public.mail_work_record_first_response(bigint,bigint,text,uuid,bigint,timestamptz,bigint,bigint,timestamptz)',false,false),
    ('public.webhook_mail_committed_publish(bigint,bigint,bigint,timestamptz,uuid,text,text,text,text,integer)',false,false),
    ('public.message_to_jmap_email(public.messages)',true,false),
    ('public.jmap_email_set_create(bigint,jsonb)',true,false),
    ('public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz)',false,true),
    ('public.enqueue_scheduled_action(text,timestamptz,jsonb,bigint,text)',true,false),
    ('public.message_schedule(bigint,bigint,timestamptz,integer,jsonb)',true,true),
    ('public.message_cancel(bigint,bigint)',true,false),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)',true,false),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)',false,false),
    ('public.scheduled_action_send(public.scheduled_actions)',true,false),
    ('public.mail_external_approval_decide(bigint,bigint,text,text)',true,false),
    ('public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb)',false,false),
    ('public.mail_inline_submit(bigint,bigint,text,jsonb,jsonb)',false,false),
    ('public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)',false,false),
    ('public.mail_submission_held(bigint,bigint,timestamptz)',false,false),
    ('public.mail_external_ndr(bigint,text)',false,false),
    ('public.agent_pending_action_claim_and_execute(bigint,uuid,inet)',true,false),
    ('public.blob_has_live_reference(text)',false,false),
    ('public.blob_gc_live_sources(text)',false,false),
    ('public.blob_live_catalog()',false,true)
  ) AS required(signature,app_allowed,is_definer) LOOP
    v_fn := v_row.signature::regprocedure;
    IF NOT v_row.app_allowed OR v_row.is_definer THEN
      EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker',v_fn);
    END IF;
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, setjoin_app',v_fn);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_worker',v_fn);
    IF v_row.app_allowed THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app',v_fn);
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=v_fn
        AND ((v_row.app_allowed AND NOT v_row.is_definer) OR p.proowner='setjoin_worker'::regrole)
        AND p.prosecdef=v_row.is_definer
        AND (NOT p.prosecdef OR 'search_path=pg_catalog, public'=ANY(p.proconfig))
        AND pg_catalog.has_function_privilege('setjoin_app',v_fn,'EXECUTE')=v_row.app_allowed
        AND pg_catalog.has_function_privilege('setjoin_worker',v_fn,'EXECUTE')
        AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) WHERE grantee=0)
    ) THEN
      RAISE EXCEPTION 'V017 function contract failed for %',v_fn;
    END IF;
  END LOOP;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE') IS DISTINCT FROM v_had_create THEN
    RAISE EXCEPTION 'V017 schema privilege drift';
  END IF;
  GRANT EXECUTE ON FUNCTION public.blob_live_catalog() TO setjoin_owner;
END $ownership$;

DO $postconditions$
DECLARE
  v_parent_attnum smallint;
BEGIN
  SELECT a.attnum
    INTO v_parent_attnum
    FROM pg_catalog.pg_attribute a
   WHERE a.attrelid = 'public.messages'::regclass
     AND a.attname = 'sender_addr'
     AND NOT a.attisdropped
     AND a.atttypid = 'text'::regtype
     AND a.atttypmod = -1
     AND NOT a.attnotnull;

  IF v_parent_attnum IS NULL THEN
    RAISE EXCEPTION
      'V017 messages.sender_addr missing or invalid';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_partition_tree(
      'public.messages'::regclass
    ) p
    WHERE p.level > 0
  ) THEN
    RAISE EXCEPTION
      'V017 expected messages partitions';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_catalog.pg_partition_tree(
      'public.messages'::regclass
    ) p
    LEFT JOIN pg_catalog.pg_attribute a
      ON a.attrelid = p.relid
     AND a.attname = 'sender_addr'
     AND NOT a.attisdropped
    WHERE p.level > 0
      AND (
        a.attnum IS NULL
        OR a.atttypid IS DISTINCT FROM 'text'::regtype
        OR a.atttypmod IS DISTINCT FROM -1
        OR a.attnotnull
        OR a.attinhcount < 1
      )
  ) THEN
    RAISE EXCEPTION
      'V017 messages.sender_addr partition inheritance drift';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_attribute a
    JOIN pg_catalog.pg_attrdef d
      ON d.adrelid = a.attrelid
     AND d.adnum = a.attnum
    WHERE a.attrelid = 'public.mailboxes'::regclass
      AND a.attname = 'delegated_sent_policy'
      AND a.atttypid = 'text'::regtype
      AND a.attnotnull
      AND NOT a.attisdropped
      AND pg_catalog.pg_get_expr(
        d.adbin, d.adrelid
      ) = '''both''::text'
  ) THEN
    RAISE EXCEPTION
      'V017 delegated Sent policy default invalid';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint c
    WHERE c.conrelid = 'public.mailboxes'::regclass
      AND c.conname =
        'mailboxes_delegated_sent_policy_check'
      AND c.contype = 'c'
      AND c.convalidated
  ) THEN
    RAISE EXCEPTION
      'V017 delegated Sent policy constraint invalid';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_attribute a
    WHERE a.attrelid =
      'public.mailbox_delegates'::regclass
      AND a.attname = 'grant_instance'
      AND a.atttypid = 'uuid'::regtype
      AND a.attnotnull
      AND NOT a.attisdropped
  ) THEN
    RAISE EXCEPTION 'V017 grant instance invalid';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_attribute a
    WHERE a.attrelid =
      'public.scheduled_actions'::regclass
      AND a.attname = 'send_handed_off_at'
      AND a.atttypid = 'timestamptz'::regtype
      AND NOT a.attnotnull
      AND NOT a.attisdropped
  ) THEN
    RAISE EXCEPTION 'V017 handoff marker invalid';
  END IF;

  IF (
    SELECT count(*)
    FROM pg_catalog.pg_class c
    WHERE c.oid IN (
      'public.mailboxes'::regclass,
      'public.messages'::regclass,
      'public.mailbox_delegates'::regclass,
      'public.scheduled_actions'::regclass
    )
      AND c.relrowsecurity
      AND c.relforcerowsecurity
  ) <> 4 THEN
    RAISE EXCEPTION 'V017 FORCE RLS posture invalid';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM (
      VALUES
        ('public.mailboxes'::regclass,
         'mailboxes_delegated_sent_policy_guard'),
        ('public.mailbox_delegates'::regclass,
         'mailbox_delegates_grant_instance_guard'),
        ('public.scheduled_actions'::regclass,
         'scheduled_actions_send_write_guard'),
        ('public.approval_requests'::regclass,
         'approval_requests_mail_evidence_guard')
    ) AS required(relid, trigger_name)
    WHERE NOT EXISTS (
      SELECT 1
      FROM pg_catalog.pg_trigger t
      WHERE t.tgrelid = required.relid
        AND t.tgname = required.trigger_name
        AND NOT t.tgisinternal
        AND t.tgenabled IN ('O', 'A')
    )
  ) THEN
    RAISE EXCEPTION 'V017 write guard missing';
  END IF;

  IF pg_catalog.has_function_privilege(
    'setjoin_app',
    'public.mail_sent_finalize(bigint,bigint,jsonb,timestamptz)',
    'EXECUTE'
  ) OR NOT pg_catalog.has_function_privilege(
    'setjoin_worker',
    'public.mail_sent_finalize(bigint,bigint,jsonb,timestamptz)',
    'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'V017 Sent seam privileges invalid';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
      WHERE conrelid='public.scheduled_actions'::regclass AND convalidated
        AND conname='scheduled_actions_send_handoff_kind_check')
    OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attrdef d
      JOIN pg_catalog.pg_attribute a ON a.attrelid=d.adrelid AND a.attnum=d.adnum
      WHERE a.attrelid='public.mailbox_delegates'::regclass AND a.attname='grant_instance'
        AND pg_catalog.pg_get_expr(d.adbin,d.adrelid) LIKE '%gen_random_uuid()')
    OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy p
      WHERE p.polrelid='public.mailbox_delegates'::regclass AND p.polname='mailbox_delegates_owner_write'
        AND pg_catalog.pg_get_expr(p.polqual,p.polrelid)=pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid)
        AND pg_catalog.pg_get_expr(p.polqual,p.polrelid) LIKE '%app.current_user_id%'
        AND pg_catalog.pg_get_expr(p.polqual,p.polrelid) NOT LIKE '%app.current_mailbox_id%') THEN
    RAISE EXCEPTION 'V017 authority contract drift';
  END IF;
END $postconditions$;

INSERT INTO public.schema_migrations (version) VALUES (17);

-- V336: retire the transactional updater. The caller owns the transaction.
LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
SET LOCAL search_path = public, pg_temp;

DO $preflight$
DECLARE
    v_ddl name := current_user;
BEGIN
    IF (SELECT max(version) FROM public.schema_migrations) IS DISTINCT FROM 335 THEN
        RAISE EXCEPTION 'V336 requires the V335 schema';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname=current_user AND
                   (rolsuper OR (rolname='setjoin_owner' AND NOT rolbypassrls)))
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname='setjoin_worker' AND rolbypassrls
                   AND NOT rolsuper AND pg_has_role(current_user,oid,'SET')
                   AND pg_has_role(current_user,oid,'USAGE')) THEN
        RAISE EXCEPTION 'V336 requires the dedicated worker for complete inventory';
    END IF;
    LOCK TABLE public.approval_policies, public.approval_requests,
        public.upgrade_control_state, public.upgrade_intents, public.upgrade_intent_events,
        public.upgrade_challenges, public.upgrade_elevations, public.upgrade_readiness,
        public.upgrade_release_catalog, public.upgrade_recovery_sets,
        public.upgrade_restore_proofs, public.upgrade_schema_migration_evidence
        IN ACCESS EXCLUSIVE MODE;
    LOCK TABLE public.system_config IN SHARE MODE;
    -- FORCE RLS hides the entire intent inventory from a normal DDL owner.
    SET LOCAL ROLE setjoin_worker;
    IF NOT EXISTS (
        SELECT FROM public.upgrade_control_state i JOIN public.system_config c
          ON c.key='identity.deployment_id' AND c.value=to_jsonb(i.installation_id::text)
         WHERE i.singleton AND i.timeline_id IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'V336 requires the original installation and timeline';
    END IF;
    IF EXISTS (SELECT FROM public.upgrade_intents WHERE state IS NULL OR
               state NOT IN ('verified','rolled_back','failed','cancelled','expired')) THEN
        RAISE EXCEPTION 'V336 requires reconciliation of active upgrade intents';
    END IF;
    -- Legacy approval never moved approved to applied. Only an explicit link
    -- to a terminal intent above proves disposition of an approved request.
    IF EXISTS (
        SELECT FROM public.approval_requests r WHERE r.consumer_type='system_upgrade'
          AND (r.status IS NULL OR (r.status NOT IN ('applied','cancelled','denied','expired','skipped')
               AND NOT (r.status='approved' AND EXISTS (
                   SELECT FROM public.upgrade_intents i WHERE i.approval_request_id=r.id))))
    ) THEN
        RAISE EXCEPTION 'V336 requires disposition of unresolved system_upgrade approvals';
    END IF;
    IF EXISTS (SELECT FROM public.upgrade_intents i JOIN public.approval_requests r
               ON r.id=i.approval_request_id WHERE r.consumer_type<>'system_upgrade')
       OR EXISTS (SELECT FROM public.approval_requests r JOIN public.approval_policies p
                  ON p.id=r.policy_id WHERE (p.consumer_type='system_upgrade' OR r.consumer_type='system_upgrade')
                    AND p.consumer_type<>r.consumer_type) THEN
        RAISE EXCEPTION 'V336 found inconsistent approval links';
    END IF;
    -- Classify foreign keys before deleting any archived approvals.
    IF EXISTS (
        SELECT FROM pg_constraint c
          JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=c.conkey[1]
          JOIN pg_attribute f ON f.attrelid=c.confrelid AND f.attnum=c.confkey[1]
         WHERE c.contype='f' AND c.confrelid IN ('public.approval_requests'::regclass,
               'public.approval_policies'::regclass)
           AND (cardinality(c.conkey)<>1 OR f.attname<>'id'
             OR (c.confrelid='public.approval_requests'::regclass AND (c.conrelid,a.attname) NOT IN (
                 ('public.held_inbound_messages'::regclass,'approval_request_id'),
                 ('public.drive_export_grants'::regclass,'approval_id'),
                 ('public.identity_transitions'::regclass,'approval_request_id'),
                 ('public.identity_transitions'::regclass,'rollback_approval_request_id'),
                 ('public.upgrade_intents'::regclass,'approval_request_id'),
                 ('public.drive_acl_grants'::regclass,'approval_request_id'),
                 ('public.drive_access_request_details'::regclass,'request_id'),
                 ('public.mailbox_purge_requests'::regclass,'approval_request_id')))
             OR (c.confrelid='public.approval_policies'::regclass AND (c.conrelid,a.attname) NOT IN (
                 ('public.approval_requests'::regclass,'policy_id'),
                 ('public.drive_access_request_policies'::regclass,'approval_policy_id'),
                 ('public.mailbox_lifecycle_policies'::regclass,'approval_policy_id'))))
    ) THEN
        RAISE EXCEPTION 'V336 requires classification of an unexpected approval dependency';
    END IF;
    IF EXISTS (
        SELECT FROM public.approval_requests r WHERE r.consumer_type='system_upgrade' AND (
            EXISTS (SELECT FROM public.held_inbound_messages x WHERE x.approval_request_id=r.id)
         OR EXISTS (SELECT FROM public.drive_export_grants x WHERE x.approval_id=r.id)
         OR EXISTS (SELECT FROM public.identity_transitions x WHERE x.approval_request_id=r.id
                                                             OR x.rollback_approval_request_id=r.id)
         OR EXISTS (SELECT FROM public.drive_acl_grants x WHERE x.approval_request_id=r.id)
         OR EXISTS (SELECT FROM public.drive_access_request_details x WHERE x.request_id=r.id)
         OR EXISTS (SELECT FROM public.mailbox_purge_requests x WHERE x.approval_request_id=r.id))
    ) OR EXISTS (
        SELECT FROM public.approval_policies p WHERE p.consumer_type='system_upgrade' AND (
            EXISTS (SELECT FROM public.drive_access_request_policies x WHERE x.approval_policy_id=p.id)
         OR EXISTS (SELECT FROM public.mailbox_lifecycle_policies x WHERE x.approval_policy_id=p.id))
    ) THEN
        RAISE EXCEPTION 'V336 requires disposition of references from another workflow';
    END IF;

    EXECUTE format('SET LOCAL ROLE %I',v_ddl);
END;
$preflight$;

-- Keep the original row images and links in the existing FORCE RLS archive.
ALTER TABLE public.retired_approval_records
    DROP CONSTRAINT retired_approval_records_record_kind_check,
    ADD CONSTRAINT retired_approval_records_record_kind_check CHECK (record_kind IN (
        'request','policy','receipt','intent','toggle','setting','upgrade_intent','upgrade_event'));
GRANT INSERT ON public.retired_approval_records TO setjoin_worker;
DO $archive$
DECLARE
    v_ddl name := current_user;
    v_expected bigint;
    v_actual bigint;
BEGIN
    SET LOCAL ROLE setjoin_worker;
    SELECT (SELECT count(*) FROM public.upgrade_intents)
         + (SELECT count(*) FROM public.upgrade_intent_events)
         + (SELECT count(*) FROM public.approval_requests WHERE consumer_type='system_upgrade')
         + (SELECT count(*) FROM public.approval_policies WHERE consumer_type='system_upgrade')
      INTO v_expected;
    INSERT INTO public.retired_approval_records(record_kind,source_key,record_data,record_digest)
    SELECT kind, data->>'id', data, sha256(convert_to(data::text,'UTF8'))
      FROM (
        SELECT 'upgrade_intent' AS kind, to_jsonb(i) AS data FROM public.upgrade_intents i
        UNION ALL SELECT 'upgrade_event',to_jsonb(e) FROM public.upgrade_intent_events e
        UNION ALL SELECT 'request',to_jsonb(r) FROM public.approval_requests r WHERE consumer_type='system_upgrade'
        UNION ALL SELECT 'policy',to_jsonb(p) FROM public.approval_policies p WHERE consumer_type='system_upgrade'
      ) history;
    GET DIAGNOSTICS v_actual = ROW_COUNT;
    IF v_actual <> v_expected THEN RAISE EXCEPTION 'V336 archive incomplete'; END IF;
    EXECUTE format('SET LOCAL ROLE %I',v_ddl);
END;
$archive$;
REVOKE INSERT ON public.retired_approval_records FROM setjoin_worker;

DROP TRIGGER trg_approval_policies_upgrade_generation ON public.approval_policies;
DROP TRIGGER trg_upgrade_intent_events_append_only ON public.upgrade_intent_events;
DROP FUNCTION public.trg_upgrade_policy_generation_fn();
DROP FUNCTION public.upgrade_intent_events_append_only_fn();

-- Fresh migration-only installs have a subset of these reducer signatures.
DROP FUNCTION IF EXISTS public.upgrade_actor_authorized(bigint) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_catalog_record(bigint,text,text,text,text,text,text,jsonb,bigint,text[],timestamptz,timestamptz,text,timestamptz) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_challenge_complete(bigint,uuid,bytea,bytea,text[],text) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_challenge_issue(bigint,text,text,timestamptz,text,uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_console_read(bigint) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_intent_diagnostics(bigint,bigint) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_intent_approve(bigint,bigint,bigint,text,text) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_intent_cancel(bigint,bigint,bigint,text) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_intent_claim(bigint,bigint,text,uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_intent_complete(bigint,bigint,text,uuid,text,text,jsonb) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_intent_preview(bigint,text,text,timestamptz) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_intent_progress(bigint,bigint,text,uuid,text,text,jsonb) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_intent_read(bigint) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_intent_recover(bigint,bigint,text,uuid,text,jsonb) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_intent_request(bigint,text,text,timestamptz,text,uuid,uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_preview_payload(bigint,text,text,timestamptz) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_readiness_record(bigint,text,text,text,text,bigint,bigint,jsonb,integer,timestamptz) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_recovery_context_read(bigint) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_recovery_identity_read() RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_recovery_set_read(bigint,uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_recovery_set_record(bigint,uuid,uuid,text,integer,text,jsonb,timestamptz,timestamptz) RESTRICT;
DROP FUNCTION IF EXISTS public.upgrade_restore_proof_record(bigint,uuid,uuid,text,jsonb,timestamptz) RESTRICT;
DROP FUNCTION public.apply_upgrade_ownership(regprocedure,boolean,boolean);

DROP TABLE public.upgrade_intent_events;
DROP TABLE public.upgrade_intents;
ALTER TABLE public.upgrade_challenges DROP CONSTRAINT upgrade_challenges_elevation_fk;
DROP TABLE public.upgrade_elevations;
DROP TABLE public.upgrade_challenges;
DROP TABLE public.upgrade_readiness;
DROP TABLE public.upgrade_release_catalog;

DO $disposition$
DECLARE
    v_ddl name := current_user;
BEGIN
    SET LOCAL ROLE setjoin_worker;
    DELETE FROM public.approval_requests WHERE consumer_type='system_upgrade';
    DELETE FROM public.approval_policies WHERE consumer_type='system_upgrade';
    EXECUTE format('SET LOCAL ROLE %I',v_ddl);
END;
$disposition$;

ALTER TABLE public.approval_policies
  DROP CONSTRAINT approval_policies_consumer_type_check,
  ADD CONSTRAINT approval_policies_consumer_type_check CHECK (consumer_type IN (
    'mail.external_send','mail.group_moderation','rbac.jit_activation','guest.invite',
    'drive.export','drive.share','drive.access','identity.transition','mailbox.purge'));
ALTER TABLE public.approval_requests
  DROP CONSTRAINT approval_requests_consumer_type_check,
  ADD CONSTRAINT approval_requests_consumer_type_check CHECK (consumer_type IN (
    'mail.external_send','mail.group_moderation','rbac.jit_activation','guest.invite',
    'drive.export','drive.share','drive.access','identity.transition','mailbox.purge'));

-- RENAME preserves rows, FK targets, FORCE RLS and owner identity.
ALTER TABLE public.upgrade_control_state RENAME TO installation_identity;
ALTER TABLE public.installation_identity DROP COLUMN catalog_generation, DROP COLUMN policy_generation;
ALTER TABLE public.upgrade_recovery_sets RENAME TO backup_recovery_sets;
ALTER TABLE public.upgrade_restore_proofs RENAME TO backup_restore_proofs;
ALTER INDEX public.upgrade_recovery_sets_fresh_idx RENAME TO backup_recovery_sets_fresh_idx;
-- V179's CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours')
-- remains in force. Rename the constraints and their backing indexes in place.
ALTER TABLE public.installation_identity RENAME CONSTRAINT upgrade_control_state_pkey TO installation_identity_pkey;
ALTER TABLE public.installation_identity RENAME CONSTRAINT upgrade_control_state_singleton_check TO installation_identity_singleton_check;
ALTER TABLE public.installation_identity RENAME CONSTRAINT upgrade_control_state_installation_id_key TO installation_identity_installation_id_key;
ALTER TABLE public.backup_recovery_sets RENAME CONSTRAINT upgrade_recovery_sets_pkey TO backup_recovery_sets_pkey;
ALTER TABLE public.backup_recovery_sets RENAME CONSTRAINT upgrade_recovery_sets_source_release_id_check TO backup_recovery_sets_source_release_id_check;
ALTER TABLE public.backup_recovery_sets RENAME CONSTRAINT upgrade_recovery_sets_schema_version_check TO backup_recovery_sets_schema_version_check;
ALTER TABLE public.backup_recovery_sets RENAME CONSTRAINT upgrade_recovery_sets_manifest_digest_key TO backup_recovery_sets_manifest_digest_key;
ALTER TABLE public.backup_recovery_sets RENAME CONSTRAINT upgrade_recovery_sets_manifest_digest_check TO backup_recovery_sets_manifest_digest_check;
ALTER TABLE public.backup_recovery_sets RENAME CONSTRAINT upgrade_recovery_sets_status_check TO backup_recovery_sets_status_check;
ALTER TABLE public.backup_recovery_sets RENAME CONSTRAINT upgrade_recovery_sets_checks_check TO backup_recovery_sets_checks_check;
ALTER TABLE public.backup_recovery_sets RENAME CONSTRAINT upgrade_recovery_sets_recorded_by_user_id_fkey TO backup_recovery_sets_recorded_by_user_id_fkey;
ALTER TABLE public.backup_recovery_sets RENAME CONSTRAINT upgrade_recovery_sets_check TO backup_recovery_sets_check;
ALTER TABLE public.backup_restore_proofs RENAME CONSTRAINT upgrade_restore_proofs_pkey TO backup_restore_proofs_pkey;
ALTER TABLE public.backup_restore_proofs RENAME CONSTRAINT upgrade_restore_proofs_recovery_set_id_fkey TO backup_restore_proofs_recovery_set_id_fkey;
ALTER TABLE public.backup_restore_proofs RENAME CONSTRAINT upgrade_restore_proofs_target_id_check TO backup_restore_proofs_target_id_check;
ALTER TABLE public.backup_restore_proofs RENAME CONSTRAINT upgrade_restore_proofs_checks_check TO backup_restore_proofs_checks_check;
ALTER TABLE public.backup_restore_proofs RENAME CONSTRAINT upgrade_restore_proofs_recorded_by_user_id_fkey TO backup_restore_proofs_recorded_by_user_id_fkey;
ALTER TABLE public.backup_restore_proofs RENAME CONSTRAINT upgrade_restore_proofs_recovery_set_id_target_id_key TO backup_restore_proofs_recovery_set_id_target_id_key;

-- Recreate the small owner ledger with the V178 checks, default, owner and
-- policy. The blob-reference inventory tracks explicit hash-bearing columns.
-- No provenance is synthesized, even for older migration ID spellings.
CREATE TABLE public.schema_migration_evidence (
    schema_version     integer PRIMARY KEY CHECK (schema_version > 0),
    release_id         text NOT NULL CHECK (release_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    manifest_digest    text NOT NULL CHECK (manifest_digest ~ '^[a-f0-9]{64}$'),
    migration_id       text NOT NULL CHECK (migration_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
    migration_sha256   text NOT NULL CHECK (migration_sha256 ~ '^[a-f0-9]{64}$'),
    applied_at         timestamptz NOT NULL DEFAULT statement_timestamp()
);
ALTER TABLE public.schema_migration_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.schema_migration_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY schema_migration_owner
    ON public.schema_migration_evidence
    USING (current_user='setjoin_owner')
    WITH CHECK (current_user='setjoin_owner');
ALTER TABLE public.schema_migration_evidence OWNER TO setjoin_owner;

REVOKE ALL ON public.schema_migration_evidence FROM PUBLIC, setjoin_app, setjoin_worker;
DO $evidence$
DECLARE
    v_ddl name := current_user;
BEGIN
    SET LOCAL ROLE setjoin_owner;
    -- Never mistake a filtered source ledger for an empty ledger.
    IF EXISTS (SELECT FROM pg_policy WHERE polrelid='public.upgrade_schema_migration_evidence'::regclass
               AND NOT polpermissive) THEN
        RAISE EXCEPTION 'V336 found an unexpected restrictive evidence policy';
    END IF;
    CREATE POLICY v336_evidence_inventory ON public.upgrade_schema_migration_evidence
        FOR SELECT TO setjoin_owner USING (current_user='setjoin_owner');
    INSERT INTO public.schema_migration_evidence
        (schema_version,release_id,manifest_digest,migration_id,migration_sha256,applied_at)
    SELECT schema_version,release_id,manifest_digest,migration_id,migration_sha256,applied_at
      FROM public.upgrade_schema_migration_evidence;
    IF EXISTS (
        SELECT FROM public.upgrade_schema_migration_evidence old_row
        FULL JOIN public.schema_migration_evidence new_row USING (schema_version)
        WHERE to_jsonb(old_row) IS DISTINCT FROM to_jsonb(new_row)
    ) THEN
        RAISE EXCEPTION 'V336 requires exact preservation of migration evidence';
    END IF;
    EXECUTE format('SET LOCAL ROLE %I',v_ddl);
END;
$evidence$;
DROP TABLE public.upgrade_schema_migration_evidence RESTRICT;

CREATE POLICY backup_owner_read ON public.backup_recovery_sets FOR SELECT TO setjoin_owner
    USING (current_user='setjoin_owner');
CREATE POLICY installation_owner_read ON public.installation_identity FOR SELECT TO setjoin_owner
    USING (current_user='setjoin_owner');

DO $legacy$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname='setjoin_updater') THEN
        REVOKE USAGE ON SCHEMA public FROM setjoin_updater;
    END IF;
END;
$legacy$;

-- Source: sql/reducers/app_notify.sql
-- app_notify.sql: the single choke point for every pg_notify in the reducer
-- layer. Reducers MUST call PERFORM app_notify(channel, payload) instead of
-- pg_notify(channel, payload) directly. This centralizes the reactive push the
-- way notify_state_change centralized bump+push, and makes "did this reducer
-- push?" answerable in one place: a test-only side-channel tees the payload to a
-- log row so a pgTAP test (whose BEGIN…ROLLBACK can never observe a real LISTEN)
-- can assert the push fired, on the right channel, with the right payload —
-- WITHOUT changing any production behavior.
--
-- Why a wrapper, not "intercept pg_notify": pg_notify is a built-in C function
-- and cannot be shadowed or hooked. A SQL wrapper is the only way to tee.
--
-- PROD SAFETY — two independent guards make production structurally untouched:
--   1. The capture is gated on a SESSION GUC, default OFF. current_setting(
--      'app.capture_notify', TRUE) returns NULL when unset (the TRUE second arg
--      suppresses the "unrecognized parameter" error), so production — which
--      never sets it — only enqueues the durable intent.
--   2. _test_notify_log exists ONLY in tests/_fixtures.sql (loaded into
--      mailserver_test only) and is NEVER created by a migration, so it is ABSENT
--      in production. Even if the GUC were somehow set in prod, the INSERT target
--      does not exist there.
-- The real push is emitted UNCONDITIONALLY on BOTH capture branches — capture
-- is purely additive, so behavior is identical with or without the GUC. Tests
-- assert on _test_notify_log, never on a fired LISTEN.
--
-- NOTIFY DECOUPLE (Wave 2.1, #548): feature.notify_decouple is retired here.
-- Every app_notify call unconditionally writes a durable notify_intents row
-- inside the reducer transaction (drained in batches by NotifyIntentDrain on
-- its own short transactions — zero DB-wide NOTIFY queue AccessExclusiveLock
-- on user write commits). The capture tee still fires under app.capture_notify
-- so pgTAP push assertions stay unchanged.
--
-- The plpgsql body late-binds the _test_notify_log table reference at call time,
-- so this reducer loads cleanly even though the fixture table is created AFTER
-- reducers by load-test-schema.sh (and never exists at all in prod).
--
-- Narrow worker-owned SECURITY DEFINER enqueue seam for public.notify_intents
-- (Wave 2.1, #548): notify_intents is FORCE-RLS deny-all to setjoin_app so an
-- app session can never read cross-tenant session_revoke/identity_link intents,
-- while app_notify / emit_wakeup_bell still enqueue validated rows through here.
-- Rejects invalid channels or payloads > 7900 bytes so no malformed row can
-- poison pg_notify and wedge NotifyIntentDrain.
CREATE OR REPLACE FUNCTION app_notify_enqueue_intent(
  p_channel TEXT,
  p_payload TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_payload TEXT := COALESCE(p_payload, '');
BEGIN
  IF p_channel IS NULL OR octet_length(p_channel) = 0 OR octet_length(p_channel) > 63
     OR p_channel !~ '^[a-zA-Z0-9_.:-]+$' THEN
    RAISE EXCEPTION 'app_notify_enqueue_intent: invalid channel %', p_channel
      USING ERRCODE = 'BZ040',
            HINT = '{"type":"invalid_notify_channel"}';
  END IF;
  IF p_channel = 'scope_revoked' THEN
    RAISE EXCEPTION 'app_notify_enqueue_intent: channel scope_revoked is reserved for emit_scope_revoked'
      USING ERRCODE = 'BZ040',
            HINT = '{"type":"reserved_notify_channel"}';
  END IF;
  IF octet_length(v_payload) > 7900 THEN
    RAISE EXCEPTION 'app_notify_enqueue_intent: payload exceeds 7900 bytes'
      USING ERRCODE = 'BZ040',
            HINT = '{"type":"notify_payload_too_large"}';
  END IF;

  INSERT INTO public.notify_intents (channel, payload)
  VALUES (p_channel, v_payload);
END;
$$;

DO $$
DECLARE
  v_granted_create BOOLEAN := FALSE;
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
    IF NOT has_schema_privilege('setjoin_worker', 'public', 'CREATE') THEN
      GRANT CREATE ON SCHEMA public TO setjoin_worker;
      v_granted_create := TRUE;
    END IF;
    ALTER FUNCTION public.app_notify_enqueue_intent(text, text) OWNER TO setjoin_worker;
    IF v_granted_create THEN
      REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
  END IF;
  REVOKE ALL ON FUNCTION public.app_notify_enqueue_intent(text, text) FROM PUBLIC;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
    GRANT EXECUTE ON FUNCTION public.app_notify_enqueue_intent(text, text) TO setjoin_app;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
    GRANT EXECUTE ON FUNCTION public.app_notify_enqueue_intent(text, text) TO setjoin_worker;
  END IF;
END $$;

-- p_channel — the pg_notify channel (e.g. 'tag:'||mailbox_id, 'calendar:'||…).
-- p_payload — the JSON payload text.
CREATE OR REPLACE FUNCTION app_notify(
  p_channel TEXT,
  p_payload TEXT
) RETURNS VOID AS $$
BEGIN
  IF coalesce(current_setting('app.capture_notify', TRUE), '') = 'on' THEN
    INSERT INTO _test_notify_log(channel, payload, seq)
      VALUES (p_channel, p_payload, nextval('_test_notify_log_seq'));
  END IF;

  PERFORM public.app_notify_enqueue_intent(p_channel, p_payload);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/approval_request_cancel.sql (approval_request_cancel)
CREATE OR REPLACE FUNCTION approval_request_cancel(
  p_request_id bigint, p_actor bigint
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
  v_consumer text;
BEGIN
  SELECT consumer_type INTO v_consumer FROM public.approval_requests
   WHERE id = p_request_id AND requester_user_id = p_actor AND status = 'pending'
     AND public.approval_personal_consumer(consumer_type) AND consumer_type <> 'mail.group_moderation'
           AND (public.rls_caller_is_privileged()
                OR p_actor = NULLIF(current_setting('app.current_user_id', true), '')::bigint)
   FOR UPDATE;

  UPDATE public.approval_requests
     SET status = 'cancelled', decided_at = clock_timestamp(), decided_by_user_id = p_actor
   WHERE id = p_request_id AND requester_user_id = p_actor AND consumer_type = v_consumer
     AND status = 'pending' AND expires_at > clock_timestamp();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request not found or not pending' USING ERRCODE = 'BZ125';
  END IF;
  PERFORM public.audit_write(p_actor, 'approval_cancelled', 'approval_request',
                             p_request_id, NULL, NULL, NULL, NULL, 'core');
  PERFORM public.app_notify('approval_decided',
    json_build_object('request_id', p_request_id, 'status', 'cancelled')::text);
  RETURN 'cancelled';
END;
$$;

-- Durable installation identity and operator evidence. Only aggregate counts
-- and opaque sample IDs leave the application recovery context.
-- Source: sql/reducers/installation_identity_read.sql (installation_identity_read)
CREATE OR REPLACE FUNCTION public.installation_identity_read()
RETURNS TABLE (installation_id uuid, timeline_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT i.installation_id, i.timeline_id FROM public.installation_identity i WHERE i.singleton
$$;

-- Source: sql/reducers/backup_require_authority.sql (backup_require_authority)
CREATE OR REPLACE FUNCTION public.backup_require_authority(p_actor bigint)
RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM public.users u
        CROSS JOIN LATERAL public.admin_effective_authority(u.id, true) a
        WHERE u.id = p_actor AND u.enabled AND 'system.upgrade' = ANY(a.perms)
          AND a.scope IS NULL AND a.is_unconfined
    ) THEN
        RAISE EXCEPTION 'global system.upgrade authority is required'
            USING ERRCODE='BZ250', HINT='{"type":"upgrade_authorization_invalid"}';
    END IF;
END;
$$;

-- Source: sql/reducers/backup_recovery_context_read.sql (backup_recovery_context_read)
CREATE OR REPLACE FUNCTION public.backup_recovery_context_read(
    p_actor BIGINT
) RETURNS JSONB
LANGUAGE plpgsql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_control public.installation_identity%ROWTYPE;
    v_schema INTEGER;
    v_users BIGINT;
    v_mailboxes BIGINT;
    v_blobs BIGINT;
    v_blob_bytes BIGINT;
    v_representative_ids JSONB;
BEGIN
    PERFORM public.backup_require_authority(p_actor);
    SELECT * INTO STRICT v_control FROM public.installation_identity WHERE singleton;
    SELECT COALESCE(max(version),0) INTO v_schema FROM schema_migrations;
    SELECT count(*) INTO v_users FROM users;
    SELECT count(*) INTO v_mailboxes FROM mailboxes;
    SELECT count(*),COALESCE(sum(size_bytes),0) INTO v_blobs,v_blob_bytes
      FROM public.blob_live_catalog();
    SELECT COALESCE(jsonb_agg(candidate ORDER BY candidate),'[]'::jsonb)
      INTO v_representative_ids
      FROM (
        (SELECT 'user:'||id::text AS candidate FROM users ORDER BY id LIMIT 4)
        UNION ALL
        (SELECT 'mailbox:'||id::text FROM mailboxes ORDER BY id LIMIT 4)
        UNION ALL
        (SELECT 'blob:'||sha256 FROM public.blob_live_catalog() ORDER BY sha256 LIMIT 4)
      ) sample;
    RETURN jsonb_build_object(
        'installationId',v_control.installation_id::text,
        'timelineId',v_control.timeline_id::text,
        'schemaVersion',v_schema,
        'counts',jsonb_build_object(
            'users',v_users,'mailboxes',v_mailboxes,
            'blobs',v_blobs,'blobBytes',v_blob_bytes
        ),
        'representativeIds',v_representative_ids
    );
END;
$$;

-- Source: sql/reducers/backup_recovery_set_record.sql (backup_recovery_set_record)
CREATE OR REPLACE FUNCTION public.backup_recovery_set_record(
    p_actor BIGINT,
    p_recovery_set_id UUID,
    p_timeline_id UUID,
    p_source_release_id TEXT,
    p_schema_version INTEGER,
    p_manifest_digest TEXT,
    p_checks JSONB,
    p_created_at TIMESTAMPTZ,
    p_expires_at TIMESTAMPTZ
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_control public.installation_identity%ROWTYPE;
    v_digest BYTEA;
    v_set public.backup_recovery_sets%ROWTYPE;
    v_replayed boolean;
    v_now timestamptz;
BEGIN
    PERFORM public.backup_require_authority(p_actor);
    IF p_recovery_set_id IS NULL OR p_timeline_id IS NULL
       OR p_source_release_id IS NULL
       OR p_source_release_id !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
       OR p_schema_version IS NULL OR p_schema_version<=0
       OR p_manifest_digest IS NULL OR p_manifest_digest !~ '^[0-9a-f]{64}$'
       OR p_checks IS NULL OR jsonb_typeof(p_checks)<>'object'
       OR octet_length(p_checks::text)>65536
       OR NOT (p_checks @> '{"database":true,"databaseRestoreList":true,"blobs":true,"configuration":true,"protectedKey":true,"featureToggles":true,"hmac":true}'::jsonb)
       OR p_created_at IS NULL OR p_expires_at IS NULL THEN
        RAISE EXCEPTION 'invalid application recovery-set evidence'
            USING ERRCODE='BZ251',HINT='{"type":"upgrade_argument_invalid","field":"recoverySet"}';
    END IF;
    v_digest := decode(p_manifest_digest,'hex');
    SELECT * INTO STRICT v_control FROM public.installation_identity WHERE singleton;
    IF p_timeline_id <> v_control.timeline_id THEN
        RAISE EXCEPTION 'recovery set timeline differs from current installation timeline'
            USING ERRCODE='BZ245',HINT='{"type":"upgrade_manifest_trust","reason":"timeline_mismatch"}';
    END IF;
    v_now := clock_timestamp();
    IF p_created_at > v_now OR p_created_at <= v_now - interval '24 hours'
       OR p_expires_at <= v_now OR p_expires_at > p_created_at + interval '24 hours' THEN
        RAISE EXCEPTION 'invalid application recovery-set lifetime'
            USING ERRCODE='BZ251',HINT='{"type":"upgrade_argument_invalid","field":"recoverySet"}';
    END IF;
    INSERT INTO public.backup_recovery_sets(
        recovery_set_id,installation_id,timeline_id,source_release_id,
        schema_version,manifest_digest,status,checks,created_at,expires_at,recorded_by_user_id
    ) VALUES (
        p_recovery_set_id,v_control.installation_id,p_timeline_id,p_source_release_id,
        p_schema_version,v_digest,'verified',p_checks,p_created_at,p_expires_at,p_actor
    ) ON CONFLICT DO NOTHING RETURNING * INTO v_set;
    v_replayed := NOT FOUND;
    IF v_replayed THEN
        -- The insert also serializes concurrent first submissions. Never
        -- refresh a timestamp or revive a previously invalidated registration.
        SELECT * INTO v_set FROM public.backup_recovery_sets
         WHERE recovery_set_id=p_recovery_set_id FOR SHARE;
        IF NOT FOUND OR v_set.status <> 'verified'
           OR (v_set.installation_id,v_set.timeline_id,v_set.source_release_id,
               v_set.schema_version,v_set.manifest_digest,v_set.checks,v_set.created_at,v_set.expires_at)
              IS DISTINCT FROM
              (v_control.installation_id,p_timeline_id,p_source_release_id,
               p_schema_version,v_digest,p_checks,p_created_at,p_expires_at) THEN
            RAISE EXCEPTION 'conflicting or invalidated recovery set'
                USING ERRCODE='BZ245',HINT='{"type":"upgrade_manifest_trust","reason":"recovery_set_equivocation"}';
        END IF;
    ELSE
        PERFORM public.audit_write(
            p_actor,'backup_recovery_set_verified','backup_recovery_set',NULL,NULL,
            jsonb_build_object('recoverySetId',p_recovery_set_id,'manifestDigest',p_manifest_digest,
                'timelineId',p_timeline_id,'expiresAt',p_expires_at),NULL,NULL,'core');
        PERFORM public.app_notify('backup_recovery_set_changed',json_build_object(
            'recovery_set_id',p_recovery_set_id,'status','verified')::text);
    END IF;
    IF v_set.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'recovery set expired during registration'
            USING ERRCODE='BZ243',HINT='{"type":"upgrade_readiness_stale","reason":"expired"}';
    END IF;
    RETURN jsonb_build_object(
        'recoverySetId',v_set.recovery_set_id,'manifestDigest',encode(v_set.manifest_digest,'hex'),
        'status',v_set.status,'expiresAt',v_set.expires_at,'replayed',v_replayed);
END;
$$;

-- Source: sql/reducers/backup_recovery_set_read.sql (backup_recovery_set_read)
CREATE OR REPLACE FUNCTION public.backup_recovery_set_read(
    p_actor BIGINT,
    p_recovery_set_id UUID DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_set public.backup_recovery_sets%ROWTYPE;
    v_proof public.backup_restore_proofs%ROWTYPE;
    v_now timestamptz;
BEGIN
    PERFORM public.backup_require_authority(p_actor);
    SELECT s.* INTO v_set FROM public.backup_recovery_sets s
      JOIN public.installation_identity i USING (installation_id, timeline_id)
     WHERE i.singleton AND (p_recovery_set_id IS NULL OR s.recovery_set_id=p_recovery_set_id)
     ORDER BY s.created_at DESC,s.recovery_set_id DESC LIMIT 1;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT * INTO v_proof FROM public.backup_restore_proofs
     WHERE recovery_set_id=v_set.recovery_set_id
     ORDER BY proved_at DESC,proof_id DESC LIMIT 1;
    v_now := clock_timestamp();
    RETURN jsonb_build_object(
        'recoverySetId',v_set.recovery_set_id::text,
        'installationId',v_set.installation_id::text,
        'timelineId',v_set.timeline_id::text,
        'sourceReleaseId',v_set.source_release_id,
        'schemaVersion',v_set.schema_version,
        'manifestDigest',encode(v_set.manifest_digest,'hex'),
        'status',v_set.status,'checks',v_set.checks,
        'createdAt',v_set.created_at,'expiresAt',v_set.expires_at,
        'fresh',(v_set.status='verified' AND v_set.created_at <= v_now
                 AND v_set.created_at > v_now - interval '24 hours' AND v_set.expires_at > v_now),
        'restoreProof',CASE WHEN v_proof.proof_id IS NULL THEN NULL ELSE jsonb_build_object(
            'proofId',v_proof.proof_id::text,'targetId',v_proof.target_id,
            'checks',v_proof.checks,'provedAt',v_proof.proved_at,
            'staleWarning',(v_proof.proved_at<v_now-interval '90 days')
        ) END
    );
END;
$$;

-- Source: sql/reducers/backup_restore_proof_record.sql (backup_restore_proof_record)
CREATE OR REPLACE FUNCTION public.backup_restore_proof_record(
    p_actor BIGINT,
    p_proof_id UUID,
    p_recovery_set_id UUID,
    p_target_id TEXT,
    p_checks JSONB,
    p_proved_at TIMESTAMPTZ
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_set public.backup_recovery_sets%ROWTYPE;
BEGIN
    PERFORM public.backup_require_authority(p_actor);
    IF p_proof_id IS NULL OR p_recovery_set_id IS NULL OR p_target_id IS NULL
       OR p_target_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR p_checks IS NULL OR jsonb_typeof(p_checks)<>'object'
       OR octet_length(p_checks::text)>65536
       OR NOT (p_checks @> '{"isolated":true,"schema":true,"login":true,"mail":true,"blob":true,"protectedConfig":true,"productionEndpointsAbsent":true}'::jsonb)
       OR p_proved_at IS NULL OR p_proved_at > clock_timestamp() THEN
        RAISE EXCEPTION 'invalid isolated restore proof'
            USING ERRCODE='BZ251',HINT='{"type":"upgrade_argument_invalid","field":"restoreProof"}';
    END IF;
    SELECT s.* INTO v_set FROM public.backup_recovery_sets s
      JOIN public.installation_identity i USING (installation_id, timeline_id)
     WHERE i.singleton AND s.recovery_set_id=p_recovery_set_id AND s.status='verified'
     FOR SHARE OF s;
    IF NOT FOUND OR lower(p_target_id)=v_set.installation_id::text OR p_proved_at<v_set.created_at THEN
        RAISE EXCEPTION 'restore proof target is not a new isolated target'
            USING ERRCODE='BZ243',HINT='{"type":"upgrade_readiness_stale","reason":"restore_not_isolated"}';
    END IF;
    INSERT INTO public.backup_restore_proofs(
        proof_id,recovery_set_id,target_id,checks,proved_at,recorded_by_user_id
    ) VALUES(p_proof_id,p_recovery_set_id,p_target_id,p_checks,p_proved_at,p_actor)
    ON CONFLICT DO NOTHING;
    IF FOUND THEN
        PERFORM public.audit_write(
            p_actor,'backup_restore_proof_recorded','backup_recovery_set',NULL,NULL,
            jsonb_build_object('recoverySetId',p_recovery_set_id,'proofId',p_proof_id,
                'targetId',p_target_id,'provedAt',p_proved_at),NULL,NULL,'core');
        PERFORM public.app_notify('backup_restore_proof_changed',json_build_object(
            'recovery_set_id',p_recovery_set_id,'proof_id',p_proof_id)::text);
    ELSIF NOT EXISTS (
        SELECT FROM public.backup_restore_proofs
         WHERE proof_id=p_proof_id AND recovery_set_id=p_recovery_set_id
           AND target_id=p_target_id AND checks=p_checks AND proved_at=p_proved_at
    ) THEN
        RAISE EXCEPTION 'conflicting restore proof'
            USING ERRCODE='BZ245',HINT='{"type":"upgrade_manifest_trust","reason":"proof_equivocation"}';
    END IF;
    RETURN jsonb_build_object('proofId',p_proof_id,'recoverySetId',p_recovery_set_id,
        'targetId',p_target_id,'provedAt',p_proved_at);
END;
$$;

-- Return the newest matching registration, even if invalidated or expired.
-- The locked verifier must independently check the signed source and bytes.
-- Source: sql/reducers/backup_upgrade_input.sql (backup_upgrade_input)
CREATE OR REPLACE FUNCTION public.backup_upgrade_input()
RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_identity public.installation_identity%ROWTYPE;
    v_set public.backup_recovery_sets%ROWTYPE;
    v_schema integer;
    v_now timestamptz;
BEGIN
    IF current_user <> 'setjoin_owner' THEN
        RAISE insufficient_privilege USING MESSAGE='migration owner required';
    END IF;
    SELECT * INTO STRICT v_identity FROM public.installation_identity WHERE singleton;
    SELECT max(version) INTO v_schema FROM public.schema_migrations;
    SELECT * INTO v_set FROM public.backup_recovery_sets
     WHERE installation_id=v_identity.installation_id AND timeline_id=v_identity.timeline_id
       AND schema_version=v_schema
     ORDER BY created_at DESC,recovery_set_id DESC LIMIT 1;
    v_now := clock_timestamp();
    RETURN jsonb_build_object(
        'installationId',v_identity.installation_id,'timelineId',v_identity.timeline_id,
        'schemaVersion',v_schema,'recoverySetId',v_set.recovery_set_id,
        'sourceReleaseId',v_set.source_release_id,'manifestDigest',encode(v_set.manifest_digest,'hex'),
        'status',v_set.status,'checks',v_set.checks,'createdAt',v_set.created_at,'expiresAt',v_set.expires_at,
        'fresh',coalesce(v_set.status='verified' AND v_set.created_at <= v_now
            AND v_set.created_at > v_now - interval '24 hours' AND v_now < v_set.expires_at,false));
END;
$$;

ALTER FUNCTION public.backup_upgrade_input() OWNER TO setjoin_owner;
REVOKE ALL ON FUNCTION public.backup_upgrade_input() FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT EXECUTE ON FUNCTION public.backup_upgrade_input() TO setjoin_owner;

DO $acl$
DECLARE
    v_fn regprocedure;
    v_create boolean := has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
    IF NOT v_create THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    FOREACH v_fn IN ARRAY ARRAY[
        'public.installation_identity_read()'::regprocedure,
        'public.backup_require_authority(bigint)'::regprocedure,
        'public.backup_recovery_context_read(bigint)'::regprocedure,
        'public.backup_recovery_set_record(bigint,uuid,uuid,text,integer,text,jsonb,timestamptz,timestamptz)'::regprocedure,
        'public.backup_recovery_set_read(bigint,uuid)'::regprocedure,
        'public.backup_restore_proof_record(bigint,uuid,uuid,text,jsonb,timestamptz)'::regprocedure
    ] LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker',v_fn);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, setjoin_app',v_fn);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_worker, setjoin_owner',v_fn);
        IF v_fn <> 'public.backup_require_authority(bigint)'::regprocedure THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app',v_fn);
        END IF;
    END LOOP;
    IF NOT v_create THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$acl$;

-- Source: sql/reducers/ensure_admin.sql
-- audit: EXEMPT bootstrap/seed helper outside WP3 MUST classes
CREATE OR REPLACE FUNCTION ensure_default_admin(p_email TEXT, p_password_hash TEXT) RETURNS JSONB
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_domain_name TEXT;
  v_domain_id   BIGINT;
  v_user_id     BIGINT;
  v_role_group_id BIGINT;
BEGIN
  -- Serialize every first-boot actor before inspecting users. This reducer is
  -- reachable only through the local operator CLI, but the database remains the
  -- authority if two SSH sessions or installer retries race.
  PERFORM pg_advisory_xact_lock(1936025198, 1);

  IF EXISTS (SELECT 1 FROM users) THEN
    RETURN jsonb_build_object('admin_created', FALSE, 'reason', 'setup already completed');
  END IF;

  v_domain_name := split_part(p_email, '@', 2);

  IF v_domain_name = '' THEN
    RAISE EXCEPTION 'ensure_admin: invalid email %, cannot extract domain', p_email;
  END IF;

  SELECT id INTO v_domain_id FROM domains WHERE name = v_domain_name;

  IF v_domain_id IS NULL THEN
    INSERT INTO domains (name, is_primary, is_local)
    VALUES (v_domain_name, TRUE, TRUE)
    RETURNING id INTO v_domain_id;
  END IF;

  INSERT INTO users (username, domain_id, email, display_name, password_hash, is_local_admin)
  VALUES (
    split_part(p_email, '@', 1),
    v_domain_id,
    p_email,
    'Administrator',
    p_password_hash,
    TRUE
  )
  RETURNING id INTO v_user_id;

  IF NOT EXISTS (SELECT 1 FROM mailboxes WHERE user_id = v_user_id AND is_primary) THEN
    INSERT INTO mailboxes (user_id, domain_id, email, display_name, type, is_primary)
    VALUES (v_user_id, v_domain_id, p_email, 'Administrator', 'personal', TRUE);
  END IF;

  -- The first-boot administrator must receive authority through the governed
  -- RBAC axis. users.is_admin/is_local_admin are not authorization grants.
  SELECT id
    INTO v_role_group_id
    FROM admin_role_groups
   WHERE name = 'Super Admin'
     AND is_builtin = TRUE;

  IF v_role_group_id IS NULL THEN
    RAISE EXCEPTION 'ensure_admin: built-in Super Admin role is missing';
  END IF;

  INSERT INTO admin_role_assignments (user_id, role_group_id, granted_by)
  VALUES (v_user_id, v_role_group_id, v_user_id)
  ON CONFLICT (user_id, role_group_id) DO NOTHING;

  RETURN jsonb_build_object(
    'admin_created', TRUE,
    'email', p_email,
    'user_id', v_user_id,
    'domain', v_domain_name
  );
END;
$$;

DO $ensure_admin_acl$
DECLARE
  v_create BOOLEAN := FALSE;
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
    v_create := has_schema_privilege('setjoin_worker', 'public', 'CREATE');
    IF NOT v_create THEN
      GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    ALTER FUNCTION public.ensure_default_admin(TEXT, TEXT) OWNER TO setjoin_worker;
    IF NOT v_create THEN
      REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
  END IF;
  REVOKE ALL ON FUNCTION public.ensure_default_admin(TEXT, TEXT) FROM PUBLIC;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
    REVOKE ALL ON FUNCTION public.ensure_default_admin(TEXT, TEXT) FROM setjoin_app;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
    REVOKE ALL ON FUNCTION public.ensure_default_admin(TEXT, TEXT) FROM setjoin_worker;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
    GRANT EXECUTE ON FUNCTION public.ensure_default_admin(TEXT, TEXT) TO setjoin_owner;
  END IF;
END;
$ensure_admin_acl$;

-- Source: sql/reducers/office_admin_list.sql (office_admin_list)
CREATE OR REPLACE FUNCTION office_admin_list(p_user_id bigint)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
BEGIN
  IF NOT (public.drive_has_admin_perm(p_user_id,'office.view')
          OR public.drive_has_admin_perm(p_user_id,'office.manage')) THEN
    RAISE EXCEPTION 'Office management forbidden' USING ERRCODE='BZ323',
      HINT='{"type":"forbidden","detail":"Office view permission required"}';
  END IF;
  RETURN jsonb_build_object(
    'providers',COALESCE((SELECT jsonb_agg(jsonb_build_object(
      'providerId',provider_id,'enabled',enabled,'draining',draining,
      'generation',generation,'routeState',route_state,'configSha256',config_sha256,
      'activeQualificationId',active_qualification_id::text,
      'allowedClassifications',allowed_classifications,
      'allowedPlatforms',allowed_platforms,'allowedFileFamilies',allowed_file_families,
      'entitlementState',entitlement_state,'entitlementRef',entitlement_ref,
      'buildId',build_id,
      'proofDiscoveryUrl',NULLIF(config->>'proofDiscoveryUrl',''),
      'wopiPublicBaseUrl',NULLIF(config->>'wopiPublicBaseUrl',''),
      'editorUrl',NULLIF(config->>'editorUrl',''),
	  'removedAt',removed_at,
      'updatedAt',updated_at) ORDER BY provider_id)
      FROM public.office_provider_policies),'[]'::jsonb),
    'qualifications',COALESCE((SELECT jsonb_agg(jsonb_build_object(
      'qualificationId',q.id::text,'providerId',q.provider_id,
      'providerGeneration',q.provider_generation,'configSha256',q.config_sha256,
      'status',q.status,'profile',q.profile,'checks',q.checks,
      'buildDigest',q.build_digest,'routeRevision',q.route_revision,
      'createdAt',q.created_at,'expiresAt',q.expires_at)
      ORDER BY q.created_at DESC)
      FROM public.office_provider_qualifications q
      WHERE q.created_at>statement_timestamp()-interval '30 days'),'[]'::jsonb),
    'health',COALESCE((SELECT jsonb_agg(row_to_json(h)) FROM (
      SELECT DISTINCT ON (provider_id) provider_id AS "providerId",
        provider_generation AS "providerGeneration",state,
        capacity_state AS "capacityState",facts,observed_at AS "observedAt",
        expires_at AS "expiresAt"
      FROM public.office_provider_health_observations
      ORDER BY provider_id,observed_at DESC,id DESC) h),'[]'::jsonb),
    'operations',COALESCE((SELECT jsonb_agg(jsonb_build_object(
      'operationId',o.id::text,'appId',o.app_id,'kind',o.kind,'state',o.state,
      'stateGeneration',o.state_generation,'phase',o.phase,'progress',o.progress,
      'error',o.error,
      'allowedActions','[]'::jsonb,
      'recovery',NULL,
      'createdAt',o.created_at,'updatedAt',o.updated_at)
      ORDER BY o.created_at DESC)
      FROM public.office_app_operations o
      WHERE o.created_at>statement_timestamp()-interval '30 days'),'[]'::jsonb),
    'features',jsonb_build_object(
      'officeEditing',COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.office_editing'),false),
      'officeLocalOpen',COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.office_local_open'),false),
      'officeManagedDelivery',false)
  );
END;
$$;

-- Source: sql/reducers/office_app_admin_list.sql (office_app_admin_list)
CREATE OR REPLACE FUNCTION office_app_admin_list(p_user_id bigint)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE
  v_provider jsonb;
BEGIN
  IF NOT (public.drive_has_admin_perm(p_user_id,'apps.view')
          OR public.drive_has_admin_perm(p_user_id,'apps.manage')) THEN
    RAISE EXCEPTION 'application management forbidden' USING ERRCODE='BZ323';
  END IF;
  SELECT jsonb_build_object('providerId',p.provider_id,'generation',p.generation,
      'ready',p.route_state IN ('connected_inactive','fenced'),'state',p.route_state,
      'remedy',CASE WHEN p.route_state IN ('connected_inactive','fenced') THEN NULL
        ELSE 'Configure an inactive Office provider under Admin > System > Office' END)
    INTO v_provider
    FROM public.office_provider_policies p
   WHERE p.provider_id='collabora' AND p.removed_at IS NULL;
  -- Managed Collabora CODE delivery is retired (ARCH-042); never advertise
  -- install or recovery actions while preserving historical revisions/ops.
  RETURN jsonb_build_object(
    'app',jsonb_build_object(
      'appId','collabora-code','name','Collabora CODE','channel','test',
      'allowedActions','[]'::jsonb,'providerReadiness',v_provider,
      'managedDeliveryEnabled',false),
    'revisions',COALESCE((SELECT jsonb_agg(jsonb_build_object(
      'revisionId',r.id::text,'revision',r.revision,'providerId',r.provider_id,
      'state',r.state,'imageReference',r.image_reference,'imageDigest',r.image_digest,
      'artifactReceipt',r.artifact_receipt,'runtimeConfig',r.runtime_config,
      'createdAt',r.created_at,'updatedAt',r.updated_at) ORDER BY r.revision DESC)
      FROM public.office_app_revisions r),'[]'::jsonb),
    'operations',COALESCE((SELECT jsonb_agg(jsonb_build_object(
      'operationId',o.id::text,'kind',o.kind,'state',o.state,
      'stateGeneration',o.state_generation,'phase',o.phase,'progress',o.progress,
      'error',o.error,'providerId',o.request->>'providerId',
      'allowedActions','[]'::jsonb,
      'recovery',NULL,
      'createdAt',o.created_at,'updatedAt',o.updated_at) ORDER BY o.created_at DESC)
      FROM public.office_app_operations o
      WHERE o.created_at>statement_timestamp()-interval '30 days'),'[]'::jsonb));
END;
$$;
-- Source: sql/reducers/office_app_operation_request.sql (office_app_operation_request)
CREATE OR REPLACE FUNCTION office_app_operation_request(
  p_user_id bigint,
  p_kind text,
  p_provider_id text,
  p_expected_provider_generation bigint,
  p_idempotency_key uuid,
  p_request jsonb,
  p_reason text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
BEGIN
  IF NOT public.drive_has_admin_perm(p_user_id,'apps.manage') THEN
    RAISE EXCEPTION 'application management forbidden' USING ERRCODE='BZ323',
      HINT='{"type":"forbidden","detail":"apps.manage is required"}';
  END IF;
  RAISE EXCEPTION 'managed Office delivery is retired' USING ERRCODE='BZ327',
    HINT='{"type":"providerUnavailable","detail":"managed Collabora CODE installation is retired"}';
END;
$$;
-- Source: sql/reducers/office_app_operation_recover_request.sql (office_app_operation_recover_request)
CREATE OR REPLACE FUNCTION office_app_operation_recover_request(
  p_user_id bigint,p_operation_id uuid,p_expected_generation bigint,p_reason text
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
BEGIN
  IF NOT public.drive_has_admin_perm(p_user_id,'apps.manage') THEN
    RAISE EXCEPTION 'application management forbidden' USING ERRCODE='BZ323';
  END IF;
  RAISE EXCEPTION 'managed Office delivery is retired' USING ERRCODE='BZ327',
    HINT='{"type":"providerUnavailable","detail":"managed Collabora CODE recovery is retired"}';
END;
$$;

DO $office_acl$
DECLARE
  v_fn regprocedure;
  v_create boolean := has_schema_privilege('setjoin_worker', 'public', 'CREATE');
BEGIN
  IF NOT v_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  FOREACH v_fn IN ARRAY ARRAY[
    'public.office_admin_list(bigint)'::regprocedure,
    'public.office_app_admin_list(bigint)'::regprocedure,
    'public.office_app_operation_request(bigint,text,text,bigint,uuid,jsonb,text)'::regprocedure,
    'public.office_app_operation_recover_request(bigint,uuid,bigint,text)'::regprocedure
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker', v_fn);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', v_fn);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app, setjoin_worker, setjoin_owner', v_fn);
  END LOOP;
  IF NOT v_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$office_acl$;

-- The history and evidence tables must stay protected after the blanket grants.
DO $recovery_acl$
BEGIN
    IF to_regclass('public.upgrade_history') IS NOT NULL THEN
        REVOKE ALL ON public.upgrade_history FROM PUBLIC, setjoin_app, setjoin_worker;
        GRANT SELECT ON public.upgrade_history TO setjoin_app, setjoin_worker;
        REVOKE ALL ON SEQUENCE public.upgrade_history_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
        GRANT SELECT ON SEQUENCE public.upgrade_history_id_seq TO setjoin_worker;
    END IF;
    IF to_regclass('public.installation_identity') IS NOT NULL THEN
        REVOKE ALL ON public.installation_identity, public.schema_migration_evidence,
            public.backup_recovery_sets, public.backup_restore_proofs FROM PUBLIC, setjoin_app, setjoin_worker;
        GRANT SELECT ON public.installation_identity, public.schema_migration_evidence TO setjoin_worker;
        GRANT SELECT, INSERT ON public.backup_recovery_sets, public.backup_restore_proofs TO setjoin_worker;
        -- FOR SHARE serializes proof registration with invalidation.
        GRANT UPDATE(status) ON public.backup_recovery_sets TO setjoin_worker;
        REVOKE ALL ON FUNCTION public.backup_upgrade_input() FROM PUBLIC, setjoin_app, setjoin_worker;
        GRANT EXECUTE ON FUNCTION public.backup_upgrade_input() TO setjoin_owner;
        REVOKE ALL ON FUNCTION public.backup_require_authority(bigint) FROM PUBLIC, setjoin_app;
    END IF;
    IF to_regprocedure('public.ensure_default_admin(text,text)') IS NOT NULL THEN
        DECLARE
            v_admin_create boolean := has_schema_privilege('setjoin_worker','public','CREATE');
        BEGIN
            IF NOT v_admin_create THEN
                GRANT CREATE ON SCHEMA public TO setjoin_worker;
            END IF;
            ALTER FUNCTION public.ensure_default_admin(text,text) OWNER TO setjoin_worker;
            IF NOT v_admin_create THEN
                REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
            END IF;
        END;
        REVOKE ALL ON FUNCTION public.ensure_default_admin(text,text) FROM PUBLIC, setjoin_app, setjoin_worker;
        GRANT EXECUTE ON FUNCTION public.ensure_default_admin(text,text) TO setjoin_owner;
    END IF;
END;
$recovery_acl$;

INSERT INTO public.schema_migrations(version,applied_at) VALUES (336,transaction_timestamp());

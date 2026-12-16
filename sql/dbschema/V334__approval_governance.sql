-- #779. Offline, destructive boundary. Use a verified recovery point, stop
-- writers, drains and GC, and reconcile the object inventory before applying.
-- The package runner supplies a single transaction. A raw replay must refuse
-- before changing generations or inspecting any retired table.
LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
SET LOCAL search_path = pg_catalog, public, pg_temp;
SET LOCAL TIME ZONE 'UTC';
SET LOCAL DateStyle = 'ISO, YMD';

DO $preflight$
BEGIN
    IF (SELECT max(version) FROM public.schema_migrations) IS DISTINCT FROM 333 THEN
        RAISE EXCEPTION 'V334 requires the V333 schema';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname=current_user AND
                   (rolsuper OR (rolname='setjoin_owner' AND NOT rolbypassrls)))
        OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname='setjoin_worker' AND
                        rolbypassrls AND NOT rolsuper AND pg_has_role(current_user,oid,'SET')
                        AND pg_has_role(current_user,oid,'USAGE')) THEN
        RAISE EXCEPTION 'V334 requires DDL authority and the dedicated worker role';
    END IF;
    PERFORM public.admin_authority_fence();
    PERFORM public.feature_registry_lock();
    LOCK TABLE public.approval_policies, public.approval_requests,
               public.hr_expense_receipts IN ACCESS EXCLUSIVE MODE;
    LOCK TABLE public.feature_toggles, public.feature_toggle_registry_state,
               public.system_config, public.notify_intents IN SHARE ROW EXCLUSIVE MODE;
    LOCK TABLE public.blobs, public.blob_gc_state IN SHARE MODE;
    IF (SELECT registry_digest FROM public.feature_toggle_registry_state WHERE singleton)
       IS DISTINCT FROM '6b67628b3dd0a5e1b4daa453bee1e0128b4c37787c7562f1f602eb18c7183858' THEN
        RAISE EXCEPTION 'V334 requires the matching predecessor registry';
    END IF;
END;
$preflight$;

-- No runtime writer or member download path. The original identities, actors,
-- tenant, decision, timestamps and receipt name remain in the row image.
CREATE TABLE public.retired_approval_records (
    record_kind text NOT NULL CHECK (record_kind IN ('request','policy','receipt','intent','toggle','setting')),
    source_key text NOT NULL,
    record_data jsonb NOT NULL CHECK (jsonb_typeof(record_data)='object'),
    record_digest bytea NOT NULL CHECK (record_digest=sha256(convert_to(record_data::text,'UTF8'))),
    blob_sha256 text REFERENCES public.blobs(sha256) ON DELETE RESTRICT,
    archived_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (record_kind,source_key),
    CHECK (source_key IS NOT DISTINCT FROM
           CASE WHEN record_kind IN ('toggle','setting') THEN record_data->>'key' ELSE record_data->>'id' END),
    CHECK ((record_kind='receipt')=(blob_sha256 IS NOT NULL)
           AND blob_sha256 IS NOT DISTINCT FROM record_data->>'blob_sha256')
);
CREATE INDEX retired_approval_records_blob_idx ON public.retired_approval_records(blob_sha256);
ALTER TABLE public.retired_approval_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.retired_approval_records FORCE ROW LEVEL SECURITY;
REVOKE ALL ON public.retired_approval_records FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT,INSERT ON public.retired_approval_records TO setjoin_worker;

DO $archive$
DECLARE
    v_ddl name := current_user;
    v_retired constant text[] := ARRAY['hr.leave','hr.expense'];
    v_table text;
    v_count bigint;
    v_bytes bigint;
BEGIN
    -- Only this dedicated DDL session changes identity. The table owner by
    -- itself cannot establish an inventory through forced row security.
    SET LOCAL ROLE setjoin_worker;
    FOREACH v_table IN ARRAY ARRAY['approval_policies','approval_requests','hr_expense_receipts',
            'feature_toggles','system_config','notify_intents','blobs','retired_approval_records',
            'held_inbound_messages','drive_export_grants','identity_transitions','upgrade_intents',
            'drive_acl_grants','drive_access_request_details','mailbox_purge_requests',
            'drive_access_request_policies','mailbox_lifecycle_policies']
    LOOP
        IF current_user <> 'setjoin_worker'
           OR NOT has_table_privilege(('public.'||v_table)::regclass,'SELECT')
           OR row_security_active(('public.'||v_table)::regclass) THEN
            RAISE EXCEPTION 'V334 requires a complete inventory of %', v_table;
        END IF;
    END LOOP;

    SELECT count(*) INTO v_count FROM public.approval_requests
      WHERE consumer_type=ANY(v_retired)
        AND (status IS NULL OR status NOT IN ('applied','cancelled','denied','expired','skipped'));
    IF v_count<>0 THEN
        RAISE EXCEPTION 'V334 requires prior disposition for % unresolved requests', v_count;
    END IF;
    IF EXISTS (SELECT FROM public.approval_requests r
               LEFT JOIN public.approval_policies p ON p.id=r.policy_id
               WHERE r.policy_id IS NOT NULL
                 AND (r.consumer_type=ANY(v_retired) OR p.consumer_type=ANY(v_retired))
                 AND p.consumer_type IS DISTINCT FROM r.consumer_type) THEN
        RAISE EXCEPTION 'V334 found an inconsistent policy reference';
    END IF;
    IF EXISTS (SELECT FROM public.hr_expense_receipts x
               LEFT JOIN public.approval_requests r ON r.id=x.approval_request_id
               LEFT JOIN public.blobs b ON b.sha256=x.blob_sha256
               WHERE r.consumer_type IS DISTINCT FROM 'hr.expense' OR b.sha256 IS NULL
                  OR b.sha256 !~ '^[0-9a-f]{64}$' OR b.size_bytes<0 OR b.minio_ref='') THEN
        RAISE EXCEPTION 'V334 found an inconsistent receipt or missing blob';
    END IF;

    -- Never let an implicit cascade dispose of another workflow's data.
    -- Reject unclassified links before deleting even a single receipt.
    IF EXISTS (
        SELECT FROM pg_constraint c
          JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=c.conkey[1]
          JOIN pg_attribute f ON f.attrelid=c.confrelid AND f.attnum=c.confkey[1]
         WHERE c.contype='f' AND c.confrelid IN ('public.approval_requests'::regclass,
               'public.approval_policies'::regclass,'public.hr_expense_receipts'::regclass)
           AND (cardinality(c.conkey)<>1 OR f.attname<>'id'
             OR c.confrelid='public.hr_expense_receipts'::regclass
             OR (c.confrelid='public.approval_requests'::regclass AND (c.conrelid,a.attname) NOT IN (
                 ('public.hr_expense_receipts'::regclass,'approval_request_id'),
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
        RAISE EXCEPTION 'V334 requires classification of an unexpected approval dependency';
    END IF;
    IF EXISTS (
        SELECT FROM public.approval_requests r WHERE r.consumer_type=ANY(v_retired) AND (
            EXISTS (SELECT FROM public.held_inbound_messages x WHERE x.approval_request_id=r.id)
         OR EXISTS (SELECT FROM public.drive_export_grants x WHERE x.approval_id=r.id)
         OR EXISTS (SELECT FROM public.identity_transitions x WHERE x.approval_request_id=r.id
                                                             OR x.rollback_approval_request_id=r.id)
         OR EXISTS (SELECT FROM public.upgrade_intents x WHERE x.approval_request_id=r.id)
         OR EXISTS (SELECT FROM public.drive_acl_grants x WHERE x.approval_request_id=r.id)
         OR EXISTS (SELECT FROM public.drive_access_request_details x WHERE x.request_id=r.id)
         OR EXISTS (SELECT FROM public.mailbox_purge_requests x WHERE x.approval_request_id=r.id))
    ) OR EXISTS (
        SELECT FROM public.approval_policies p WHERE p.consumer_type=ANY(v_retired) AND (
            EXISTS (SELECT FROM public.drive_access_request_policies x WHERE x.approval_policy_id=p.id)
         OR EXISTS (SELECT FROM public.mailbox_lifecycle_policies x WHERE x.approval_policy_id=p.id))
    ) THEN
        RAISE EXCEPTION 'V334 requires disposition of references from another workflow';
    END IF;

    -- Keep the source read-only until the exact row images have been checked.
    -- No ambiguous or mismatched intent can be reassigned to a new request.
    IF EXISTS (SELECT FROM public.notify_intents
        WHERE channel IN ('approval_created','approval_decided')
          AND payload IS NOT JSON OBJECT WITH UNIQUE KEYS) THEN
        RAISE EXCEPTION 'V334 requires reconciliation of malformed approval intents';
    END IF;
    IF EXISTS (
        SELECT FROM public.notify_intents n
          LEFT JOIN public.approval_requests r ON r.id::text=CASE WHEN n.channel IN ('approval_created','approval_decided')
               THEN n.payload::jsonb->>'request_id' END
         WHERE n.channel IN ('approval_created','approval_decided')
           AND ((n.payload::jsonb->>'request_id') IS NULL
               OR (n.payload::jsonb->>'request_id') !~ '^[1-9][0-9]*$'
               OR r.id IS NULL
               OR ((r.consumer_type=ANY(v_retired) OR (n.payload::jsonb->>'consumer_type')=ANY(v_retired))
                   AND (n.channel='approval_created' OR n.payload::jsonb ? 'consumer_type')
                   AND r.consumer_type IS DISTINCT FROM n.payload::jsonb->>'consumer_type'))
    ) THEN
        RAISE EXCEPTION 'V334 requires reconciliation of inconsistent approval intents';
    END IF;

    CREATE TEMP VIEW v334_inventory AS
        SELECT 'policy'::text AS kind,p.id::text AS key,to_jsonb(p) AS data,NULL::text AS blob
          FROM public.approval_policies p WHERE p.consumer_type IN ('hr.leave','hr.expense')
        UNION ALL
        SELECT 'request',r.id::text,to_jsonb(r),NULL FROM public.approval_requests r
          WHERE r.consumer_type IN ('hr.leave','hr.expense')
        UNION ALL
        SELECT 'receipt',x.id::text,to_jsonb(x),x.blob_sha256 FROM public.hr_expense_receipts x
        UNION ALL
        SELECT 'intent',n.id::text,to_jsonb(n),NULL FROM public.notify_intents n
          JOIN public.approval_requests r ON r.id::text=CASE WHEN n.channel IN ('approval_created','approval_decided')
               THEN n.payload::jsonb->>'request_id' END
         WHERE n.channel IN ('approval_created','approval_decided')
           AND r.consumer_type IN ('hr.leave','hr.expense')
        UNION ALL
        SELECT 'toggle',f.key,to_jsonb(f),NULL FROM public.feature_toggles f
          WHERE f.key IN ('approval.hr_leave','approval.hr_expense')
        UNION ALL
        SELECT 'setting',s.key,to_jsonb(s),NULL FROM public.system_config s
          WHERE s.key IN ('approval.hr_long_leave_days','approval.hr_expense_tier_cents');

    SELECT count(*),COALESCE(sum(octet_length(data::text)),0) INTO v_count,v_bytes
      FROM pg_temp.v334_inventory;
    IF v_count>25000 OR v_bytes>67108864 THEN
        RAISE EXCEPTION 'V334 requires an operator archive plan for % records (% bytes)',v_count,v_bytes;
    END IF;
    INSERT INTO public.retired_approval_records
          (record_kind,source_key,record_data,record_digest,blob_sha256)
    SELECT kind,key,data,sha256(convert_to(data::text,'UTF8')),blob
      FROM pg_temp.v334_inventory;
    IF (SELECT count(*) FROM public.retired_approval_records)<>v_count OR EXISTS (
        SELECT FROM pg_temp.v334_inventory i
          LEFT JOIN public.retired_approval_records a ON a.record_kind=i.kind AND a.source_key=i.key
         WHERE a.record_data IS DISTINCT FROM i.data OR a.blob_sha256 IS DISTINCT FROM i.blob
            OR a.record_digest IS DISTINCT FROM sha256(convert_to(i.data::text,'UTF8'))
    ) THEN
        RAISE EXCEPTION 'V334 archive verification failed';
    END IF;

    DELETE FROM public.notify_intents n USING public.retired_approval_records a
     WHERE n.channel IN ('approval_created','approval_decided') AND a.record_kind='intent'
       AND a.source_key=n.id::text AND a.record_data=to_jsonb(n);
    DELETE FROM public.hr_expense_receipts x USING public.retired_approval_records a
     WHERE a.record_kind='receipt' AND a.source_key=x.id::text AND a.record_data=to_jsonb(x);
    IF EXISTS (SELECT FROM public.hr_expense_receipts) OR EXISTS (
        SELECT FROM pg_temp.v334_inventory WHERE kind='intent'
    ) THEN
        RAISE EXCEPTION 'V334 dependent record disposition incomplete';
    END IF;
    DELETE FROM public.approval_requests r USING public.retired_approval_records a
     WHERE r.consumer_type=ANY(v_retired) AND a.record_kind='request'
       AND a.source_key=r.id::text AND a.record_data=to_jsonb(r);
    DELETE FROM public.approval_policies p USING public.retired_approval_records a
     WHERE p.consumer_type=ANY(v_retired) AND a.record_kind='policy'
       AND a.source_key=p.id::text AND a.record_data=to_jsonb(p);
    DELETE FROM public.feature_toggles f USING public.retired_approval_records a
     WHERE f.key IN ('approval.hr_leave','approval.hr_expense')
       AND a.record_kind='toggle' AND a.source_key=f.key AND a.record_data=to_jsonb(f);
    DELETE FROM public.system_config s USING public.retired_approval_records a
     WHERE s.key IN ('approval.hr_long_leave_days','approval.hr_expense_tier_cents')
       AND a.record_kind='setting' AND a.source_key=s.key AND a.record_data=to_jsonb(s);
    IF EXISTS (SELECT FROM pg_temp.v334_inventory) THEN
        RAISE EXCEPTION 'V334 source disposition incomplete';
    END IF;
    DROP VIEW pg_temp.v334_inventory;
    EXECUTE format('SET LOCAL ROLE %I',v_ddl);
END;
$archive$;
REVOKE INSERT ON public.retired_approval_records FROM setjoin_worker;
DROP FUNCTION IF EXISTS public.hr_request_create(bigint,text,jsonb) RESTRICT;
DROP FUNCTION IF EXISTS public.hr_approval_decide(bigint,bigint,text,text) RESTRICT;
DROP TABLE public.hr_expense_receipts RESTRICT;


ALTER TABLE public.approval_policies
  DROP CONSTRAINT approval_policies_consumer_type_check,
  ADD CONSTRAINT approval_policies_consumer_type_check CHECK (consumer_type IN (
    'mail.external_send','mail.group_moderation','rbac.jit_activation','guest.invite',
    'drive.export','drive.share','drive.access','identity.transition','mailbox.purge','system_upgrade'));
ALTER TABLE public.approval_requests
  DROP CONSTRAINT approval_requests_consumer_type_check,
  ADD CONSTRAINT approval_requests_consumer_type_check CHECK (consumer_type IN (
    'mail.external_send','mail.group_moderation','rbac.jit_activation','guest.invite',
    'drive.export','drive.share','drive.access','identity.transition','mailbox.purge','system_upgrade'));

CREATE TABLE public.approval_policy_generations (
  consumer_type text PRIMARY KEY CHECK (consumer_type IN (
    'mail.external_send','mail.group_moderation','rbac.jit_activation',
    'drive.export','drive.share','guest.invite')),
  generation bigint NOT NULL DEFAULT 0 CHECK (generation >= 0)
);
INSERT INTO public.approval_policy_generations (consumer_type)
VALUES ('mail.external_send'),('mail.group_moderation'),('rbac.jit_activation'),
       ('drive.export'),('drive.share'),('guest.invite');
ALTER TABLE public.approval_policy_generations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.approval_policy_generations FORCE ROW LEVEL SECURITY;
REVOKE ALL ON public.approval_policy_generations FROM PUBLIC;
DO $acl$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='setjoin_app') THEN
    REVOKE ALL ON public.approval_policy_generations FROM setjoin_app;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='setjoin_worker') THEN
    REVOKE ALL ON public.approval_policy_generations FROM setjoin_worker;
    GRANT SELECT, UPDATE(generation) ON public.approval_policy_generations TO setjoin_worker;
  END IF;
END;
$acl$;

ALTER TABLE public.approval_requests
  ADD COLUMN revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0);
ALTER TABLE public.users
  ADD COLUMN approval_delegation_revision bigint NOT NULL DEFAULT 0 CHECK (approval_delegation_revision >= 0);

DROP FUNCTION IF EXISTS public.rust_approval_policy_create(bigint,jsonb) RESTRICT;
DROP FUNCTION IF EXISTS public.rust_approval_policy_update(bigint,bigint,jsonb) RESTRICT;
DROP FUNCTION IF EXISTS public.rust_approval_policy_delete(bigint,bigint) RESTRICT;
DROP FUNCTION IF EXISTS public.rust_approval_policy_reorder(bigint,jsonb) RESTRICT;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.approval_policies FROM PUBLIC;
DO $acl$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='setjoin_app') THEN
    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.approval_policies FROM setjoin_app;
  END IF;
END;
$acl$;

-- Revision also covers dedicated identity/mailbox commands which own their
-- state transition independently of the personal approvals reducer.
CREATE OR REPLACE FUNCTION public.trg_approval_request_revision()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  NEW.revision := OLD.revision;
  IF (OLD.status = 'pending' AND (
       NEW.status <> OLD.status
       OR NEW.consumer_type IS DISTINCT FROM OLD.consumer_type
       OR NEW.approver_kind IS DISTINCT FROM OLD.approver_kind
       OR NEW.approver_ref IS DISTINCT FROM OLD.approver_ref
       OR NEW.requester_user_id IS DISTINCT FROM OLD.requester_user_id
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.subject IS DISTINCT FROM OLD.subject
       OR NEW.payload IS DISTINCT FROM OLD.payload
     )) OR (OLD.status = 'approved' AND NEW.status = 'cancelled') THEN
    NEW.revision := OLD.revision + 1;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER approval_request_revision
  BEFORE UPDATE ON public.approval_requests
  FOR EACH ROW EXECUTE FUNCTION public.trg_approval_request_revision();
REVOKE ALL ON FUNCTION public.trg_approval_request_revision() FROM PUBLIC;

-- Code generated by feature-registry; DO NOT EDIT.
-- registry-digest: 7a95f54230a74dc2b344ef090679deabbec1e798c9e94a59b0a5d96ffa457cc1
CREATE OR REPLACE FUNCTION public.feature_registry_classify(p_key text)
RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
  SELECT CASE WHEN p_key = ANY (ARRAY[
    'approval.group_moderation',
    'approval.guest_invite',
    'approval.mail_external',
    'approval.rbac',
    'chat.chain_notary',
    'chat.channel_creation',
    'dengbao.sod_mode',
    'drive.space_creation',
    'feature.ad_sync',
    'feature.agent_access',
    'feature.antiphish_contact_graph',
    'feature.antiphish_display_name',
    'feature.antiphish_lookalike',
    'feature.antiphish_strict_mode',
    'feature.app_passwords',
    'feature.arc',
    'feature.biometric_unlock',
    'feature.booking_pages',
    'feature.caldav',
    'feature.captcha',
    'feature.carddav',
    'feature.chat',
    'feature.chat_compliance',
    'feature.clamav',
    'feature.conditional_access',
    'feature.dane',
    'feature.device_lockdown',
    'feature.device_telemetry',
    'feature.device_trust_enforcement',
    'feature.directory_group_authority',
    'feature.disable_basic_auth',
    'feature.dkim',
    'feature.dlp',
    'feature.dmarc',
    'feature.dmarc_reporting',
    'feature.dnssec',
    'feature.drive',
    'feature.drive_access_governance',
    'feature.drive_compliance',
    'feature.drive_emergency_access',
    'feature.exchange_replacement_assessment',
    'feature.external_sender_first_time',
    'feature.external_sender_name_spoof',
    'feature.external_sender_warn',
    'feature.federation',
    'feature.forgot_password',
    'feature.forgot_password_push',
    'feature.gal_carddav',
    'feature.geo_block',
    'feature.greylisting',
    'feature.guest_accounts',
    'feature.imap',
    'feature.journaling',
    'feature.kerberos',
    'feature.ldap_gal',
    'feature.link_protect_rewrite',
    'feature.link_protect_safebrowsing',
    'feature.link_protect_spamhaus',
    'feature.link_protect_strict_mode',
    'feature.mailbox_lifecycle_retention',
    'feature.mdm',
    'feature.meet',
    'feature.meet_breakouts',
    'feature.meet_captions',
    'feature.meet_document_presentation',
    'feature.meet_local_recording',
    'feature.meet_recording',
    'feature.meet_semantic_recording',
    'feature.ml_spam',
    'feature.mta_sts',
    'feature.office_editing',
    'feature.office_local_open',
    'feature.office_managed_delivery',
    'feature.oidc',
    'feature.oidc_op',
    'feature.rate_limit',
    'feature.rbl',
    'feature.require_mfa',
    'feature.retention',
    'feature.saml',
    'feature.smime_verify',
    'feature.smtp_inbound',
    'feature.smtp_submission',
    'feature.spam_ml_detectors',
    'feature.spam_scoring',
    'feature.spf',
    'feature.spray_detect',
    'feature.tarpit',
    'feature.tasks',
    'feature.threat_feed',
    'feature.tls_rpt',
    'feature.token_binding',
    'feature.user_risk',
    'feature.windows_sso_unlock',
    'meet.guest_access',
    'rbac.jit',
    'sharing.defaults'
  ]::text[]) THEN 'known' ELSE 'unknown' END
$$;
UPDATE public.feature_toggle_registry_state
   SET registry_digest='7a95f54230a74dc2b344ef090679deabbec1e798c9e94a59b0a5d96ffa457cc1', updated_at=transaction_timestamp()
 WHERE singleton;

-- Restrict worker ownership transfers to this transaction. Keep any original
-- schema privilege unchanged and remove only a grant made by this migration.
SET LOCAL search_path = public, pg_catalog, pg_temp;
DO $worker_schema$
BEGIN
    IF NOT has_schema_privilege('setjoin_worker','public','CREATE') THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
        PERFORM set_config('setjoin.v334_create_grant','yes',true);
    ELSE
        PERFORM set_config('setjoin.v334_create_grant','no',true);
    END IF;
END;
$worker_schema$;

-- Source: sql/reducers/admin_org_wide_grant.sql (admin_org_wide_grant)
CREATE OR REPLACE FUNCTION admin_org_wide_grant(p_actor bigint, p_perms text[])
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1
      FROM admin_role_assignments ra
      JOIN admin_role_groups rg ON rg.id = ra.role_group_id
     WHERE ra.user_id = p_actor
       AND (ra.expires_at IS NULL OR ra.expires_at > now())
       AND admin_assignment_active(ra.eligible, ra.activated_until)
       AND COALESCE(ra.domain_override, rg.domain_scope) IS NULL
       AND ra.scope_type IS NULL
       AND rg.permissions && p_perms
  );
$$;

-- Source: sql/reducers/approval_personal_consumer.sql (approval_personal_consumer)
CREATE OR REPLACE FUNCTION public.approval_personal_consumer(p_consumer text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SECURITY INVOKER AS $$
  SELECT p_consumer IN ('mail.external_send','mail.group_moderation','rbac.jit_activation',
                        'guest.invite','drive.export','drive.share','drive.access');
$$;

-- Source: sql/reducers/approval_policy_manager.sql (approval_policy_manager)
CREATE OR REPLACE FUNCTION public.approval_policy_manager(p_actor bigint)
RETURNS boolean LANGUAGE sql VOLATILE SECURITY INVOKER AS $$
  SELECT p_actor IS NOT NULL
     AND p_actor IS NOT DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
     AND public.admin_org_wide_grant(p_actor, ARRAY['approvals.manage'])
     AND EXISTS (
       SELECT 1
       FROM public.admin_role_assignments a
       JOIN public.admin_role_groups g ON g.id = a.role_group_id
       JOIN public.users u ON u.id = a.user_id AND u.enabled
       WHERE a.user_id = p_actor
         AND 'approvals.manage' = ANY(g.permissions)
         AND a.scope_type IS NULL AND COALESCE(a.domain_override, g.domain_scope) IS NULL
         AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
         AND public.admin_assignment_active(a.eligible,
               CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END)
     );
$$;

-- Source: sql/reducers/approval_policy_valid.sql (approval_policy_valid)
CREATE OR REPLACE FUNCTION public.approval_policy_valid(p_body jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER AS $$
DECLARE
  v_consumer text := p_body->>'consumerType';
  v_cond jsonb := p_body->'conditions';
  v_spec jsonb := p_body->'approverSpec';
  v_step jsonb;
  v_position bigint;
  v_key text;
  v_value jsonb;
  v_ids jsonb[] := '{}';
BEGIN
  IF jsonb_typeof(p_body) IS DISTINCT FROM 'object'
     OR p_body - ARRAY['consumerType','name','enabled','conditions','requiresApproval','approverSpec'] <> '{}'
     OR jsonb_typeof(p_body->'consumerType') IS DISTINCT FROM 'string'
     OR jsonb_typeof(p_body->'name') IS DISTINCT FROM 'string'
     OR p_body->>'name' !~ '[^[:space:]]'
     OR (p_body ? 'enabled' AND jsonb_typeof(p_body->'enabled') <> 'boolean')
     OR (p_body ? 'requiresApproval' AND jsonb_typeof(p_body->'requiresApproval') <> 'boolean')
     OR jsonb_typeof(v_cond) IS DISTINCT FROM 'object'
     OR jsonb_typeof(v_spec) IS DISTINCT FROM 'object' THEN
    RETURN false;
  END IF;

  FOR v_key, v_value IN SELECT key, value FROM jsonb_each(v_cond)
  LOOP
    IF (v_consumer = 'mail.external_send' AND v_key = 'recipient_domain')
       OR (v_consumer = 'guest.invite' AND v_key = 'invited_domain') THEN
      IF jsonb_typeof(v_value) <> 'string' OR v_cond->>v_key !~ '[^[:space:]]' THEN
        RETURN false;
      END IF;
    ELSIF v_consumer = 'mail.external_send' AND v_key = 'external' THEN
      IF jsonb_typeof(v_value) <> 'boolean' THEN RETURN false; END IF;
    ELSIF (v_consumer = 'guest.invite' AND v_key = 'host_domain_id')
       OR (v_consumer IN ('drive.share','drive.export') AND v_key = 'space_id') THEN
      v_ids := array_append(v_ids, v_value);
    ELSIF v_consumer IN ('drive.share','drive.export') AND v_key = 'classification' THEN
      IF v_value NOT IN ('"regular"','"secure"','"gxp"') THEN RETURN false; END IF;
    ELSIF v_consumer = 'drive.export' AND v_key = 'action' THEN
      IF v_value NOT IN ('"download"','"print"') THEN RETURN false; END IF;
    ELSE
      RETURN false;
    END IF;
  END LOOP;

  IF v_spec ? 'fallback' AND jsonb_typeof(v_spec->'fallback') <> 'array' THEN
    RETURN false;
  END IF;
  FOR v_step, v_position IN
    SELECT value, ordinality FROM jsonb_array_elements(
      jsonb_build_array(v_spec) || COALESCE(v_spec->'fallback', '[]')) WITH ORDINALITY
  LOOP
    IF jsonb_typeof(v_step) <> 'object' THEN RETURN false; END IF;
    CASE v_step->>'kind'
      WHEN 'manager' THEN
        IF v_position <> 1 OR v_step - ARRAY['kind','fallback'] <> '{}' THEN RETURN false; END IF;
      WHEN 'named' THEN
        IF v_step - ARRAY['kind','user_id'] <> '{}' THEN RETURN false; END IF;
        v_ids := array_append(v_ids, v_step->'user_id');
      WHEN 'role_group' THEN
        IF v_position <> 1 OR v_step - ARRAY['kind','role_group_id'] <> '{}' THEN RETURN false; END IF;
        v_ids := array_append(v_ids, v_step->'role_group_id');
      WHEN 'default_admin' THEN
        IF v_step - 'kind' <> '{}' THEN RETURN false; END IF;
      WHEN 'skip' THEN
        -- Only the explicit non-Drive manager fallback may skip. Historical
        -- root skip values have always resolved through the manager path.
        IF v_position = 1 OR v_consumer IN ('drive.share','drive.export')
           OR v_step - 'kind' <> '{}' THEN RETURN false; END IF;
      ELSE
        RETURN false;
    END CASE;
  END LOOP;

  RETURN NOT EXISTS (
    SELECT 1 FROM unnest(v_ids) AS t(id)
    WHERE id IS NULL OR id::text !~ '^[1-9][0-9]{0,18}$' OR id > '9223372036854775807'::jsonb
  );
END;
$$;

-- Source: sql/reducers/approval_policy_mutate.sql (approval_policy_mutate)
CREATE OR REPLACE FUNCTION public.approval_policy_mutate(
  p_actor bigint, p_action text, p_id bigint, p_body jsonb, p_ip text
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_consumer text;
  v_generation bigint;
  v_priority integer;
  v_target bigint := p_id;
  v_row public.approval_policies%ROWTYPE;
  v_policy jsonb;
  v_before jsonb;
  v_after jsonb;
  v_previous bigint[];
  v_ids bigint[];
  v_count bigint;
  v_now timestamptz;
BEGIN
  IF NOT public.approval_policy_manager(p_actor) THEN
    RAISE EXCEPTION 'approvals.manage required' USING ERRCODE = '42501';
  END IF;
  IF p_action IS NULL OR p_action NOT IN ('create','update','delete','reorder')
     OR (p_action IN ('create','reorder')) <> (p_id IS NULL)
     OR (p_action = 'delete' AND p_body IS NOT NULL)
     OR (p_action <> 'delete' AND jsonb_typeof(p_body) IS DISTINCT FROM 'object') THEN
    RAISE EXCEPTION 'invalid approval policy command' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;

  -- Lock order is the authority fence, the consumer (even if no policies
  -- remain), then the target. Repeat the lookup after the generation lock.
  PERFORM public.admin_authority_fence();
  IF NOT public.approval_policy_manager(p_actor) THEN
    RAISE EXCEPTION 'approvals.manage required' USING ERRCODE = '42501';
  END IF;
  IF p_id IS NOT NULL THEN
    SELECT consumer_type INTO v_consumer FROM public.approval_policies WHERE id = p_id;
  ELSE
    v_consumer := p_body->>'consumerType';
  END IF;
  PERFORM 1 FROM public.approval_policy_generations
   WHERE consumer_type = v_consumer FOR UPDATE;
  IF NOT FOUND THEN
    IF p_id IS NOT NULL THEN RETURN 0; END IF;
    RAISE EXCEPTION 'invalid approval policy consumer' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;
  v_now := clock_timestamp();

  IF p_id IS NOT NULL THEN
    SELECT * INTO v_row FROM public.approval_policies
     WHERE id = p_id AND consumer_type = v_consumer FOR UPDATE;
    IF NOT FOUND THEN RETURN 0; END IF;
    v_before := jsonb_build_object('consumerType', v_consumer, 'id', v_row.id,
      'name', v_row.name, 'enabled', v_row.enabled, 'priority', v_row.priority,
      'conditions', v_row.conditions, 'requiresApproval', v_row.requires_approval,
      'approverSpec', v_row.approver_spec);
  END IF;
  IF p_action IN ('create','update') THEN
    IF p_action = 'update' THEN
      IF p_body = '{}' OR p_body ?| ARRAY['id','priority','consumerType'] THEN
        RAISE EXCEPTION 'invalid approval policy patch' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;
      v_policy := (v_before - ARRAY['id','priority']) || p_body;
    ELSE
      v_policy := '{"enabled":false,"requiresApproval":false}'::jsonb || p_body;
    END IF;
    IF NOT public.approval_policy_valid(v_policy) THEN
      RAISE EXCEPTION 'invalid approval policy' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
    END IF;
  END IF;

  CASE p_action
    WHEN 'create' THEN
      SELECT COALESCE(MAX(priority), 0) INTO v_priority
        FROM public.approval_policies WHERE consumer_type = v_consumer;
      IF v_priority = 2147483647 OR EXISTS (
        SELECT 1 FROM public.approval_policies WHERE consumer_type = v_consumer AND priority <= 0
      ) THEN
        RAISE EXCEPTION 'invalid approval priority range' USING ERRCODE = '23505';
      END IF;
      INSERT INTO public.approval_policies
        (consumer_type, name, enabled, priority, conditions, requires_approval, approver_spec)
      SELECT v_consumer, v_policy->>'name', (v_policy->>'enabled')::boolean, v_priority + 1,
             v_policy->'conditions', (v_policy->>'requiresApproval')::boolean, v_policy->'approverSpec'
       WHERE public.approval_policy_manager(p_actor)
      RETURNING * INTO v_row;
      v_target := v_row.id;
    WHEN 'update' THEN
      UPDATE public.approval_policies
         SET name = v_policy->>'name', enabled = (v_policy->>'enabled')::boolean,
             conditions = v_policy->'conditions', requires_approval = (v_policy->>'requiresApproval')::boolean,
             approver_spec = v_policy->'approverSpec', updated_at = v_now
       WHERE id = p_id AND consumer_type = v_consumer AND public.approval_policy_manager(p_actor)
      RETURNING * INTO v_row;
    WHEN 'delete' THEN
      DELETE FROM public.approval_policies
       WHERE id = p_id AND consumer_type = v_consumer AND public.approval_policy_manager(p_actor)
      RETURNING * INTO v_row;
    WHEN 'reorder' THEN
      IF p_body - ARRAY['consumerType','orderedIds'] <> '{}'
         OR jsonb_typeof(p_body->'orderedIds') IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'invalid approval policy order' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;
      IF jsonb_array_length(p_body->'orderedIds') = 0 OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(p_body->'orderedIds')
         WHERE value::text !~ '^[1-9][0-9]{0,18}$' OR value > '9223372036854775807'::jsonb
      ) THEN
        RAISE EXCEPTION 'invalid approval policy IDs' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;
      SELECT array_agg(value::bigint ORDER BY ordinality) INTO v_ids
        FROM jsonb_array_elements_text(p_body->'orderedIds') WITH ORDINALITY;
      SELECT array_agg(id ORDER BY priority), MIN(priority) INTO v_previous, v_priority
        FROM public.approval_policies WHERE consumer_type = v_consumer;
      IF ARRAY(SELECT unnest(v_ids) ORDER BY 1) <> ARRAY(SELECT unnest(v_previous) ORDER BY 1) THEN
        RAISE EXCEPTION 'expected a complete approval policy order' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;
      IF v_priority <= 0 THEN
        RAISE EXCEPTION 'invalid approval priority range' USING ERRCODE = '23505';
      END IF;

      -- Reserve the disjoint negative range while swapping unique priorities.
      UPDATE public.approval_policies p SET priority = -o.position
        FROM unnest(v_ids) WITH ORDINALITY AS o(id, position)
       WHERE p.consumer_type = v_consumer AND p.id = o.id AND public.approval_policy_manager(p_actor);
      GET DIAGNOSTICS v_count = ROW_COUNT;
      IF v_count <> cardinality(v_ids) THEN
        RAISE EXCEPTION 'approval policy order conflict' USING ERRCODE = '23505';
      END IF;
      UPDATE public.approval_policies SET priority = -priority, updated_at = v_now
       WHERE consumer_type = v_consumer AND priority < 0 AND public.approval_policy_manager(p_actor);
      GET DIAGNOSTICS v_count = ROW_COUNT;
      IF v_count <> cardinality(v_ids) THEN
        RAISE EXCEPTION 'approval policy order conflict' USING ERRCODE = '23505';
      END IF;
      v_before := jsonb_build_object('consumerType', v_consumer, 'orderedIds', v_previous);
      v_after := jsonb_build_object('consumerType', v_consumer, 'orderedIds', v_ids);
  END CASE;
  IF p_action <> 'reorder' AND v_row.id IS NULL THEN
    RAISE EXCEPTION 'approvals.manage required' USING ERRCODE = '42501';
  END IF;
  IF p_action IN ('create','update') THEN
    v_after := v_policy || jsonb_build_object('id', v_target, 'priority', v_row.priority);
  END IF;
  UPDATE public.approval_policy_generations
     SET generation = generation + 1
   WHERE consumer_type = v_consumer AND public.approval_policy_manager(p_actor)
  RETURNING generation INTO v_generation;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approvals.manage required' USING ERRCODE = '42501';
  END IF;
  PERFORM public.audit_write(p_actor, 'approval_policy_' || p_action, 'approval_policy',
                             v_target, v_before, v_after, NULLIF(p_ip, '')::inet, '', 'core');
  PERFORM public.app_notify('approval_policy_changed',
    json_build_object('action', p_action, 'consumer_type', v_consumer, 'generation', v_generation)::text);
  RETURN CASE WHEN p_action = 'create' THEN v_target ELSE 1 END;
END;
$$;
ALTER FUNCTION public.approval_policy_mutate(bigint,text,bigint,jsonb,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.approval_policy_mutate(bigint,text,bigint,jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.approval_policy_mutate(bigint,text,bigint,jsonb,text) TO setjoin_owner, setjoin_app, setjoin_worker;

-- Source: sql/reducers/rust_approval_policy_create.sql (rust_approval_policy_create)
CREATE OR REPLACE FUNCTION public.rust_approval_policy_create(p_actor bigint, p_body jsonb, p_ip text)
RETURNS bigint LANGUAGE sql VOLATILE SECURITY INVOKER AS $$
  SELECT public.approval_policy_mutate(p_actor, 'create', NULL, p_body, p_ip);
$$;

-- Source: sql/reducers/rust_approval_policy_update.sql (rust_approval_policy_update)
CREATE OR REPLACE FUNCTION public.rust_approval_policy_update(p_actor bigint, p_id bigint, p_body jsonb, p_ip text)
RETURNS bigint LANGUAGE sql VOLATILE SECURITY INVOKER AS $$
  SELECT public.approval_policy_mutate(p_actor, 'update', p_id, p_body, p_ip);
$$;

-- Source: sql/reducers/rust_approval_policy_delete.sql (rust_approval_policy_delete)
CREATE OR REPLACE FUNCTION public.rust_approval_policy_delete(p_actor bigint, p_id bigint, p_ip text)
RETURNS bigint LANGUAGE sql VOLATILE SECURITY INVOKER AS $$
  SELECT public.approval_policy_mutate(p_actor, 'delete', p_id, NULL, p_ip);
$$;

-- Source: sql/reducers/rust_approval_policy_reorder.sql (rust_approval_policy_reorder)
CREATE OR REPLACE FUNCTION public.rust_approval_policy_reorder(p_actor bigint, p_body jsonb, p_ip text)
RETURNS bigint LANGUAGE sql VOLATILE SECURITY INVOKER AS $$
  SELECT public.approval_policy_mutate(p_actor, 'reorder', NULL, p_body, p_ip);
$$;

-- Source: sql/reducers/approval_request_create.sql (approval_request_create)
CREATE OR REPLACE FUNCTION approval_request_create(
  p_consumer_type text,
  p_requester     bigint,
  p_subject       text,
  p_payload       jsonb,
  p_policy_id     bigint,
  p_approver_kind text,
  p_approver_ref  bigint,
  p_ttl_minutes   int,
  p_domain_id     bigint DEFAULT NULL
) RETURNS bigint AS $$
DECLARE
  v_id        bigint;
  v_domain_id bigint;
  v_actor bigint := NULLIF(current_setting('app.current_user_id', true), '')::bigint;
BEGIN
  SELECT domain_id INTO v_domain_id FROM public.users
   WHERE id = p_requester AND (id = v_actor OR public.rls_caller_is_privileged());

  INSERT INTO public.approval_requests(
    consumer_type, requester_user_id, subject, payload,
    policy_id, approver_kind, approver_ref, expires_at, domain_id
  )
  SELECT p_consumer_type, p_requester, p_subject, p_payload,
         p_policy_id, p_approver_kind, p_approver_ref,
         now() + make_interval(mins => p_ttl_minutes), COALESCE(p_domain_id, v_domain_id)
   WHERE public.rls_caller_is_privileged()
      OR ((public.approval_personal_consumer(p_consumer_type) OR current_user = 'setjoin_worker')
          AND p_requester = v_actor AND v_domain_id IS NOT NULL
          AND (p_domain_id IS NULL OR p_domain_id = v_domain_id OR current_user = 'setjoin_worker'))
      OR (p_consumer_type = 'mail.group_moderation' AND p_requester IS NULL
          AND p_approver_kind = 'user' AND p_approver_ref = v_actor AND p_domain_id IS NOT NULL)
  RETURNING id INTO v_id;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'approval requester forbidden' USING ERRCODE = '42501';
  END IF;

  PERFORM audit_write(
    p_requester,
    'approval_created',
    'approval_request',
    v_id,
    NULL,
    jsonb_build_object('consumer_type', p_consumer_type, 'subject', p_subject),
    NULL,
    NULL,
    'core'
  );

  PERFORM app_notify('approval_created',
    json_build_object('request_id', v_id, 'consumer_type', p_consumer_type)::text);

  RETURN v_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER;

-- Source: sql/reducers/approval_decide.sql (approval_decide)
CREATE OR REPLACE FUNCTION approval_decide(
  p_request_id bigint, p_actor_user_id bigint, p_decision text, p_comment text
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
  v_req record;
  v_status text;
BEGIN
  IF p_actor_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
      p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'actor is not authorized to decide this request' USING ERRCODE = 'BZ107';
  END IF;

  SELECT requester_user_id, approver_kind, approver_ref, consumer_type, expires_at
    INTO v_req FROM public.approval_requests
   WHERE id = p_request_id AND status = 'pending'
     AND (public.approval_personal_consumer(consumer_type)
          OR current_user = 'setjoin_worker')
     AND (requester_user_id = p_actor_user_id
          OR (approver_kind = 'user' AND approver_ref = p_actor_user_id)
          OR (approver_kind = 'role_group' AND EXISTS (
            SELECT 1 FROM public.admin_role_assignments a
             WHERE a.user_id = p_actor_user_id AND a.role_group_id = approver_ref))
          -- Mailbox purge has already resolved and locked the protected
          -- request in a worker-owned function. Preserve BZ107 for a different
          -- reviewer. The UPDATE still requires the live assigned approver.
          OR (consumer_type = 'mailbox.purge' AND current_user = 'setjoin_worker')
          OR public.rls_caller_is_privileged())
   FOR UPDATE;
  IF NOT FOUND OR v_req.expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'approval request not found or not pending' USING ERRCODE = 'BZ108';
  END IF;
  IF v_req.requester_user_id = p_actor_user_id THEN
    RAISE EXCEPTION 'requester cannot decide their own request' USING ERRCODE = 'BZ106';
  END IF;
  v_status := CASE p_decision WHEN 'approve' THEN 'approved' WHEN 'deny' THEN 'denied' END;
  IF v_status IS NULL THEN
    RAISE EXCEPTION 'decision must be ''approve'' or ''deny''' USING ERRCODE = 'BZ108';
  END IF;

  -- now() is fixed at transaction start. Recheck all time windows against
  -- the wall clock after the lock, including an eligible role's JIT window.
  UPDATE public.approval_requests r
     SET status = v_status, decided_by_user_id = p_actor_user_id,
         decided_at = clock_timestamp(), decision_comment = p_comment
   WHERE r.id = p_request_id AND r.consumer_type = v_req.consumer_type
     AND r.status = 'pending' AND r.expires_at > clock_timestamp()
     AND r.requester_user_id IS DISTINCT FROM p_actor_user_id
     AND EXISTS (SELECT 1 FROM public.users u WHERE u.id = p_actor_user_id AND u.enabled)
     AND ((r.approver_kind = 'user' AND r.approver_ref = p_actor_user_id)
       OR (r.approver_kind = 'role_group' AND EXISTS (
           SELECT 1 FROM public.admin_role_assignments a
            WHERE a.user_id = p_actor_user_id AND a.role_group_id = r.approver_ref
              AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
              AND public.admin_assignment_active(a.eligible,
                    CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END)
       )));
  IF NOT FOUND THEN
    IF v_req.expires_at <= clock_timestamp() THEN
      RAISE EXCEPTION 'approval request not found or not pending' USING ERRCODE = 'BZ108';
    END IF;
    RAISE EXCEPTION 'actor is not authorized to decide this request' USING ERRCODE = 'BZ107';
  END IF;
  PERFORM public.audit_write(p_actor_user_id, 'approval_' || v_status, 'approval_request',
                             p_request_id, NULL, NULL, NULL, p_comment, 'core');
  PERFORM public.app_notify('approval_decided',
    json_build_object('request_id', p_request_id, 'status', v_status)::text);
  RETURN v_status;
END;
$$;

-- Source: sql/reducers/approval_request_cancel.sql (approval_request_cancel)
CREATE OR REPLACE FUNCTION approval_request_cancel(
  p_request_id bigint, p_actor bigint
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
  v_consumer text;
BEGIN
  SELECT consumer_type INTO v_consumer FROM public.approval_requests
   WHERE id = p_request_id AND requester_user_id = p_actor AND status = 'pending'
     AND ((public.approval_personal_consumer(consumer_type) AND consumer_type <> 'mail.group_moderation'
           AND (public.rls_caller_is_privileged()
                OR p_actor = NULLIF(current_setting('app.current_user_id', true), '')::bigint))
          OR (consumer_type = 'system_upgrade' AND current_user = 'setjoin_worker'))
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

-- Source: sql/reducers/approval_expire_due.sql (approval_expire_due)
CREATE OR REPLACE FUNCTION approval_expire_due()
RETURNS int LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
  v_req record;
  v_count integer := 0;
  v_cutoff timestamptz := clock_timestamp();
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'approval expiry requires worker authority' USING ERRCODE = '42501';
  END IF;
  FOR v_req IN
    SELECT id, consumer_type FROM public.approval_requests
     WHERE status = 'pending' AND expires_at <= v_cutoff
       AND public.approval_personal_consumer(consumer_type)
     ORDER BY expires_at, id LIMIT 100 FOR UPDATE SKIP LOCKED
  LOOP
    UPDATE public.approval_requests SET status = 'expired', decided_at = v_cutoff
     WHERE id = v_req.id AND consumer_type = v_req.consumer_type
       AND status = 'pending' AND expires_at <= v_cutoff;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval expiry conflict' USING ERRCODE = 'BZ108';
    END IF;
    IF v_req.consumer_type = 'mail.external_send' THEN
      PERFORM public.mail_external_ndr(v_req.id, 'Approval window expired.');
    ELSIF v_req.consumer_type = 'mail.group_moderation' THEN
      DELETE FROM public.held_inbound_messages WHERE approval_request_id = v_req.id;
    END IF;
    PERFORM public.audit_write(NULL, 'approval_expired', 'approval_request', v_req.id,
      NULL, jsonb_build_object('consumer_type', v_req.consumer_type),
      NULL, 'approval window expired', 'core');
    PERFORM public.app_notify('approval_decided',
      json_build_object('request_id', v_req.id, 'status', 'expired')::text);
    v_count := v_count + 1;
  END LOOP;
  RETURN v_count;
END;
$$;

-- Source: sql/reducers/approval_resolve_approver.sql (approval_resolve_approver)
CREATE OR REPLACE FUNCTION approval_resolve_approver(
  p_requester     bigint,
  p_approver_spec jsonb
) RETURNS TABLE(kind text, ref bigint, skip boolean) AS $$
DECLARE
  v_kind     text;
  v_manager  bigint;
  v_elem     jsonb;
  v_out_kind text;
  v_out_ref  bigint;
  v_out_skip boolean := false;
BEGIN
  v_kind := p_approver_spec->>'kind';

  IF v_kind = 'named' THEN
    v_out_kind := 'user';
    v_out_ref  := (p_approver_spec->>'user_id')::bigint;

  ELSIF v_kind = 'default_admin' THEN
    v_out_kind := 'user';
    SELECT (value#>>'{}')::bigint INTO v_out_ref
      FROM public.system_config WHERE key = 'approval.default_approver_user_id';

  ELSIF v_kind = 'role_group' THEN
    v_out_kind := 'role_group';
    v_out_ref  := (p_approver_spec->>'role_group_id')::bigint;

  ELSE
    -- Manager is also the historical fail-closed path for unrecognized root
    -- kinds. An old root skip never becomes an effective exemption.
    SELECT manager_id INTO v_manager FROM users WHERE id = p_requester;
    IF v_manager IS NOT NULL THEN
      v_out_kind := 'user';
      v_out_ref  := v_manager;
    ELSE
      -- manager is NULL: walk fallback[] in order, first match wins.
      FOR v_elem IN SELECT value FROM jsonb_array_elements(p_approver_spec->'fallback') AS value
      LOOP
        IF v_elem->>'kind' = 'skip' THEN
          v_out_skip := true;
          EXIT;
        ELSIF v_elem->>'kind' = 'named' THEN
          v_out_kind := 'user';
          v_out_ref  := (v_elem->>'user_id')::bigint;
          EXIT;
        ELSIF v_elem->>'kind' = 'default_admin' THEN
          v_out_kind := 'user';
          v_out_ref  := (SELECT (value#>>'{}')::bigint FROM system_config WHERE key = 'approval.default_approver_user_id');
          EXIT;
        END IF;
      END LOOP;

      -- chain exhausted (or no fallback key / no matching elem) — fail-closed to default_admin.
      IF v_out_kind IS NULL AND NOT v_out_skip THEN
        v_out_kind := 'user';
        v_out_ref  := (SELECT (value#>>'{}')::bigint FROM system_config WHERE key = 'approval.default_approver_user_id');
      END IF;
    END IF;
  END IF;

  -- OOO entrust (QoL #23): a request resolving to a specific person is rerouted to that
  -- person's active delegate. Only the 'user' kind is substituted — role_group approvers
  -- already share visibility and decide rights, so per-person OOO doesn't apply, and a
  -- skip terminal stays a skip.
  IF v_out_kind = 'user' THEN
    v_out_ref := approval_active_delegate(v_out_ref);
  END IF;

  RETURN QUERY SELECT v_out_kind, v_out_ref, v_out_skip;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER;

-- Source: sql/reducers/set_approval_delegation.sql (set_approval_delegation)
CREATE OR REPLACE FUNCTION set_approval_delegation(
  p_user_id bigint, p_delegate_user_id bigint,
  p_starts_at timestamptz DEFAULT NULL, p_ends_at timestamptz DEFAULT NULL
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_domain_id bigint;
  v_revision bigint;
  v_before jsonb;
  v_after jsonb;
BEGIN
  IF p_user_id IS NULL OR (NOT public.rls_caller_is_privileged()
     AND p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'approval delegation forbidden' USING ERRCODE = '42501';
  END IF;
  SELECT domain_id INTO v_domain_id FROM public.users WHERE id = p_user_id AND enabled FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval delegation forbidden' USING ERRCODE = '42501';
  END IF;
  IF p_delegate_user_id IS NOT NULL THEN
    IF p_starts_at IS NULL OR p_ends_at IS NULL OR p_ends_at <= p_starts_at THEN
      RAISE EXCEPTION 'approval delegation end must be after start'
        USING ERRCODE = 'BZ119', HINT = jsonb_build_object('type', 'delegation_date_range',
              'starts_at', p_starts_at, 'ends_at', p_ends_at)::text;
    END IF;
    IF p_delegate_user_id = p_user_id THEN
      RAISE EXCEPTION 'cannot delegate approvals to yourself'
        USING ERRCODE = 'BZ119', HINT = '{"type":"delegate_invalid"}';
    END IF;
  END IF;

  SELECT jsonb_build_object('delegate_user_id', delegate_user_id, 'starts_at', starts_at, 'ends_at', ends_at)
    INTO v_before FROM public.approval_delegations
   WHERE delegator_user_id = p_user_id ORDER BY created_at DESC, id DESC LIMIT 1;
  DELETE FROM public.approval_delegations WHERE delegator_user_id = p_user_id;
  IF p_delegate_user_id IS NOT NULL THEN
    INSERT INTO public.approval_delegations (delegator_user_id, delegate_user_id, starts_at, ends_at)
    SELECT p_user_id, u.id, p_starts_at, p_ends_at FROM public.users u
     WHERE u.id = p_delegate_user_id AND u.domain_id = v_domain_id AND u.enabled
    RETURNING jsonb_build_object('delegate_user_id', delegate_user_id, 'starts_at', starts_at, 'ends_at', ends_at)
         INTO v_after;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'delegate not found in your organization'
        USING ERRCODE = 'BZ119', HINT = '{"type":"delegate_invalid"}';
    END IF;
  END IF;
  UPDATE public.users SET approval_delegation_revision = approval_delegation_revision + 1
   WHERE id = p_user_id AND domain_id = v_domain_id AND enabled
  RETURNING approval_delegation_revision INTO STRICT v_revision;
  PERFORM public.audit_write(p_user_id,
    CASE WHEN p_delegate_user_id IS NULL THEN 'approval_delegation_clear' ELSE 'approval_delegation_set' END,
    'approval_delegation', p_user_id, v_before, v_after, NULL, NULL, 'core');
  PERFORM public.app_notify('approval_delegation_changed',
    json_build_object('user_id', p_user_id, 'revision', v_revision, 'active', p_delegate_user_id IS NOT NULL)::text);
END;
$$;
ALTER FUNCTION public.set_approval_delegation(bigint,bigint,timestamptz,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.set_approval_delegation(bigint,bigint,timestamptz,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.set_approval_delegation(bigint,bigint,timestamptz,timestamptz) TO setjoin_owner, setjoin_app, setjoin_worker;

-- Source: sql/reducers/effective_capabilities.sql (effective_capabilities)
CREATE OR REPLACE FUNCTION effective_capabilities(
    p_mailbox_id BIGINT
) RETURNS JSONB AS $$
DECLARE
    v_user_id                BIGINT;
    v_lockdown_toggle        BOOLEAN;
    v_external_labels_toggle BOOLEAN;
    v_external_labels_user   BOOLEAN;
    v_guest_accounts_toggle  BOOLEAN;
    v_guest_invite_toggle    BOOLEAN;
    v_apps                   JSONB;
    v_features               JSONB;
BEGIN
    -- R1: derive user_id from the authenticated account's mailbox via the resolver seam.
    SELECT s.user_id INTO v_user_id
      FROM account_scope(p_mailbox_id) s;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account mailbox % not found', p_mailbox_id
            USING ERRCODE = 'BZ001',
                  HINT    = jsonb_build_object(
                                'type',       'not_found',
                                'account_id', p_mailbox_id
                            )::TEXT;
    END IF;

    -- device_lockdown defaults FALSE (it is a restriction, not a feature grant)
    SELECT COALESCE(
        (SELECT enabled FROM feature_toggles WHERE key = 'feature.device_lockdown'), FALSE
    ) INTO v_lockdown_toggle;

    SELECT COALESCE(
        (SELECT enabled FROM feature_toggles WHERE key = 'feature.external_sender_warn'), TRUE
    ) INTO v_external_labels_toggle;

    SELECT COALESCE(external_sender_warning, TRUE)
      INTO v_external_labels_user
      FROM users
     WHERE id = v_user_id;

    -- Guest invite capabilities are security-sensitive grants: missing rows
    -- fail CLOSED. guest_invite is the effective AND used by the client.
    SELECT COALESCE((SELECT enabled FROM feature_toggles
                      WHERE key = 'feature.guest_accounts'), FALSE)
      INTO v_guest_accounts_toggle;
    SELECT v_guest_accounts_toggle AND COALESCE((SELECT enabled FROM feature_toggles
                      WHERE key = 'approval.guest_invite'), FALSE)
      INTO v_guest_invite_toggle;

    -- App access: delegate directly to check_user_app_entitlement(v_user_id, ...).
    v_apps := jsonb_build_object(
        'mail',      check_user_app_entitlement(v_user_id, 'mail'),
        'calendar',  check_user_app_entitlement(v_user_id, 'calendar'),
        'contacts',  check_user_app_entitlement(v_user_id, 'contacts'),
        'tasks',     check_user_app_entitlement(v_user_id, 'tasks'),
        'drive',     check_user_app_entitlement(v_user_id, 'drive'),
        'chat',      check_user_app_entitlement(v_user_id, 'chat'),
        'meet',      check_user_app_entitlement(v_user_id, 'meet'),
        -- Mirror the Mine and Pending views in /api/me/approvals. Admin
        -- visibility alone does not make a request a personal assignment.
        'approvals', v_user_id IS NOT NULL AND NOT is_guest_account(v_user_id)
            AND (EXISTS (
                    SELECT 1 FROM approval_requests r
                     WHERE r.requester_user_id = v_user_id
                       AND public.approval_personal_consumer(r.consumer_type)
                ) OR EXISTS (
                    SELECT 1 FROM approval_requests r
                     WHERE r.status = 'pending' AND r.expires_at > statement_timestamp()
                       AND public.approval_personal_consumer(r.consumer_type)
                       AND r.requester_user_id IS DISTINCT FROM v_user_id
                       AND r.approver_kind = 'user'
                       AND r.approver_ref = v_user_id
                ) OR EXISTS (
                    SELECT 1 FROM admin_role_assignments a
                    JOIN approval_requests r ON r.approver_kind = 'role_group'
                                            AND r.approver_ref = a.role_group_id
                     WHERE a.user_id = v_user_id
                       AND (a.expires_at IS NULL OR a.expires_at > now())
                       AND admin_assignment_active(a.eligible, a.activated_until)
                       AND r.status = 'pending' AND r.expires_at > statement_timestamp()
                       AND public.approval_personal_consumer(r.consumer_type)
                       AND r.requester_user_id IS DISTINCT FROM v_user_id
                ))
    );

    -- Features: non-app capabilities.
    v_features := jsonb_build_object(
        'device_lockdown', v_lockdown_toggle,
        'external_labels', v_external_labels_toggle AND COALESCE(v_external_labels_user, TRUE),
        'guest_accounts',  v_guest_accounts_toggle,
        'guest_invite',    v_guest_invite_toggle
    );

    RETURN jsonb_build_object('apps', v_apps, 'features', v_features);
END;
$$ LANGUAGE plpgsql STABLE;

-- Source: sql/reducers/rbac_approval_decide.sql (rbac_approval_decide)
CREATE OR REPLACE FUNCTION rbac_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text
) RETURNS text AS $$
DECLARE
  v_status text;
  v_req    record;
  v_window timestamptz;
BEGIN
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

  SELECT requester_user_id, payload INTO v_req
    FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'rbac.jit_activation'
     AND status = v_status AND decided_by_user_id = p_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request does not match rbac.jit_activation' USING ERRCODE = 'BZ108';
  END IF;

  IF v_status = 'approved' THEN

    -- open the time-boxed window using the same clamp/cap logic as self-service;
    -- returns NULL when the eligible assignment was revoked/expired since the request was created.
    v_window := admin_role_window_open(
      v_req.requester_user_id,
      (v_req.payload->>'role_group_id')::bigint,
      (v_req.payload->>'duration_minutes')::int
    );

    -- BZ110: guard against a false approval_applied audit when no window was actually opened.
    -- The RAISE rolls back the whole transaction; the request stays 'pending' and the expiry
    -- sweep will clean it up. No approval_applied audit is written.
    IF v_window IS NULL THEN
      RAISE EXCEPTION 'assignment no longer eligible at apply' USING ERRCODE = 'BZ110';
    END IF;

    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'rbac.jit_activation'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
    END IF;

    PERFORM audit_write(
      p_actor,
      'approval_applied',
      'approval_request',
      p_request_id,
      NULL,
      jsonb_build_object(
        'role_group_id', v_req.payload->>'role_group_id',
        'requester',     v_req.requester_user_id
      ),
      NULL,
      p_comment,
      'core'
    );

    RETURN 'applied';
  END IF;

  RETURN v_status;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER;

-- Source: sql/reducers/mail_external_approval_decide.sql (mail_external_approval_decide)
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
  v_p      jsonb;
  v_sent_id bigint;
  v_rcpts jsonb;
  v_recipient jsonb;
  v_ordinal bigint;
  v_origin text;
  v_previous_request text;
BEGIN
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

  SELECT payload INTO v_p FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'mail.external_send'
     AND status = v_status AND decided_by_user_id = p_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request does not match mail.external_send' USING ERRCODE = 'BZ108';
  END IF;

  IF v_status = 'approved' THEN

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
    PERFORM set_config('app.mail_approval_request_id',COALESCE(v_previous_request,''),true);

    IF v_sent_id IS NULL THEN
      RAISE EXCEPTION 'approved send did not complete' USING ERRCODE = 'BZ108';
    END IF;
    IF v_origin IN ('smtp_submission','jmap_submission') THEN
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

    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'mail.external_send'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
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

-- Source: sql/reducers/group_moderation_approval_decide.sql (group_moderation_approval_decide)
CREATE OR REPLACE FUNCTION group_moderation_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text
) RETURNS text AS $$
DECLARE
  v_status text;
  v_p      jsonb;
BEGIN
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

  -- Consume the hold exactly once. A missing or duplicate hold cannot be
  -- reported as a successful release. Delivery failure restores the hold.
  DELETE FROM public.held_inbound_messages h
   WHERE h.approval_request_id = p_request_id
     AND EXISTS (SELECT 1 FROM public.approval_requests r
                  WHERE r.id = h.approval_request_id AND r.consumer_type = 'mail.group_moderation'
                    AND r.status = v_status AND r.decided_by_user_id = p_actor)
  RETURNING h.deliver_params INTO v_p;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'held group message not found' USING ERRCODE = 'BZ108';
  END IF;
  IF v_status = 'approved' THEN
    PERFORM public.deliver_json(v_p);
    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'mail.group_moderation'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
    END IF;

    PERFORM audit_write(
      p_actor, 'approval_applied', 'approval_request', p_request_id,
      NULL, jsonb_build_object('consumer_type', 'mail.group_moderation'),
      NULL, p_comment, 'core'
    );

    RETURN 'applied';
  END IF;

  RETURN v_status;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER;

-- Source: sql/reducers/drive_export_approval_decide.sql (drive_export_approval_decide)
CREATE OR REPLACE FUNCTION drive_export_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_status text;
  v_req    record;
BEGIN
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

  SELECT requester_user_id, payload INTO v_req
    FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'drive.export'
     AND status = v_status AND decided_by_user_id = p_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request does not match drive.export' USING ERRCODE = 'BZ108';
  END IF;

  IF v_status = 'approved' THEN
    INSERT INTO drive_export_grants
      (version_id, space_id, grantee, action, token_hash, approval_id, minted_by, expires_at)
    VALUES ((v_req.payload->>'version_id')::bigint,
            (v_req.payload->>'space_id')::bigint,
            v_req.requester_user_id,
            v_req.payload->>'action',
            v_req.payload->>'token_hash',
            p_request_id,
            p_actor,
            now() + ((v_req.payload->>'ttl_minutes')::int || ' minutes')::interval);  -- G2

    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'drive.export'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
    END IF;
    PERFORM drive_access_audit(p_actor, (v_req.payload->>'space_id')::bigint, 'export.approve',
                               'version', (v_req.payload->>'version_id')::bigint,
                               NULL, jsonb_build_object('request_id', p_request_id,
                                                        'action', v_req.payload->>'action'),
                               NULL, p_comment);
    RETURN 'applied';
  END IF;

  PERFORM drive_access_audit(p_actor, (v_req.payload->>'space_id')::bigint, 'export.deny',
                             'version', (v_req.payload->>'version_id')::bigint,
                             NULL, jsonb_build_object('request_id', p_request_id), NULL, p_comment);
  RETURN v_status;
END;
$$;
ALTER FUNCTION public.drive_export_approval_decide(bigint,bigint,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.drive_export_approval_decide(bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_export_approval_decide(bigint,bigint,text,text) TO setjoin_owner, setjoin_app, setjoin_worker;

-- Source: sql/reducers/drive_share_approval_decide.sql (drive_share_approval_decide)
CREATE OR REPLACE FUNCTION drive_share_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_status text;
  v_req    record;
  v_space_id bigint;
  v_grantee bigint;
  v_acl_mode text;
  v_bump record;
BEGIN
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

  SELECT requester_user_id, payload INTO v_req
    FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'drive.share'
     AND status = v_status AND decided_by_user_id = p_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request does not match drive.share' USING ERRCODE = 'BZ108';
  END IF;

  IF v_status = 'approved' THEN
    IF (v_req.payload->>'role') NOT IN ('manager','editor','viewer') THEN
      RAISE EXCEPTION 'invalid role in payload' USING ERRCODE = 'BZ141',
        HINT = '{"type":"invalidArguments","detail":"role must be manager|editor|viewer"}';
    END IF;
    v_space_id:=(v_req.payload->>'space_id')::bigint;
    v_grantee:=(v_req.payload->>'grantee')::bigint;
    SELECT acl_mode INTO v_acl_mode FROM public.drive_spaces WHERE id=v_space_id;
    PERFORM public.drive_tree_lock(v_space_id);
    INSERT INTO drive_space_members (space_id, user_id, role, granted_by)
    VALUES (v_space_id, v_grantee,
            v_req.payload->>'role', v_req.requester_user_id)
    ON CONFLICT (space_id, user_id) DO UPDATE SET role = EXCLUDED.role;

    IF v_acl_mode='acl' THEN
      SELECT * INTO v_bump FROM public.drive_acl_bump(
        v_space_id,'user',v_grantee,NULL,'member_grant');
    END IF;

    UPDATE public.approval_requests ar SET status = 'applied'
     WHERE ar.id = p_request_id AND ar.consumer_type = 'drive.share'
       AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
    END IF;
    PERFORM drive_access_audit(p_actor, v_space_id, 'share.approved',
                               'user', v_grantee,
                               NULL, jsonb_build_object('role', v_req.payload->>'role',
                                                        'request_id', p_request_id),
                               NULL, p_comment);
    PERFORM drive_notify_change(v_space_id, 0, 'member');
    RETURN 'applied';
  END IF;

  PERFORM drive_access_audit(p_actor, (v_req.payload->>'space_id')::bigint, 'share.denied',
                             'user', (v_req.payload->>'grantee')::bigint,
                             NULL, jsonb_build_object('request_id', p_request_id), NULL, p_comment);
  RETURN v_status;
END;
$$;
ALTER FUNCTION public.drive_share_approval_decide(bigint,bigint,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.drive_share_approval_decide(bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_share_approval_decide(bigint,bigint,text,text) TO setjoin_owner, setjoin_app, setjoin_worker;

-- Source: sql/reducers/guest_invite_request.sql (guest_invite_approval_decide)
CREATE OR REPLACE FUNCTION guest_invite_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text
) RETURNS TABLE(status text, guest_user_id bigint, invited_email text, requester_user_id bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_status    text;
  v_consumer  text;
  v_payload   jsonb;
  v_provision jsonb;
  v_domain    text;
BEGIN
  v_status := approval_decide(p_request_id,p_actor,p_decision,p_comment);
  SELECT ar.consumer_type,ar.payload,ar.requester_user_id
    INTO v_consumer,v_payload,requester_user_id
    FROM public.approval_requests ar WHERE ar.id = p_request_id
     AND ar.status = v_status AND ar.decided_by_user_id = p_actor;
  IF v_consumer IS DISTINCT FROM 'guest.invite' THEN
    RAISE EXCEPTION 'approval is not a guest invite request'
      USING ERRCODE='BZ108', HINT='{"type":"conflict"}';
  END IF;

  IF v_status <> 'approved' THEN
    status := v_status;
    guest_user_id := NULL;
    invited_email := NULL;
    requester_user_id := NULL;
    RETURN NEXT;
    RETURN;
  END IF;

  -- Approval is not authority to bypass a later safety/toggle change. Any
  -- failure below rolls approval_decide back, leaving the request pending.
  IF NOT coalesce((SELECT enabled FROM feature_toggles
                    WHERE key='feature.guest_accounts'),FALSE) THEN
    RAISE EXCEPTION 'guest accounts are unavailable'
      USING ERRCODE='BZ223', HINT='{"type":"forbidden"}';
  END IF;

  invited_email := lower(v_payload->>'invited_email');
  v_domain := split_part(invited_email,'@',2);
  IF EXISTS (SELECT 1 FROM guest_invite_domains)
     AND NOT EXISTS (SELECT 1 FROM guest_invite_domains WHERE domain=v_domain) THEN
    RAISE EXCEPTION 'invited domain is not in the guest invite allowlist'
      USING ERRCODE='BZ218', HINT='{"type":"forbidden"}';
  END IF;

  v_provision := provision_account(
    p_email=>invited_email,
    p_display_name=>invited_email,
    p_guest=>TRUE,
    p_invited_by=>requester_user_id);
  guest_user_id := (v_provision->>'user_id')::bigint;

  UPDATE public.approval_requests ar SET status = 'applied'
   WHERE ar.id = p_request_id AND ar.consumer_type = 'guest.invite'
     AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
  END IF;
  PERFORM audit_write(p_actor,'approval_applied','approval_request',p_request_id,NULL,
    jsonb_build_object('consumer_type','guest.invite','requester',requester_user_id,
                       'guest_user_id',guest_user_id,'invited_email',invited_email),
    NULL,p_comment,'core');
  status := 'applied';
  RETURN NEXT;
END;
$$;
ALTER FUNCTION public.guest_invite_approval_decide(bigint,bigint,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.guest_invite_approval_decide(bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.guest_invite_approval_decide(bigint,bigint,text,text) TO setjoin_owner, setjoin_app, setjoin_worker;

-- Source: sql/reducers/drive_access_governance.sql (drive_access_approval_decide)
CREATE OR REPLACE FUNCTION drive_access_approval_decide(
  p_request_id bigint,p_actor_user_id bigint,p_decision text,p_comment text,
  p_applied_capabilities text[],p_applied_propagation text,
  p_applied_expires_at timestamptz,p_applied_max_uses integer,
  p_expected_epoch bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_req approval_requests%ROWTYPE; v_detail drive_access_request_details%ROWTYPE;
  v_status text; v_caps text[]; v_prop text; v_expires timestamptz;
  v_uses integer; v_epoch bigint; v_grant_id bigint; v_group_generation bigint;
  v_bump record; v_idempotency text; v_action text;
BEGIN
  IF p_actor_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
      p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint) THEN
    RAISE EXCEPTION 'actor is not authorized to decide this request' USING ERRCODE='BZ107';
  END IF;
  SELECT * INTO v_req FROM public.approval_requests
   WHERE id=p_request_id AND consumer_type='drive.access'
     AND (decided_by_user_id=p_actor_user_id OR requester_user_id=p_actor_user_id
          OR (approver_kind='user' AND approver_ref=p_actor_user_id)
          OR (approver_kind='role_group' AND EXISTS (
            SELECT 1 FROM public.admin_role_assignments a
             WHERE a.user_id=p_actor_user_id AND a.role_group_id=approver_ref)))
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'actor is not authorized to decide this request' USING ERRCODE='BZ107';
  END IF;
  SELECT * INTO v_detail FROM public.drive_access_request_details
   WHERE request_id=p_request_id AND requester_user_id=v_req.requester_user_id FOR UPDATE;
  IF NOT FOUND OR v_req.consumer_type IS DISTINCT FROM 'drive.access' THEN
    RAISE EXCEPTION 'Drive access approval not found'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict"}';
  END IF;
  IF v_req.status='applied' AND v_detail.grant_id IS NOT NULL
     AND v_req.decided_by_user_id=p_actor_user_id AND p_decision='approve' THEN
    RETURN jsonb_build_object('requestId',p_request_id::text,'status','applied',
      'grantId',v_detail.grant_id::text,'replayed',true);
  ELSIF v_req.status='denied' AND v_req.decided_by_user_id=p_actor_user_id
        AND p_decision='deny' THEN
    RETURN jsonb_build_object('requestId',p_request_id::text,'status','denied',
      'replayed',true);
  END IF;
  IF v_req.status='pending' AND v_req.expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'Drive access approval expired'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"approvalExpiry"}';
  END IF;
  v_status:=public.approval_decide(p_request_id,p_actor_user_id,p_decision,p_comment);
  IF v_status='denied' THEN
    PERFORM public.drive_access_audit(p_actor_user_id,v_detail.space_id,'acl.deny',
      'approval_request',p_request_id,NULL,jsonb_build_object('status','denied'),
      NULL,p_comment);
    PERFORM public.app_notify('drive_access_request',json_build_object(
      'requestId',p_request_id::text,'status','denied')::text);
    RETURN jsonb_build_object('requestId',p_request_id::text,'status','denied',
      'replayed',false);
  END IF;
  v_caps:=COALESCE(p_applied_capabilities,v_detail.requested_capabilities);
  v_prop:=COALESCE(p_applied_propagation,v_detail.requested_propagation);
  v_expires:=COALESCE(p_applied_expires_at,v_detail.requested_expires_at);
  v_uses:=COALESCE(p_applied_max_uses,v_detail.requested_max_uses);
  IF NOT public.drive_acl_capabilities_valid(v_caps)
     OR NOT (v_caps<@v_detail.requested_capabilities)
     OR public.drive_access_propagation_rank(v_prop) IS NULL
     OR public.drive_access_propagation_rank(v_prop)>
        public.drive_access_propagation_rank(v_detail.requested_propagation)
     OR v_expires<=now() OR v_expires>v_detail.requested_expires_at
     OR (v_detail.requested_max_uses IS NOT NULL
         AND (v_uses IS NULL OR v_uses>v_detail.requested_max_uses)) THEN
    RAISE EXCEPTION 'Drive access approval may only narrow the request'
      USING ERRCODE='BZ252',HINT='{"type":"drive_acl_invalid","field":"appliedPayload"}';
  END IF;
  IF NOT COALESCE((SELECT enabled FROM public.feature_toggles
                    WHERE key='feature.drive_access_governance'),false)
     OR NOT EXISTS(SELECT 1 FROM public.drive_access_request_policies p
                    WHERE p.id=v_detail.policy_id AND p.enabled
                      AND v_caps<@p.capabilities
                      AND public.drive_access_propagation_rank(v_prop)
                          <=public.drive_access_propagation_rank(p.max_propagation)
                      AND (p.max_uses IS NULL OR (v_uses IS NOT NULL AND v_uses<=p.max_uses))
                      AND (NOT v_detail.emergency OR p.emergency_allowed))
     OR (v_detail.emergency AND (
       NOT COALESCE((SELECT enabled FROM public.feature_toggles
                      WHERE key='feature.drive_emergency_access'),false)
       OR NOT EXISTS(SELECT 1 FROM public.sessions s
         WHERE s.id=v_detail.mfa_session_id AND s.user_id=v_detail.requester_user_id
           AND s.auth_method IN ('webauthn','totp','push','certificate')
           AND s.created_at>=now()-interval '15 minutes' AND s.expires_at>now())
     )) THEN
    RAISE EXCEPTION 'Drive access policy or fresh MFA is no longer valid'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"policy"}';
  END IF;
  PERFORM public.drive_tree_lock(v_detail.space_id);
  SELECT epoch INTO v_epoch FROM public.drive_acl_generations
   WHERE space_id=v_detail.space_id FOR UPDATE;
  IF v_epoch<>p_expected_epoch THEN
    RAISE EXCEPTION 'Drive ACL epoch conflict'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"epoch"}';
  END IF;
  IF p_expected_epoch IS NULL OR p_expected_epoch<>v_detail.expected_epoch
     OR v_epoch<>v_detail.expected_epoch THEN
    RAISE EXCEPTION 'Drive access request epoch is stale'
      USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"requestEpoch"}';
  END IF;
  IF v_detail.subject_kind='user' THEN
    IF NOT EXISTS(SELECT 1 FROM public.users WHERE id=v_detail.subject_user_id AND enabled) THEN
      RAISE EXCEPTION 'Drive access subject no longer valid'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"subject"}';
    END IF;
  ELSE
    SELECT generation INTO v_group_generation FROM public.directory_groups
     WHERE id=v_detail.subject_group_id AND state='active';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Drive access group no longer valid'
        USING ERRCODE='BZ254',HINT='{"type":"drive_acl_conflict","field":"subject"}';
    END IF;
  END IF;
  v_idempotency:=format('drive-access-request:%s',p_request_id);
  INSERT INTO public.drive_acl_grants(
    space_id,node_id,subject_kind,subject_user_id,subject_group_id,
    subject_generation,preset,capabilities,propagation,source,expires_at,
    max_uses,created_by,reason,idempotency_key,request_digest,approval_request_id
  ) VALUES(v_detail.space_id,v_detail.node_id,v_detail.subject_kind,
    v_detail.subject_user_id,v_detail.subject_group_id,v_group_generation,
    'custom',v_caps,v_prop,CASE WHEN v_detail.emergency THEN 'emergency' ELSE 'approval' END,
    v_expires,v_uses,p_actor_user_id,v_detail.reason,v_idempotency,
    v_detail.request_digest,p_request_id) RETURNING id INTO v_grant_id;
  IF v_detail.subject_kind='group' THEN
    SELECT * INTO v_bump FROM public.drive_acl_bump_group(
      v_detail.space_id,v_detail.subject_group_id,v_detail.node_id,'grant');
  ELSE
    SELECT * INTO v_bump FROM public.drive_acl_bump(
      v_detail.space_id,'user',v_detail.subject_user_id,v_detail.node_id,'grant');
  END IF;
  UPDATE public.drive_access_request_details SET
    applied_capabilities=v_caps,applied_propagation=v_prop,
    applied_expires_at=v_expires,applied_max_uses=v_uses,
    grant_id=v_grant_id,applied_at=clock_timestamp()
   WHERE request_id=p_request_id AND requester_user_id=v_req.requester_user_id AND grant_id IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Drive access detail was not applied' USING ERRCODE = 'BZ254';
  END IF;
  UPDATE public.approval_requests ar SET status = 'applied'
   WHERE ar.id = p_request_id AND ar.consumer_type = 'drive.access'
     AND ar.status = 'approved' AND ar.decided_by_user_id = p_actor_user_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval was not applied' USING ERRCODE = 'BZ108';
  END IF;
  v_action:=CASE WHEN v_detail.emergency THEN 'acl.emergency.grant' ELSE 'acl.approve' END;
  PERFORM public.drive_access_audit(p_actor_user_id,v_detail.space_id,v_action,
    'acl_grant',v_grant_id,NULL,jsonb_build_object('requestId',p_request_id::text,
      'nodeId',v_detail.node_id::text,'subjectKind',v_detail.subject_kind,
      'emergency',v_detail.emergency,'expiresAt',v_expires),NULL,p_comment);
  PERFORM public.app_notify('drive_access_request',json_build_object(
    'requestId',p_request_id::text,'status','applied','epoch',v_bump.epoch::text)::text);
  RETURN jsonb_build_object('requestId',p_request_id::text,'status','applied',
    'grantId',v_grant_id::text,'epoch',v_bump.epoch::text,'replayed',false);
END;
$$;
ALTER FUNCTION public.drive_access_approval_decide(bigint,bigint,text,text,text[],text,timestamptz,integer,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.drive_access_approval_decide(bigint,bigint,text,text,text[],text,timestamptz,integer,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_access_approval_decide(bigint,bigint,text,text,text[],text,timestamptz,integer,bigint) TO setjoin_owner, setjoin_app, setjoin_worker;

-- Source: sql/reducers/blob_gc.sql (blob_has_live_reference)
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
        SELECT 1 FROM public.ediscovery_searches es
         WHERE es.export_ref IS NOT NULL
           AND es.export_ref = p_sha256
           AND length(es.export_ref) = 64
           AND es.export_ref ~ '^[0-9a-f]{64}$'
    );
END;
$$;

-- Source: sql/reducers/blob_gc.sql (blob_live_catalog)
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

-- Source: sql/reducers/blob_gc.sql (blob_gc_live_sources)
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

DO $approval_acl$
DECLARE
  v_func regprocedure;
  v_app boolean := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app');
  v_worker boolean := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker');
BEGIN
  FOREACH v_func IN ARRAY ARRAY[
    'public.approval_personal_consumer(text)'::regprocedure,
    'public.approval_policy_valid(jsonb)'::regprocedure,
    'public.approval_policy_manager(bigint)'::regprocedure,
    'public.rust_approval_policy_create(bigint,jsonb,text)'::regprocedure,
    'public.rust_approval_policy_update(bigint,bigint,jsonb,text)'::regprocedure,
    'public.rust_approval_policy_delete(bigint,bigint,text)'::regprocedure,
    'public.rust_approval_policy_reorder(bigint,jsonb,text)'::regprocedure
  ] LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', v_func);
    IF v_app THEN EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app', v_func); END IF;
    IF v_worker THEN EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_worker', v_func); END IF;
  END LOOP;
  REVOKE ALL ON FUNCTION public.approval_expire_due() FROM PUBLIC;
  IF v_app THEN
    REVOKE ALL ON FUNCTION public.approval_expire_due() FROM setjoin_app;
    REVOKE ALL ON FUNCTION public.trg_approval_request_revision() FROM setjoin_app;
  END IF;
  IF v_worker THEN
    GRANT EXECUTE ON FUNCTION public.approval_expire_due() TO setjoin_worker;
  END IF;
END;
$approval_acl$;

DO $worker_schema$
BEGIN
    IF current_setting('setjoin.v334_create_grant')='yes' THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$worker_schema$;

INSERT INTO public.schema_migrations(version,applied_at) VALUES (334,transaction_timestamp());

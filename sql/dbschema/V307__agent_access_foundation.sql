-- ═════════════════════════════════════════════════════════════════════════════
-- V307__agent_access_foundation.sql — Agent Access Door foundation (Issue #719,
-- ARCH-039).
--
-- Dark-by-default:
--   1. Seeds `feature.agent_access` (enabled = FALSE) and updates
--      `feature_registry_classify` so registry enforcement mode knows it.
--   2. Creates `agent_org_policies` (singleton org_global defaults: 30d/90d/14d
--      grant TTLs, 15m/60m pending action TTLs, scope ceiling, client/CIMD policy).
--   3. Creates `agent_grants` (user_scoped, ENABLE + FORCE RLS on
--      `app.current_user_id`, SHA-256 `token_hash` for `sja_...` tokens).
--   4. Creates monthly range-partitioned append-only `agent_audit_log`
--      (user_scoped, ENABLE + FORCE RLS with SELECT+INSERT policies ONLY for
--      setjoin_app, trg_audit_append_only trigger, NO FK cascade/restrict to
--      agent_grants, direct-leaf REVOKE on default & monthly partitions).
-- ═════════════════════════════════════════════════════════════════════════════

-- ── 1. Feature toggle (default OFF) & registry classification ─────────────────
CREATE OR REPLACE FUNCTION public.feature_registry_classify(p_key text)
RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
  SELECT CASE WHEN p_key = ANY (ARRAY[
    'approval.group_moderation',
    'approval.guest_invite',
    'approval.hr_expense',
    'approval.hr_leave',
    'approval.mail_external',
    'approval.rbac',
    'chat.chain_notary',
    'chat.channel_creation',
    'chat.unfurl',
    'dengbao.sod_mode',
    'device_telemetry',
    'drive.space_creation',
    'feature.ad_sync',
    'feature.agent_access',
    'feature.antiphish_contact_graph',
    'feature.antiphish_display_name',
    'feature.antiphish_lookalike',
    'feature.antiphish_strict_mode',
    'feature.app_passwords',
    'feature.arc',
    'feature.assist',
    'feature.auth_log_app_password',
    'feature.auth_log_basic',
    'feature.auth_log_bcrypt',
    'feature.auth_log_conditional_access',
    'feature.auth_log_jwt',
    'feature.auth_log_kerberos',
    'feature.auth_log_ldap',
    'feature.auth_log_rate_limit',
    'feature.auth_log_threat',
    'feature.auth_log_webauthn',
    'feature.biometric_unlock',
    'feature.booking_pages',
    'feature.cae_runtime',
    'feature.caldav',
    'feature.captcha',
    'feature.carddav',
    'feature.cert_rollout',
    'feature.chat',
    'feature.chat_compliance',
    'feature.chat_push',
    'feature.clamav',
    'feature.client_recovery_cache',
    'feature.client_recovery_ingest',
    'feature.client_recovery_receipts',
    'feature.conditional_access',
    'feature.connectivity_aware_sync',
    'feature.dane',
    'feature.device_lockdown',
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
    'feature.drive_history',
    'feature.drive_node_acl_reads',
    'feature.drive_node_acl_writes',
    'feature.email_address_policy',
    'feature.exchange_replacement_assessment',
    'feature.external_sender_first_time',
    'feature.external_sender_name_spoof',
    'feature.external_sender_warn',
    'feature.federation',
    'feature.forgot_password',
    'feature.forgot_password_push',
    'feature.full_text_search',
    'feature.gal_carddav',
    'feature.geo_block',
    'feature.greylisting',
    'feature.guest_accounts',
    'feature.identity_model_v2',
    'feature.identity_normalized_reads',
    'feature.identity_transitions',
    'feature.imap',
    'feature.imap_membership_uid',
    'feature.journaling',
    'feature.kerberos',
    'feature.ldap_gal',
    'feature.link_protect_rewrite',
    'feature.link_protect_safebrowsing',
    'feature.link_protect_spamhaus',
    'feature.link_protect_strict_mode',
    'feature.mail_migration_source_identity',
    'feature.mail_push',
    'feature.mail_search_builder',
    'feature.mailbox_audit_log',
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
    'feature.newsletter_bundles',
    'feature.notify_decouple',
    'feature.office_editing',
    'feature.office_local_open',
    'feature.office_managed_delivery',
    'feature.offline_mail',
    'feature.oidc',
    'feature.oidc_op',
    'feature.rate_limit',
    'feature.rbl',
    'feature.recall',
    'feature.require_mfa',
    'feature.retention',
    'feature.rules_engine',
    'feature.rust_inbox_list',
    'feature.rust_mark_read',
    'feature.saml',
    'feature.sender_control_center',
    'feature.shared_mail_analytics',
    'feature.shared_mail_comments',
    'feature.shared_mail_drafts',
    'feature.shared_mail_integrations',
    'feature.shared_mail_notifications',
    'feature.shared_mail_work',
    'feature.shared_task_lists',
    'feature.smime_verify',
    'feature.smtp_inbound',
    'feature.smtp_submission',
    'feature.spam_ml_detectors',
    'feature.spam_model_batch_load',
    'feature.spam_scoring',
    'feature.spf',
    'feature.spray_detect',
    'feature.stale_nudges',
    'feature.tarpit',
    'feature.tasks',
    'feature.threat_feed',
    'feature.tls_rpt',
    'feature.token_binding',
    'feature.transactional_upgrades_catalog',
    'feature.transactional_upgrades_execution',
    'feature.user_risk',
    'feature.vacation',
    'feature.webhook_publication_outbox',
    'feature.windows_sso_unlock',
    'meet.guest_access',
    'rbac.jit',
    'sharing.defaults'
  ]::text[]) THEN 'known' ELSE 'unknown' END
$$;

INSERT INTO public.feature_toggles (key, enabled, description)
VALUES (
  'feature.agent_access',
  FALSE,
  'Agent Access Door (MCP, CLI, AgentGrant, and out-of-band confirmation). Seeded OFF.'
)
ON CONFLICT (key) DO NOTHING;

-- ── 2. Organization-wide agent policy defaults (org_global singleton) ─────────
CREATE TABLE public.agent_org_policies (
  id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  max_scopes TEXT[] NOT NULL DEFAULT ARRAY[
    'mail:read',
    'mail:write_local',
    'mail:act',
    'calendar:read',
    'calendar:write_local',
    'calendar:act',
    'drive:read',
    'drive:write_local',
    'drive:act',
    'chat:read',
    'chat:act'
  ]::TEXT[],
  allowed_client_ids TEXT[] NOT NULL DEFAULT '{}'::TEXT[],
  cimd_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  cimd_allowed_domains TEXT[] NOT NULL DEFAULT '{}'::TEXT[],
  grant_default_ttl_seconds INTEGER NOT NULL DEFAULT 2592000
    CHECK (grant_default_ttl_seconds BETWEEN 60 AND grant_max_ttl_seconds),
  grant_max_ttl_seconds INTEGER NOT NULL DEFAULT 7776000
    CHECK (grant_max_ttl_seconds BETWEEN 60 AND 7776000),
  grant_idle_ttl_seconds INTEGER NOT NULL DEFAULT 1209600
    CHECK (grant_idle_ttl_seconds BETWEEN 60 AND 7776000),
  pending_action_default_ttl_seconds INTEGER NOT NULL DEFAULT 900
    CHECK (pending_action_default_ttl_seconds BETWEEN 60 AND pending_action_max_ttl_seconds),
  pending_action_max_ttl_seconds INTEGER NOT NULL DEFAULT 3600
    CHECK (pending_action_max_ttl_seconds BETWEEN 60 AND 3600),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_by BIGINT REFERENCES public.users (id) ON DELETE SET NULL,
  CONSTRAINT agent_org_policies_max_scopes_valid CHECK (
    max_scopes <@ ARRAY[
      'mail:read',
      'mail:write_local',
      'mail:act',
      'calendar:read',
      'calendar:write_local',
      'calendar:act',
      'drive:read',
      'drive:write_local',
      'drive:act',
      'chat:read',
      'chat:act'
    ]::TEXT[]
  )
);

INSERT INTO public.agent_org_policies (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

REVOKE ALL ON public.agent_org_policies FROM PUBLIC;
GRANT SELECT ON public.agent_org_policies TO setjoin_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.agent_org_policies TO setjoin_worker;

-- ── 3. Per-user revocable AgentGrant (user_scoped, FORCE RLS) ─────────────────
CREATE TABLE public.agent_grants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id BIGINT NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  name TEXT NOT NULL CHECK (octet_length(btrim(name)) BETWEEN 1 AND 128),
  client_id TEXT NOT NULL DEFAULT 'personal_token'
    CHECK (octet_length(btrim(client_id)) BETWEEN 1 AND 255),
  token_kind TEXT NOT NULL DEFAULT 'personal_token'
    CHECK (token_kind IN ('personal_token', 'oauth_client')),
  token_hash TEXT UNIQUE CHECK (token_hash IS NULL OR octet_length(token_hash) = 64),
  token_prefix TEXT CHECK (token_prefix IS NULL OR octet_length(token_prefix) <= 16),
  scopes TEXT[] NOT NULL DEFAULT ARRAY[
    'mail:read',
    'calendar:read',
    'drive:read',
    'chat:read'
  ]::TEXT[],
  allow_delegated_mailboxes BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  revoked_reason TEXT,
  CONSTRAINT agent_grants_scopes_valid CHECK (
    cardinality(scopes) > 0
    AND scopes <@ ARRAY[
      'mail:read',
      'mail:write_local',
      'mail:act',
      'calendar:read',
      'calendar:write_local',
      'calendar:act',
      'drive:read',
      'drive:write_local',
      'drive:act',
      'chat:read',
      'chat:act'
    ]::TEXT[]
  ),
  CONSTRAINT agent_grants_personal_token_hash CHECK (
    token_kind <> 'personal_token' OR token_hash IS NOT NULL
  )
);

CREATE INDEX agent_grants_user_id_idx
  ON public.agent_grants USING btree (user_id, created_at DESC);

CREATE INDEX agent_grants_active_token_hash_idx
  ON public.agent_grants USING btree (token_hash)
  WHERE token_hash IS NOT NULL AND revoked_at IS NULL;

ALTER TABLE public.agent_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_grants FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS agent_grants_app_all ON public.agent_grants;
CREATE POLICY agent_grants_app_all ON public.agent_grants
  FOR ALL TO setjoin_app
  USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint)
  WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint);

GRANT SELECT, INSERT, UPDATE, DELETE ON public.agent_grants TO setjoin_app, setjoin_worker;

-- ── 4. Monthly range-partitioned append-only agent_audit_log (FORCE RLS) ──────
-- Intentionally omits ON DELETE CASCADE / RESTRICT FKs to agent_grants or
-- future agent_pending_actions so audit rows remain permanently immutable and
-- survive grant deletion or 30-day pending-action purges.
CREATE TABLE public.agent_audit_log (
  id BIGINT GENERATED BY DEFAULT AS IDENTITY,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  user_id BIGINT NOT NULL,
  agent_grant_id UUID,
  client_id TEXT NOT NULL DEFAULT '',
  surface TEXT NOT NULL DEFAULT 'agent' CHECK (surface IN ('agent', 'http', 'admin')),
  tool_or_action TEXT NOT NULL CHECK (octet_length(tool_or_action) BETWEEN 1 AND 128),
  target_type TEXT,
  target_ids TEXT[] NOT NULL DEFAULT '{}'::TEXT[],
  outcome TEXT NOT NULL CHECK (outcome IN ('ok', 'denied', 'confirmation_required', 'error')),
  confirmation_id UUID,
  metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
  client_ip INET,
  PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX agent_audit_log_user_occurred_idx
  ON public.agent_audit_log USING btree (user_id, occurred_at DESC);

CREATE TABLE public.agent_audit_log_default
  PARTITION OF public.agent_audit_log DEFAULT;

ALTER TABLE public.agent_audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_audit_log FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS agent_audit_log_app_select ON public.agent_audit_log;
CREATE POLICY agent_audit_log_app_select ON public.agent_audit_log
  FOR SELECT TO setjoin_app
  USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint);

DROP POLICY IF EXISTS agent_audit_log_app_insert ON public.agent_audit_log;
CREATE POLICY agent_audit_log_app_insert ON public.agent_audit_log
  FOR INSERT TO setjoin_app
  WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint);

REVOKE ALL ON TABLE public.agent_audit_log FROM PUBLIC, setjoin_app;
GRANT SELECT, INSERT ON TABLE public.agent_audit_log TO setjoin_app;
GRANT SELECT, INSERT ON TABLE public.agent_audit_log TO setjoin_worker;

CREATE TRIGGER agent_audit_append_only
  BEFORE DELETE OR UPDATE ON public.agent_audit_log
  FOR EACH ROW EXECUTE FUNCTION public.trg_audit_append_only();

-- Create current + next month partitions and revoke direct-leaf app access across all partitions.
SELECT public.create_monthly_partitions(1);

DO $$
DECLARE
  v_part regclass;
BEGIN
  FOR v_part IN
    SELECT inhrelid::regclass
      FROM pg_inherits
     WHERE inhparent = 'public.agent_audit_log'::regclass
  LOOP
    EXECUTE format('REVOKE ALL ON TABLE %s FROM setjoin_app', v_part);
  END LOOP;
END $$;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (307, now())
  ON CONFLICT (version) DO NOTHING;

-- ═════════════════════════════════════════════════════════════════════════════
-- V311__admin_switches_registry_cutover.sql — Admin Switches 1 (Issue #762,
-- ARCH-041):
--   1. Updates `public.feature_registry_classify(text)` to the 99 retained
--      typed Admin surface switches (`53 retired + 99 retained = 152` cutover).
--   2. Deletes the 53 retired developer/rollout/debug/micro-UX keys and legacy
--      `device_telemetry` from `public.feature_toggles`.
--   3. Normalizes all 99 retained switches with Exchange-style ON/OFF defaults
--      (`feature.drive`, `feature.chat`, `feature.tasks`, `feature.booking_pages`,
--       `feature.agent_access`, core protocols, and standard mail defenses ON;
--       `feature.meet*`, `feature.office_*`, lockdowns, and external boundaries OFF).
--   4. Updates `public.feature_toggle_registry_state.registry_digest` while
--      preserving `'observe'` mode across the digest transition.
--   5. Replaces worker-owned `trg_agent_access_toggle_off_cancel()` with an
--      atomic CTE cancelling open `PendingAgentAction`s and emitting both
--      `app_notify('agent_pending', ...)` and per-mailbox `SyncWakeupHub`
--      `AgentPending` wakeup bells under `FORCE RLS`.
-- ═════════════════════════════════════════════════════════════════════════════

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

DELETE FROM public.feature_toggles
 WHERE key IN (
    'chat.unfurl',
    'device_telemetry',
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
    'feature.cae_runtime',
    'feature.cert_rollout',
    'feature.chat_push',
    'feature.client_recovery_cache',
    'feature.client_recovery_ingest',
    'feature.client_recovery_receipts',
    'feature.connectivity_aware_sync',
    'feature.drive_history',
    'feature.drive_node_acl_reads',
    'feature.drive_node_acl_writes',
    'feature.email_address_policy',
    'feature.full_text_search',
    'feature.identity_model_v2',
    'feature.identity_normalized_reads',
    'feature.identity_transitions',
    'feature.imap_membership_uid',
    'feature.mail_migration_source_identity',
    'feature.mail_push',
    'feature.mail_search_builder',
    'feature.mailbox_audit_log',
    'feature.newsletter_bundles',
    'feature.notify_decouple',
    'feature.offline_mail',
    'feature.recall',
    'feature.rules_engine',
    'feature.rust_inbox_list',
    'feature.rust_mark_read',
    'feature.sender_control_center',
    'feature.shared_mail_analytics',
    'feature.shared_mail_comments',
    'feature.shared_mail_drafts',
    'feature.shared_mail_integrations',
    'feature.shared_mail_notifications',
    'feature.shared_mail_work',
    'feature.shared_task_lists',
    'feature.spam_model_batch_load',
    'feature.stale_nudges',
    'feature.transactional_upgrades_catalog',
    'feature.transactional_upgrades_execution',
    'feature.vacation',
    'feature.webhook_publication_outbox'
 );

INSERT INTO public.feature_toggles (key, enabled, description)
VALUES
  ('approval.group_moderation', FALSE, 'Governance, Approvals & Telemetry: approval.group_moderation'),
  ('approval.guest_invite', FALSE, 'Governance, Approvals & Telemetry: approval.guest_invite'),
  ('approval.hr_expense', FALSE, 'Governance, Approvals & Telemetry: approval.hr_expense'),
  ('approval.hr_leave', FALSE, 'Governance, Approvals & Telemetry: approval.hr_leave'),
  ('approval.mail_external', FALSE, 'Governance, Approvals & Telemetry: approval.mail_external'),
  ('approval.rbac', FALSE, 'Governance, Approvals & Telemetry: approval.rbac'),
  ('chat.chain_notary', FALSE, 'Governance, Approvals & Telemetry: chat.chain_notary'),
  ('chat.channel_creation', TRUE, 'Chat Collaboration: chat.channel_creation'),
  ('dengbao.sod_mode', FALSE, 'Access & Compliance Lockdowns: dengbao.sod_mode'),
  ('drive.space_creation', TRUE, 'Drive Collaboration: drive.space_creation'),
  ('feature.ad_sync', TRUE, 'Identity & SSO Connectors: feature.ad_sync'),
  ('feature.agent_access', TRUE, 'Agent Access Door (MCP, CLI, AgentGrant, and out-of-band confirmation).'),
  ('feature.antiphish_contact_graph', TRUE, 'Inbound Threat & Content Defenses: feature.antiphish_contact_graph'),
  ('feature.antiphish_display_name', TRUE, 'Inbound Threat & Content Defenses: feature.antiphish_display_name'),
  ('feature.antiphish_lookalike', TRUE, 'Inbound Threat & Content Defenses: feature.antiphish_lookalike'),
  ('feature.antiphish_strict_mode', TRUE, 'Inbound Threat & Content Defenses: feature.antiphish_strict_mode'),
  ('feature.app_passwords', TRUE, 'External Client Access: feature.app_passwords'),
  ('feature.arc', TRUE, 'Mail Authentication & Transport Security: feature.arc'),
  ('feature.biometric_unlock', FALSE, 'Client Unlock Connectors: feature.biometric_unlock'),
  ('feature.booking_pages', TRUE, 'Sidecar-Free Workplace Apps: feature.booking_pages'),
  ('feature.caldav', TRUE, 'DAV & Directory Protocols: feature.caldav'),
  ('feature.captcha', TRUE, 'Inbound Threat & Content Defenses: feature.captcha'),
  ('feature.carddav', TRUE, 'DAV & Directory Protocols: feature.carddav'),
  ('feature.chat', TRUE, 'Sidecar-Free Workplace Apps: feature.chat'),
  ('feature.chat_compliance', FALSE, 'Governance, Approvals & Telemetry: feature.chat_compliance'),
  ('feature.clamav', TRUE, 'Inbound Threat & Content Defenses: feature.clamav'),
  ('feature.conditional_access', FALSE, 'Access & Compliance Lockdowns: feature.conditional_access'),
  ('feature.dane', TRUE, 'Mail Authentication & Transport Security: feature.dane'),
  ('feature.device_lockdown', FALSE, 'Access & Compliance Lockdowns: feature.device_lockdown'),
  ('feature.device_telemetry', FALSE, 'Enable anonymous device telemetry collection (no PII, no email content, no IPs)'),
  ('feature.device_trust_enforcement', FALSE, 'Access & Compliance Lockdowns: feature.device_trust_enforcement'),
  ('feature.directory_group_authority', FALSE, 'Governance, Approvals & Telemetry: feature.directory_group_authority'),
  ('feature.disable_basic_auth', FALSE, 'Access & Compliance Lockdowns: feature.disable_basic_auth'),
  ('feature.dkim', TRUE, 'Mail Authentication & Transport Security: feature.dkim'),
  ('feature.dlp', TRUE, 'Inbound Threat & Content Defenses: feature.dlp'),
  ('feature.dmarc', TRUE, 'Mail Authentication & Transport Security: feature.dmarc'),
  ('feature.dmarc_reporting', TRUE, 'Mail Authentication & Transport Security: feature.dmarc_reporting'),
  ('feature.dnssec', TRUE, 'Mail Authentication & Transport Security: feature.dnssec'),
  ('feature.drive', TRUE, 'Sidecar-Free Workplace Apps: feature.drive'),
  ('feature.drive_access_governance', FALSE, 'Governance, Approvals & Telemetry: feature.drive_access_governance'),
  ('feature.drive_compliance', FALSE, 'Governance, Approvals & Telemetry: feature.drive_compliance'),
  ('feature.drive_emergency_access', FALSE, 'Governance, Approvals & Telemetry: feature.drive_emergency_access'),
  ('feature.exchange_replacement_assessment', FALSE, 'Governance, Approvals & Telemetry: feature.exchange_replacement_assessment'),
  ('feature.external_sender_first_time', TRUE, 'Inbound Threat & Content Defenses: feature.external_sender_first_time'),
  ('feature.external_sender_name_spoof', TRUE, 'Inbound Threat & Content Defenses: feature.external_sender_name_spoof'),
  ('feature.external_sender_warn', TRUE, 'Inbound Threat & Content Defenses: feature.external_sender_warn'),
  ('feature.federation', FALSE, 'External Collaboration Boundaries: feature.federation'),
  ('feature.forgot_password', TRUE, 'Self-Service Recovery: feature.forgot_password'),
  ('feature.forgot_password_push', TRUE, 'Self-Service Recovery: feature.forgot_password_push'),
  ('feature.gal_carddav', TRUE, 'DAV & Directory Protocols: feature.gal_carddav'),
  ('feature.geo_block', TRUE, 'Inbound Threat & Content Defenses: feature.geo_block'),
  ('feature.greylisting', TRUE, 'Inbound Threat & Content Defenses: feature.greylisting'),
  ('feature.guest_accounts', FALSE, 'External Collaboration Boundaries: feature.guest_accounts'),
  ('feature.imap', TRUE, 'Mail Protocols: feature.imap'),
  ('feature.journaling', TRUE, 'Archive & Retention Policies: feature.journaling'),
  ('feature.kerberos', TRUE, 'Identity & SSO Connectors: feature.kerberos'),
  ('feature.ldap_gal', TRUE, 'DAV & Directory Protocols: feature.ldap_gal'),
  ('feature.link_protect_rewrite', TRUE, 'Inbound Threat & Content Defenses: feature.link_protect_rewrite'),
  ('feature.link_protect_safebrowsing', TRUE, 'Inbound Threat & Content Defenses: feature.link_protect_safebrowsing'),
  ('feature.link_protect_spamhaus', TRUE, 'Inbound Threat & Content Defenses: feature.link_protect_spamhaus'),
  ('feature.link_protect_strict_mode', TRUE, 'Inbound Threat & Content Defenses: feature.link_protect_strict_mode'),
  ('feature.mailbox_lifecycle_retention', FALSE, 'Governance, Approvals & Telemetry: feature.mailbox_lifecycle_retention'),
  ('feature.mdm', FALSE, 'Access & Compliance Lockdowns: feature.mdm'),
  ('feature.meet', FALSE, 'Video Conferencing (Meet): feature.meet'),
  ('feature.meet_breakouts', FALSE, 'Video Conferencing (Meet): feature.meet_breakouts'),
  ('feature.meet_captions', FALSE, 'Video Conferencing (Meet): feature.meet_captions'),
  ('feature.meet_document_presentation', FALSE, 'Video Conferencing (Meet): feature.meet_document_presentation'),
  ('feature.meet_local_recording', FALSE, 'Video Conferencing (Meet): feature.meet_local_recording'),
  ('feature.meet_recording', FALSE, 'Video Conferencing (Meet): feature.meet_recording'),
  ('feature.meet_semantic_recording', FALSE, 'Video Conferencing (Meet): feature.meet_semantic_recording'),
  ('feature.ml_spam', TRUE, 'Inbound Threat & Content Defenses: feature.ml_spam'),
  ('feature.mta_sts', TRUE, 'Mail Authentication & Transport Security: feature.mta_sts'),
  ('feature.office_editing', FALSE, 'Office Document Editing: feature.office_editing'),
  ('feature.office_local_open', FALSE, 'Office Document Editing: feature.office_local_open'),
  ('feature.office_managed_delivery', FALSE, 'Office Document Editing: feature.office_managed_delivery'),
  ('feature.oidc', TRUE, 'Identity & SSO Connectors: feature.oidc'),
  ('feature.oidc_op', TRUE, 'Identity & SSO Connectors: feature.oidc_op'),
  ('feature.rate_limit', TRUE, 'Inbound Threat & Content Defenses: feature.rate_limit'),
  ('feature.rbl', TRUE, 'Inbound Threat & Content Defenses: feature.rbl'),
  ('feature.require_mfa', FALSE, 'Access & Compliance Lockdowns: feature.require_mfa'),
  ('feature.retention', TRUE, 'Archive & Retention Policies: feature.retention'),
  ('feature.saml', TRUE, 'Identity & SSO Connectors: feature.saml'),
  ('feature.smime_verify', TRUE, 'Inbound Threat & Content Defenses: feature.smime_verify'),
  ('feature.smtp_inbound', TRUE, 'Mail Protocols: feature.smtp_inbound'),
  ('feature.smtp_submission', TRUE, 'Mail Protocols: feature.smtp_submission'),
  ('feature.spam_ml_detectors', TRUE, 'Inbound Threat & Content Defenses: feature.spam_ml_detectors'),
  ('feature.spam_scoring', TRUE, 'Inbound Threat & Content Defenses: feature.spam_scoring'),
  ('feature.spf', TRUE, 'Mail Authentication & Transport Security: feature.spf'),
  ('feature.spray_detect', TRUE, 'Inbound Threat & Content Defenses: feature.spray_detect'),
  ('feature.tarpit', TRUE, 'Inbound Threat & Content Defenses: feature.tarpit'),
  ('feature.tasks', TRUE, 'Sidecar-Free Workplace Apps: feature.tasks'),
  ('feature.threat_feed', TRUE, 'Inbound Threat & Content Defenses: feature.threat_feed'),
  ('feature.tls_rpt', TRUE, 'Mail Authentication & Transport Security: feature.tls_rpt'),
  ('feature.token_binding', FALSE, 'Access & Compliance Lockdowns: feature.token_binding'),
  ('feature.user_risk', FALSE, 'Access & Compliance Lockdowns: feature.user_risk'),
  ('feature.windows_sso_unlock', FALSE, 'Client Unlock Connectors: feature.windows_sso_unlock'),
  ('meet.guest_access', FALSE, 'External Collaboration Boundaries: meet.guest_access'),
  ('rbac.jit', FALSE, 'Access & Compliance Lockdowns: rbac.jit'),
  ('sharing.defaults', FALSE, 'Governance, Approvals & Telemetry: sharing.defaults')
ON CONFLICT (key) DO UPDATE
   SET enabled = EXCLUDED.enabled,
       description = CASE
         WHEN EXCLUDED.key = 'feature.agent_access' THEN EXCLUDED.description
         ELSE COALESCE(NULLIF(public.feature_toggles.description, ''), EXCLUDED.description)
       END,
       updated_at = now();

UPDATE public.feature_toggle_registry_state
   SET registry_digest = '6b67628b3dd0a5e1b4daa453bee1e0128b4c37787c7562f1f602eb18c7183858',
       updated_at = now()
 WHERE singleton;

CREATE OR REPLACE FUNCTION public.trg_agent_access_toggle_off_cancel()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_cancelled INT := 0;
  v_mb BIGINT;
  v_bell_mailboxes BIGINT[] := ARRAY[]::BIGINT[];
BEGIN
  IF NEW.key = 'feature.agent_access' AND NOT NEW.enabled THEN
    WITH cancelled AS (
      UPDATE public.agent_pending_actions
         SET status = 'cancelled',
             decided_at = COALESCE(decided_at, now()),
             error_detail = COALESCE(error_detail, 'feature_disabled')
       WHERE status = 'pending'
      RETURNING user_id
    ),
    bell_mailboxes AS (
      SELECT DISTINCT m.id AS mailbox_id
        FROM cancelled c
        JOIN public.mailboxes m
          ON m.user_id = c.user_id
         AND m.is_primary = TRUE
    )
    SELECT (SELECT count(*)::int FROM cancelled),
           COALESCE((SELECT array_agg(mailbox_id ORDER BY mailbox_id) FROM bell_mailboxes), ARRAY[]::BIGINT[])
      INTO v_cancelled, v_bell_mailboxes;

    PERFORM set_config('app.agent_toggle_off_cancelled', v_cancelled::text, true);

    IF v_cancelled > 0 THEN
      PERFORM public.app_notify(
        'agent_pending',
        jsonb_build_object('event', 'feature_disabled', 'cancelled', v_cancelled)::text
      );
    END IF;

    IF cardinality(v_bell_mailboxes) > 0 THEN
      FOREACH v_mb IN ARRAY v_bell_mailboxes LOOP
        PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_mb || ':0:AgentPending');
      END LOOP;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
SELECT public.apply_worker_ownership('trg_agent_access_toggle_off_cancel()'::regprocedure);
REVOKE ALL ON FUNCTION public.trg_agent_access_toggle_off_cancel() FROM PUBLIC;

DROP FUNCTION IF EXISTS public.mail_recovery_feature_enabled();

INSERT INTO public.schema_migrations (version, applied_at) VALUES (311, now())
  ON CONFLICT (version) DO NOTHING;

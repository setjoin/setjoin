-- ─────────────────────────────────────────────────────────────────────────────
-- provision-roles.sql — the native-RLS role/ownership provisioning artifact
-- (native-rls-backstop W1; fork 7 home — see
-- retired-docs:superpowers/plans/archive/2026-06-18-native-rls-backstop.md).
--
-- 🔒 FORK 7 — THIS IS NOT A V-MIGRATION. Roles are CLUSTER-GLOBAL objects, not
-- per-database schema; a `V00x__*.sql` forward migration replayed per-DB cannot
-- own them (a CREATE ROLE in a migration would fail the 2nd time the same cluster
-- rebuilds a database). So role/ownership provisioning lives HERE — a dedicated,
-- idempotent, re-runnable script that the loader (load-test-schema.sql step 4) and
-- the deploy runbook both invoke against an ALREADY-LOADED public schema.
--
-- Operator runbook: docs/guides/NATIVE_RLS_FLIP_RUNBOOK.md (plain-language
-- steps + footgun checklist for a customer sysadmin doing the DSN switch).
-- Keep each invocation inside the caller's transaction. A standalone psql
-- invocation must use -X -v ON_ERROR_STOP=1 --single-transaction -f.
--
-- 🔒 RUNTIME ROLE BOUNDARY. The gateway's tenant-facing runtime connects ONLY as
-- setjoin_app. It must NEVER connect as setjoin_owner and must NEVER switch roles to
-- it (the owner is NOSUPERUSER NOBYPASSRLS, yet still holds unconditional table
-- privileges and the authority to reshape its tables' RLS posture — an
-- owner-credentialed runtime would bypass tenant policy either way). All DDL,
-- migrations, and partition creation run as setjoin_owner out of band; cross-tenant
-- carve-outs (inbound delivery, the cron worker, journaling, admin reads) run as
-- setjoin_worker (BYPASSRLS) on a SEPARATE pool — never via role switching on a shared
-- pool (that re-imports the switch/leak hazard the role split exists to remove).
--
-- IDEMPOTENT. Roles persist across DB rebuilds (cluster-global), so every CREATE is
-- guarded `IF NOT EXISTS` in a DO block, and the attributes are (re)asserted with
-- ALTER ROLE every run — so a role that pre-exists with drifted attributes is
-- corrected, not skipped. The GRANTs re-run per database (harmless to repeat).
--
-- INERT. This artifact creates roles + GRANTs runtime privileges on the EXISTING
-- loaded schema. It does NOT enable/force RLS on any table and does NOT change any
-- table's owner. In the dev/test cluster the tables are owned by `mail` (superuser),
-- so `mail` issues the GRANTs below — correct and inert. The RLS enable/force on
-- messages + message_tags is now done by V004__rls_enable.sql (the W6 flip), but it
-- is a NO-OP until the runtime connects as setjoin_app (see DEPLOY GATE below). In
-- production setjoin_owner owns the user-data tables and issues these GRANTs.
--
-- ═══════════════════════════════════════════════════════════════════════════════
-- 🔒 DEPLOY GATE — switching prod DB_DSN to setjoin_app (USER-AUTHORIZED; NOT a
-- code-deploy step). Applying V004 is inert for the superuser and fail-closing for
-- the NOBYPASSRLS owner (FORCE'd RLS applies to it until its own policies admit).
-- Making native RLS LIVE = pointing the gateway's tenant-facing DB_DSN at the
-- setjoin_app role. Do NOT flip this automatically. Preconditions (ALL must hold;
-- canonical copy in docs/standards/DATABASE_SECURITY.md → "Deploy gate"):
--   (a) Verify the prod role list so V004 is confirmed inert pre-switch: setjoin_app
--       is NOSUPERUSER NOBYPASSRLS and does NOT own messages/message_tags (else
--       owner-bypass); setjoin_worker has BYPASSRLS; setjoin_owner owns the
--       user-data tables. (rls_role_model.pg asserts this.)
--   (b) ALL isolation tests green — especially the IMAP streaming dual-tenant proof
--       (cd server && DB_DSN=... cargo test --locked -p setjoin-imap)
--       + the JMAP/SMTP pgTAP proofs + the full pgTAP suite under FORCE.
--   (b2) ⚠️ THE COVERAGE GUARD IS GREEN (W7). The isolation proofs cover the
--       WRAPPED paths only; they do NOT prove the whole Go surface is wrapped.
--       ~17 non-test Go files touch messages/message_tags on the app pool and
--       only jmap+imap+recall+content-search are wrapped/routed today. The DSN
--       switch MUST wait until W7 wraps/routes the rest (blob, user/*, admin/*,
--       smtp/outbound, spam) AND the machine-checked coverage guard passes.
--       Flipping before then fail-closes own-attachment download / .eml export /
--       unsubscribe / quarantine and blinds eDiscovery/monitor/DMARC/admin-delete.
--   (c) User reviews the implementation (V004 + carve-out routing + the proofs).
--   (d) V004 applied in a MAINTENANCE WINDOW (ENABLE/FORCE take a brief ACCESS
--       EXCLUSIVE lock per parent — lock-DDL safety).
--   (e) DSN-switch ROLLBACK rehearsed: switching DB_DSN back to the owner/superuser
--       (or setjoin_worker) instantly disables enforcement with no migration —
--       rehearse it so rollback is a known, fast op. (A bad switch fails CLOSED:
--       un-wrapped reads return empty on an unset GUC, never a cross-tenant leak.)
-- The cross-tenant carve-outs (delivery, submission, cron worker, recall, admin
-- content-search) must run on setjoin_worker via DB_WORKER_DSN at the same time.
-- ═══════════════════════════════════════════════════════════════════════════════
-- ─────────────────────────────────────────────────────────────────────────────

-- ── Roles (cluster-global; idempotent create + attribute re-assert) ──────────
-- CONCURRENCY NOTE: these are CLUSTER-GLOBAL catalog objects (pg_authid). Parallel
-- builds, each provisioning its OWN database, still race on them — the `IF NOT
-- EXISTS` create is a TOCTOU (duplicate_object) and concurrent `ALTER ROLE` throws
-- `tuple concurrently updated`. A Postgres advisory lock can NOT serialize this:
-- advisory locks are PER-DATABASE, but the race is across databases on one cluster.
-- Because this whole script is idempotent, the fix lives in the CALLER
-- (load-test-schema.sh retries it with jittered backoff). Single-node / deploy
-- callers run it once with no contention, so they are unaffected.

-- setjoin_owner — owns the user-data tables in production (the isolated DDL /
-- migration / partition-creation identity). Ordinary RLS is bypassed by table
-- ownership, but FORCE RLS removes that exemption; owner-run migrations must
-- therefore perform data backfills before enabling FORCE. The gateway runtime
-- must never hold this credential. NOLOGIN here is correct for the test cluster;
-- deploy sets LOGIN + a password out of band.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
    CREATE ROLE setjoin_owner NOLOGIN;
  END IF;
END
$$;

ALTER ROLE setjoin_owner NOSUPERUSER NOCREATEDB NOBYPASSRLS;

-- setjoin_app — the gateway's tenant-facing runtime role (fork 1: the NON-OWNER
-- constrained role). NOSUPERUSER + NOBYPASSRLS is load-bearing: under FORCE'd RLS
-- (the W6 flip) this is the role the policies actually constrain. NOCREATEDB /
-- NOCREATEROLE keep it from minting escalation surface. LOGIN-capable; password
-- supplied externally at deploy.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
    CREATE ROLE setjoin_app LOGIN;
  END IF;
END
$$;

ALTER ROLE setjoin_app NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;

-- setjoin_worker — the cross-tenant carve-out role (B2). BYPASSRLS lets the
-- inbound-delivery / cron-worker / journaling / admin connections cross mailboxes
-- without a per-policy escape predicate (the connection IS the boundary). BYPASSRLS
-- bypasses POLICIES only, not table GRANTs — so it still needs the table privileges
-- granted below. NOSUPERUSER keeps the bypass scoped to RLS, not the whole cluster.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
    CREATE ROLE setjoin_worker LOGIN;
  END IF;
END
$$;
ALTER ROLE setjoin_worker NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE;

-- apply_worker_ownership() transfers SECURITY DEFINER reducer ownership from
-- the migration identity to the isolated BYPASSRLS worker. PostgreSQL permits
-- ALTER FUNCTION ... OWNER TO only when the current owner can switch to the
-- target role. This membership is for the out-of-band DDL identity only; it
-- does not confer BYPASSRLS unless that identity explicitly switches roles, and no
-- runtime pool uses setjoin_owner.
GRANT setjoin_worker TO setjoin_owner;

-- Begin function parameter grants. The DDL owner installs the V023 Drive
-- helper and V036 SMTP wrappers, including on fixed-point reducer reload.
-- These additive cluster grants never change another grantee or confer
-- ALTER SYSTEM. The two runtime roles need no parameter grants.
GRANT SET ON PARAMETER
  "app.drive_protection_write",
  "app.smtp_moderation_replay",
  "app.smtp_submission_phase",
  "app.smtp_vacation_creates"
TO setjoin_owner;
-- End function parameter grants.

-- === SETJOIN_PROVISION_ROLES_DB_LOCAL_PASS ===
-- ── Runtime GRANTs on the existing loaded schema (setjoin_app + setjoin_worker) ─
-- Both runtime roles need the same data-plane privileges; setjoin_app is then
-- additionally constrained by RLS policies at the flip, setjoin_worker is not.
-- In the test cluster `mail` (the table owner) issues these; in production
-- setjoin_owner issues them.

-- V036 role inputs. Resolve signatures only after the ledger is present.
-- Inspect the old ACL before CREATE OR REPLACE or blanket grants can hide it.
-- Keep these inputs in the caller's transaction for the final repair.
DO $v036_inputs$
DECLARE
  v_owner oid;
  v_bootstrap boolean := false;
  v_bad text;
BEGIN
  IF pg_catalog.to_regclass('public.schema_migrations') IS NULL THEN
    RETURN;
  END IF;
  IF EXISTS (SELECT FROM public.schema_migrations WHERE version = 37)
     AND (SELECT count(*) FROM public.schema_migrations WHERE version IN (35,36)) <> 2 THEN
    RAISE EXCEPTION 'V037 requires the V035 and V036 role contracts';
  END IF;
  IF NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 35) THEN
    RETURN;
  END IF;
  SELECT relowner INTO STRICT v_owner FROM pg_catalog.pg_class
   WHERE oid = pg_catalog.to_regclass('public.schema_migrations');
  CREATE TEMP TABLE v036_functions ON COMMIT DROP AS
  SELECT * FROM (VALUES
    ('public.agent_pending_action_claim_and_execute(bigint,uuid,inet)', true, true, false, false, true, NULL),
    ('public.agent_pending_action_claim_and_execute(bigint,uuid,inet,jsonb,jsonb)', true, true, false, false, true, NULL),
    ('public.agent_pending_action_execution_policy(bigint,uuid,jsonb)', true, true, true, true, true, NULL),
    ('public.approval_decide(bigint,bigint,text,text)', true, true, false, false, false, NULL),
    ('public.approval_decide(bigint,bigint,text,text,bigint)', true, true, false, false, false, NULL),
    ('public.drive_export_approval_decide(bigint,bigint,text,text)', true, true, true, true, false, NULL),
    ('public.drive_export_approval_decide(bigint,bigint,text,text,bigint)', true, true, true, true, false, NULL),
    ('public.drive_share_approval_decide(bigint,bigint,text,text,bigint)', true, true, true, true, false, NULL),
    ('public.exchange_assessment_delete_finalize(bigint,text,jsonb,text,text,bytea)', true, true, true, true, false, NULL),
    ('public.exchange_assessment_publish_signed(bigint,bigint,text,text,text,text,text,bigint,bytea,bytea,text,jsonb,text,text,bytea)', true, true, true, true, false, NULL),
    ('public.group_moderation_approval_decide(bigint,bigint,text,text,bigint)', true, true, false, false, false, 'app.smtp_moderation_replay=true'),
    ('public.identity_source_rebind_preview(bigint,bigint,bigint,text,uuid)', true, true, true, true, false, NULL),
    ('public.identity_transition_execute(bigint,uuid,text,uuid,bigint,text,uuid)', true, true, true, true, false, NULL),
    ('public.mail_external_approval_decide(bigint,bigint,text,text,bigint)', true, true, true, false, false, NULL),
    ('public.office_save_accept(uuid,text,text,bigint,text,bigint,text,jsonb,text)', true, true, true, true, false, NULL),
    ('public.office_wopi_lock_apply(uuid,text,text,text,text,integer)', true, true, true, true, false, NULL),
    ('public.dmarc_report_settle(text,text,text[],text,text,text[],text)', false, true, false, false, false, NULL),
    ('public.ca_policy_impact(bigint,text,text)', false, true, false, false, false, NULL),
    ('public.ca_policy_promote(bigint,bigint)', false, true, false, false, false, NULL),
    ('public.ca_signin_log_append(jsonb)', false, true, false, false, false, NULL),
    ('public.ca_signin_log_prune(integer)', false, true, false, false, false, NULL),
    ('public.ca_coverage_report()', false, true, false, false, false, NULL),
    ('public.ca_lockout_guard(text,text,jsonb,jsonb,jsonb)', false, true, false, false, false, NULL),
    ('public.ca_revalidate_active_lockout_policies()', false, true, true, true, false, NULL),
    ('public.rust_ca_policy_impact_reach(bigint,bigint,text,text[])', false, true, false, false, false, NULL),
    ('public.create_monthly_partitions(integer)', true, true, false, false, false, NULL),
    ('public.admin_reset_password(bigint,bigint,bigint,text,boolean)', true, true, true, true, false, NULL),
    ('public.agent_mail_draft_pending_approval(bigint,bigint,timestamptz)', true, true, true, true, false, NULL),
    ('public.chat_ediscovery_message_json(bigint)', false, true, true, true, false, NULL),
    ('public.guest_active_preview(bigint,bigint,text)', true, true, true, true, false, NULL),
    ('public.guest_transfer(bigint,bigint,bigint)', true, true, true, true, false, NULL),
    ('public.revoke_user_sessions(bigint,text,text,bigint,text,text)', true, true, true, true, false, NULL),
    ('public.rust_compliance_chat_command(bigint,boolean,text,jsonb,text)', true, true, true, true, false, NULL),
    ('public.agent_mail_upsert_draft(bigint,bigint,bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.revoke_user_sessions_internal(bigint,text,text,bigint,text,text)', false, true, true, false, false, NULL),
    ('public.rust_platform_sod_mode_set(bigint,boolean,text)', true, true, false, false, false, NULL),
    ('public.blob_has_live_reference(text)', false, true, true, false, false, NULL),
    ('public.blob_live_catalog()', false, true, true, true, false, NULL),
    ('public.blob_gc_live_sources(text)', false, true, true, false, false, NULL),
    ('public.calendar_subscription_refresh(bigint,bigint,jsonb)', false, true, false, false, false, NULL),
    ('public.calendar_subscription_create(bigint,bigint,text,text)', true, true, false, false, false, NULL),
    ('public.calendar_subscription_delete(bigint,bigint,bigint)', true, true, false, false, false, NULL),
    ('public.chat_channel_set_classification(bigint,bigint,text)', false, true, true, true, false, NULL),
    ('public.chat_messages_page(bigint,bigint,bigint,bigint,bigint)', true, true, false, false, false, NULL),
    ('public.clear_captions_if_unchanged(bigint,uuid,text)', false, true, false, false, false, NULL),
    ('public.drain_outbound_hot()', false, true, false, false, false, NULL),
    ('public.drive_bound_chunk_size_matches(bigint,bigint,bigint,bigint,text,text,bigint)', true, true, true, true, false, NULL),
    ('public.drive_branch_resolve(bigint,bigint,text,text)', true, true, false, false, false, NULL),
    ('public.drive_file_lock(bigint,bigint,text,bigint,bigint,text,integer)', true, true, false, false, false, NULL),
    ('public.drive_file_put_version(bigint,bigint,text,bigint,text,bigint,jsonb,text,text,bigint)', true, true, false, false, false, NULL),
    ('public.drive_file_restore_prepare(bigint,bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.drive_file_restore_source(bigint,bigint,bigint)', true, true, false, false, false, NULL),
    ('public.drive_file_restore_version(bigint,bigint,bigint,bigint,text,text,bigint)', true, true, false, false, false, NULL),
    ('public.drive_file_restore_version_with_manifest(bigint,bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.drive_member_grant(bigint,bigint,bigint,text)', true, true, true, true, false, NULL),
    ('public.drive_share_approval_decide(bigint,bigint,text,text)', true, true, true, true, false, NULL),
    ('public.drive_space_members_list(bigint,bigint)', true, true, true, true, false, NULL),
    ('public.drive_space_worm_pending(bigint)', false, true, false, false, false, NULL),
    ('public.drive_worm_pending(bigint)', true, true, true, true, false, NULL),
    ('public.drive_worm_policy(text,text)', false, true, false, false, false, NULL),
    ('public.erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint)', true, true, true, true, true, NULL),
    ('public.erp_migration_batch_guard()', false, true, true, false, true, NULL),
    ('public.erp_migration_mapping_guard()', false, true, true, false, true, NULL),
    ('public.erp_intercompany_elimination_post(bigint,bigint,bigint,bigint,text,bigint,bigint)', true, true, true, true, true, NULL),
    ('public.ex13_lock_mailbox(bigint,bigint,boolean,boolean)', false, true, true, false, false, NULL),
    ('public.eas_wipe_transition_guard()', false, true, true, false, false, NULL),
    ('public.eas_partnership_transition(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric)', false, true, true, false, false, NULL),
    ('public.eas_partnership_apply(bigint,bigint,text,bigint,bigint)', true, true, true, true, true, NULL),
    ('public.eas_partnership_apply_bound(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric)', true, true, true, true, true, NULL),
    ('public.finish_meeting_if_stale(bigint,uuid,integer)', false, true, false, false, false, NULL),
    ('public.group_moderation_approval_decide(bigint,bigint,text,text)', true, true, false, false, false, 'app.smtp_moderation_replay=true'),
    ('public.guest_set_status(bigint,bigint,text,timestamptz)', true, true, true, true, false, NULL),
    ('public.identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)', false, true, true, true, false, NULL),
    ('public.imap_batch_copy(bigint,bigint,bigint,bigint[],timestamptz[],bigint[])', true, true, true, true, true, NULL),
    ('public.imap_store_deleted(bigint,bigint,bigint[],boolean)', true, false, false, false, false, NULL),
    ('public.imap_vanished_uids_since(bigint,bigint,bigint,boolean,bigint[])', true, true, false, false, false, NULL),
    ('public.import_message(bigint,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz,bigint,text,bigint,bigint,timestamptz)', true, true, false, false, false, NULL),
    ('public.jmap_calendar_event_set_create_with_replace(bigint,bigint,text,jsonb,jsonb)', true, true, false, false, true, NULL),
    ('public.jmap_calendar_event_get(bigint,bigint[])', true, true, false, false, false, NULL),
    ('public.jmap_calendar_event_query(bigint,jsonb,jsonb,integer,integer)', true, true, false, false, false, NULL),
    ('public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)', true, true, true, true, false, NULL),
    ('public.jmap_calendar_event_set_update(bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.jmap_contact_query(bigint,jsonb,jsonb,integer,integer)', true, true, false, false, false, NULL),
    ('public.jmap_email_read_state(bigint)', true, true, false, false, false, NULL),
    ('public.jmap_email_set_snooze(bigint,bigint,timestamptz)', true, true, false, false, false, NULL),
    ('public.jmap_email_get(bigint,bigint[],text[])', true, true, false, false, false, NULL),
    ('public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)', false, true, true, false, true, NULL),
    ('public.jmap_email_submission_get(bigint,bigint[])', true, true, false, false, true, NULL),
    ('public.jmap_email_submission_query(bigint,jsonb,integer,integer)', true, true, false, false, false, NULL),
    ('public.jmap_email_query(bigint,jsonb,jsonb,integer,integer)', true, true, false, false, false, NULL),
    ('public.jmap_email_changes(bigint,text,integer)', true, true, false, false, false, NULL),
    ('public.jmap_email_query_deleted(bigint,integer,integer)', true, true, false, false, true, NULL),
    ('public.jmap_email_recover(bigint,bigint[])', true, true, false, false, false, NULL),
    ('public.jmap_email_purge(bigint,bigint[],boolean)', true, true, false, false, false, NULL),
    ('public.purge_deleted_messages()', false, true, false, false, false, NULL),
    ('public.jmap_email_set_update(bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.jmap_email_set_destroy(bigint,bigint[])', true, true, false, false, false, NULL),
    ('public.jmap_email_set_seen(bigint,bigint,text,bigint[],boolean[],text)', true, false, false, false, false, NULL),
    ('public.set_message_location(bigint,timestamptz,text,bigint,text)', true, true, false, false, false, NULL),
    ('public.jmap_calendar_share_set(bigint,bigint,jsonb,jsonb)', true, true, true, true, false, NULL),
    ('public.calendar_lock_rsvp_grant(bigint,bigint)', true, true, true, true, false, NULL),
    ('public.jmap_calendar_event_rsvp(bigint,bigint,text,text,bigint)', true, true, false, false, false, NULL),
    ('public.mail_draft_replace(bigint,bigint,uuid,uuid,bigint,bigint,jsonb,text)', true, true, true, true, false, NULL),
    ('public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz)', false, true, true, true, true, NULL),
    ('public.rust_admin_scope_set_create_with_members(bigint,text,bigint,text,jsonb,text)', true, true, false, false, false, NULL),
    ('public.jmap_entity_changes(bigint,text,text,integer)', true, true, false, false, false, NULL),
    ('public.jmap_mailbox_parent_valid(bigint,bigint,bigint)', true, true, false, false, false, NULL),
    ('public.jmap_mailbox_query(bigint,jsonb,jsonb,integer,integer)', true, true, false, false, false, NULL),
    ('public.jmap_mailbox_query_changes(bigint,jsonb,jsonb,text)', true, true, false, false, false, NULL),
    ('public.jmap_mailbox_set_create(bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.jmap_mailbox_set_destroy(bigint,bigint[])', true, true, false, false, false, NULL),
    ('public.jmap_mailbox_set_update(bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.jmap_task_set_update(bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.jmap_thread_get(bigint,text[])', true, true, false, false, false, NULL),
    ('public.jmap_thread_changes(bigint,text)', true, true, false, false, false, NULL),
    ('public.jmap_search_snippet_get(bigint,jsonb,bigint[])', true, true, false, false, false, NULL),
    ('public.mail_attachment_readable(text,bigint,bigint)', false, true, true, false, false, NULL),
    ('public.mail_deliver_attributed_v3(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text,text)', false, true, true, false, false, NULL),
    ('public.mail_deliver_attributed_v2(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text)', false, true, true, false, false, NULL),
    ('public.mail_external_approval_decide(bigint,bigint,text,text)', true, true, true, false, false, NULL),
    ('public.mail_submit_identity(bigint,bigint,text,text,boolean)', false, true, true, false, false, NULL),
    ('public.mail_vacation_reply(bigint,text,text)', false, true, true, false, false, 'app.smtp_vacation_creates=[]'),
    ('public.meeting_activity_lock(bigint,boolean)', true, true, false, false, false, NULL),
    ('public.meeting_breakout_open(bigint,bigint,integer,text[],boolean)', true, true, false, false, false, NULL),
    ('public.meeting_breakout_assign(bigint,bigint,bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_breakout_close(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_breakout_join(bigint,bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_lock(bigint,bigint,boolean)', true, true, false, false, false, NULL),
    ('public.meeting_set_guest_allowed(bigint,bigint,boolean)', true, true, false, false, false, NULL),
    ('public.meeting_captions_set(bigint,bigint,boolean)', true, true, false, false, false, NULL),
    ('public.meeting_set_role(bigint,bigint,text,text)', true, true, false, false, false, NULL),
    ('public.meeting_kick(bigint,bigint,text)', true, true, false, false, false, NULL),
    ('public.meeting_end_transition(bigint,bigint,timestamptz)', true, true, false, false, false, NULL),
    ('public.meeting_end(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_join(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_join_request_create(text,text,bigint)', true, true, true, true, false, NULL),
    ('public.meeting_join_request_poll(text,bigint,text)', true, true, true, true, false, NULL),
    ('public.meeting_admit(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_deny(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_requests_expire()', true, true, false, false, false, NULL),
    ('public._meeting_local_lease_lock(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_local_capture_lease_acquire(bigint,bigint,text,jsonb,jsonb,integer)', true, true, false, false, false, NULL),
    ('public.meeting_local_capture_lease_heartbeat(bigint,bigint,bigint,bigint,bigint,text,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_local_capture_lease_expire(integer)', false, true, true, true, false, NULL),
    ('public.meeting_mark_participant_left_if_unchanged(bigint,text,text)', false, true, false, false, false, NULL),
    ('public.meeting_participant_event(uuid,text,text,timestamptz)', true, true, true, true, false, NULL),
    ('public._meeting_presentation_lock(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_presentation_prepare(bigint,bigint,bigint,bigint,text)', true, true, false, false, false, NULL),
    ('public.meeting_recording_start(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_recording_bind_egress(bigint,text,text,boolean,text)', true, true, false, false, false, NULL),
    ('public.meeting_recording_stop(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_semantic_recording_start(bigint,bigint,text,jsonb)', true, true, false, false, false, NULL),
    ('public.meeting_semantic_recording_stop(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.migration_apply_mail_object_v2(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz,timestamptz)', false, true, true, true, false, NULL),
    ('public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz)', false, true, true, true, false, NULL),
    ('public.get_queue_summary(text)', true, true, false, false, false, NULL),
    ('public.list_queue(text,text,integer,integer)', true, true, false, false, false, NULL),
    ('public.enforce_retention(integer)', false, true, true, false, false, NULL),
    ('public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean)', true, true, false, false, false, NULL),
    ('public.rule_replay_eligible(bigint,bigint,timestamptz,boolean,timestamptz,boolean,boolean)', true, true, false, false, false, NULL),
    ('public.rust_mailsec_queue_retry(bigint)', false, true, false, false, false, NULL),
    ('public.rust_mailsec_queue_bounce(bigint)', false, true, false, false, false, NULL),
    ('public.rust_smtp_inbound_security_v2(jsonb,text,text,boolean,text)', false, true, true, false, false, NULL),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)', true, true, false, false, true, NULL),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)', false, true, true, false, true, NULL),
    ('public.deliver_internal_v3(jsonb,text,bigint,text)', false, true, true, false, false, NULL),
    ('public.deliver_internal_v2(jsonb,text)', false, true, true, false, false, NULL),
    ('public.smtp_inbound_deliver_v2(jsonb,text,text)', false, true, true, false, false, NULL),
    ('public.smtp_outbound_claim(bigint,bigint,integer,text)', false, true, true, false, false, NULL),
    ('public.smtp_outbound_progress(bigint,bigint,integer,text,text,integer,text)', false, true, true, false, false, NULL),
    ('public.smtp_outbound_settle(bigint,bigint,integer,text,boolean[],text,text)', false, true, true, false, false, NULL),
    ('public.smtp_outbound_recover(bigint,bigint,integer,text)', false, true, true, false, false, NULL),
    ('public.smtp_submission_plan(bigint,bigint,text,text,jsonb)', false, true, true, false, true, NULL),
    ('public.smtp_submission_assert_target(bigint,bigint)', false, true, true, false, true, NULL),
    ('public.smtp_submission_reserve(bigint,bigint,text,text,jsonb,text)', false, true, true, false, true, NULL),
    ('public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb)', false, true, true, false, false, 'app.smtp_submission_phase=dispatch'),
    ('public.smtp_submit_resolved(bigint,bigint,text,text,text,jsonb,jsonb,text,text,text,text,text,bigint,boolean,jsonb,text,text,text,text)', false, true, true, false, false, 'app.smtp_submission_phase=dispatch'),
    ('public.startup_recovery()', false, true, false, false, false, NULL),
    ('public.task_list_task_set(bigint,bigint,jsonb,jsonb,jsonb)', true, true, false, false, false, NULL),
    ('public.trg_drive_vc_refcount_inc_fn()', true, true, true, true, false, NULL),
    ('public.trg_drive_worm_policy_fn()', false, true, true, true, false, NULL),
    ('public.trg_outbound_queue_status_guard()', true, true, false, false, false, NULL)
  ) AS expected(signature, app_entry, worker_entry, worker_owned, is_definer, utc, local_setting);

  IF EXISTS (SELECT FROM public.schema_migrations WHERE version = 36) THEN
    -- A stale runtime data grant can be narrowed. Unrelated readers,
    -- delegation and administrative rights need an operator decision.
    IF EXISTS (
      SELECT FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL (
          SELECT * FROM pg_catalog.aclexplode(c.relacl)
          UNION ALL
          SELECT g.* FROM pg_catalog.pg_attribute a CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) g
           WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
        ) g
       WHERE c.oid = pg_catalog.to_regclass('public.smtp_outbound_claims')
         AND (g.grantor <> c.relowner OR g.is_grantable OR
              (g.grantee <> c.relowner AND
                (g.grantee NOT IN ('setjoin_worker'::regrole, 'setjoin_app'::regrole)
                 OR g.privilege_type NOT IN ('SELECT','INSERT','UPDATE','DELETE'))))
    ) THEN
      RAISE EXCEPTION 'V036 requires private durable claims and complete outbound guards';
    END IF;

    -- V036 queue defaults and sequence. Both IDs must use exactly this sequence.
    IF NOT EXISTS (
      SELECT FROM pg_catalog.pg_class seq
        JOIN pg_catalog.pg_sequence meta ON meta.seqrelid = seq.oid
        JOIN pg_catalog.pg_class ledger ON ledger.oid = pg_catalog.to_regclass('public.schema_migrations')
       WHERE seq.oid = pg_catalog.to_regclass('public.outbound_queue_id_seq')
         AND seq.relkind = 'S' AND seq.relpersistence = 'p' AND seq.relowner = ledger.relowner
         AND meta.seqtypid = 'bigint'::regtype AND meta.seqincrement = 1 AND meta.seqcache = 1
         AND NOT meta.seqcycle AND meta.seqmin = 1
         AND pg_catalog.pg_get_serial_sequence('public.outbound_queue','id')::regclass = seq.oid
         AND (SELECT count(DISTINCT c.oid) = 2
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attname = 'id'
                JOIN pg_catalog.pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
                JOIN pg_catalog.pg_constraint k ON k.conrelid = c.oid AND k.contype = 'p'
                  AND k.conkey = ARRAY[a.attnum]
               WHERE c.oid IN (pg_catalog.to_regclass('public.outbound_queue'),
                               pg_catalog.to_regclass('public.outbound_queue_hot'))
                 AND c.relkind = 'r' AND c.relpersistence = 'p' AND c.relowner = ledger.relowner
                 AND c.relnatts = 17
                 AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits i WHERE i.inhparent = c.oid)
                 AND (SELECT array_agg(col.attname::text || ':' || pg_catalog.format_type(col.atttypid,col.atttypmod)
                                       ORDER BY col.attnum)
                        FROM pg_catalog.pg_attribute col
                       WHERE col.attrelid = c.oid AND col.attnum > 0 AND NOT col.attisdropped
                         AND col.attidentity = '' AND col.attgenerated = '') = ARRAY[
                     'id:bigint','message_id:text','from_addr:text','rcpt_addrs:text[]','raw_ref:text',
                     'dkim_signed:boolean','status:text','attempt_count:integer',
                     'next_attempt_at:timestamp with time zone','last_error:text',
                     'queued_at:timestamp with time zone','delivered_at:timestamp with time zone',
                     'mailbox_id:bigint','dedup_key:text','forward_unwrap_links:boolean','message_pk:bigint',
                     'requires_binarymime:boolean']
                 AND EXISTS (
                   SELECT FROM pg_catalog.pg_attribute flag
                     JOIN pg_catalog.pg_attrdef def ON def.adrelid=flag.attrelid AND def.adnum=flag.attnum
                    WHERE flag.attrelid=c.oid AND flag.attnum=17 AND flag.attname='requires_binarymime'
                      AND flag.attnotnull AND flag.atthasdef AND flag.atttypid='boolean'::regtype
                      AND pg_catalog.pg_get_expr(def.adbin,def.adrelid)='false'
                      AND NOT EXISTS (SELECT FROM pg_catalog.aclexplode(flag.attacl) g
                                       WHERE g.grantee<>c.relowner OR g.grantor<>c.relowner OR g.is_grantable)
                 )
                 AND NOT c.relrowsecurity AND NOT c.relispartition
                 AND NOT a.attisdropped AND a.atttypid = 'bigint'::regtype
                 AND pg_catalog.pg_get_expr(d.adbin, d.adrelid) = format('nextval(%L::regclass)', seq.oid::regclass))
         -- V001 supplies all three relations. Reading a sequence never consumes an ID.
         AND EXISTS (
           SELECT FROM public.outbound_queue_id_seq s
            WHERE s.last_value::numeric + s.is_called::integer <= meta.seqmax
              AND s.last_value::numeric + s.is_called::integer >
                  greatest(0, (SELECT max(id) FROM public.outbound_queue_hot),
                              (SELECT max(id) FROM public.outbound_queue))
         )
         AND NOT EXISTS (SELECT FROM public.outbound_queue_hot h JOIN public.outbound_queue q USING (id))
    ) THEN
      RAISE EXCEPTION 'V036 requires persistent queues, matching defaults and an available outbound ID';
    END IF;
    -- End V036 queue defaults and sequence.
  END IF;

  IF EXISTS (SELECT FROM public.schema_migrations WHERE version = 36) THEN
    -- V036 IMAP APPEND target.
    IF NOT (
      EXISTS (
        SELECT FROM pg_catalog.pg_class m
          JOIN pg_catalog.pg_attribute id ON id.attrelid=m.oid AND id.attname='message_id'
         WHERE m.oid=pg_catalog.to_regclass('public.messages') AND m.relkind='p'
           AND m.relrowsecurity AND m.relforcerowsecurity
           AND NOT pg_catalog.pg_has_role('setjoin_app',m.relowner,'MEMBER')
           AND NOT id.attisdropped AND id.atttypid='text'::regtype AND id.attnotnull
           AND NOT EXISTS (
             SELECT FROM pg_catalog.pg_partition_tree(m.oid) tree
               LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=tree.relid
                 AND a.attname='imap_append_message_id' AND NOT a.attisdropped
              WHERE a.attnum IS NULL OR a.attnum<=0 OR a.atttypid<>'text'::regtype
                 OR a.atttypmod <> -1 OR a.attcollation<>id.attcollation
                 OR a.attnotnull OR a.atthasdef OR a.atthasmissing
                 OR a.attidentity<>'' OR a.attgenerated<>''
                 OR EXISTS (SELECT FROM pg_catalog.pg_constraint k
                             WHERE k.conrelid=tree.relid AND a.attnum=ANY(k.conkey))
                 OR EXISTS (
                   SELECT FROM pg_catalog.pg_index i
                    WHERE i.indrelid=tree.relid AND (i.indisunique OR i.indisexclusion)
                      AND (a.attnum=ANY(i.indkey) OR EXISTS (
                        SELECT FROM pg_catalog.pg_depend d
                         WHERE d.classid='pg_catalog.pg_class'::regclass AND d.objid=i.indexrelid
                           AND d.refclassid='pg_catalog.pg_class'::regclass
                           AND d.refobjid=tree.relid AND d.refobjsubid=a.attnum))
                 )
                 OR EXISTS (SELECT FROM pg_catalog.aclexplode(a.attacl) g WHERE g.grantee<>m.relowner)
           )
      )
      AND EXISTS (
        SELECT FROM pg_catalog.pg_proc p
         WHERE p.oid=pg_catalog.to_regprocedure(
                 'public.imap_batch_copy(bigint,bigint,bigint,bigint[],timestamptz[],bigint[])')
           AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
                 pg_catalog.replace(p.prosrc,chr(13),''),'UTF8')),'hex') =
               CASE WHEN EXISTS (SELECT FROM public.schema_migrations WHERE version = 37)
                    THEN '65a1538484beb6a584c723780921399796afd5ceb255c279d60c1f7ed2da5f29'
                    ELSE '2d9c8425f60615e550bdf0566937c66059a2a2bf8c2e5aa2d8e257e2024acdcc'
               END
      )
    ) THEN
      RAISE EXCEPTION 'V036 IMAP APPEND Message-ID metadata differs from the installed ledger';
    END IF;
    -- End V036 IMAP APPEND target.
  ELSE
    -- V036 IMAP APPEND source.
    IF NOT (
      EXISTS (
        SELECT FROM pg_catalog.pg_class m
          JOIN pg_catalog.pg_attribute id ON id.attrelid=m.oid AND id.attname='message_id'
         WHERE m.oid=pg_catalog.to_regclass('public.messages') AND m.relkind='p'
           AND m.relrowsecurity AND m.relforcerowsecurity
           AND NOT pg_catalog.pg_has_role('setjoin_app',m.relowner,'MEMBER')
           AND NOT id.attisdropped AND id.atttypid='text'::regtype AND id.attnotnull
           AND NOT EXISTS (
             SELECT FROM pg_catalog.pg_partition_tree(m.oid) tree
               JOIN pg_catalog.pg_attribute a ON a.attrelid=tree.relid
              WHERE a.attname='imap_append_message_id' AND NOT a.attisdropped
           )
      )
    ) THEN
      RAISE EXCEPTION 'V036 IMAP APPEND Message-ID metadata differs from the installed ledger';
    END IF;
    -- End V036 IMAP APPEND source.
  END IF;

  IF EXISTS (SELECT FROM public.schema_migrations WHERE version = 37) THEN
    -- V037 IMAP INTERNALDATE target.
    IF NOT (
      NOT EXISTS (
        SELECT FROM pg_catalog.pg_partition_tree(pg_catalog.to_regclass('public.messages')) tree
          CROSS JOIN (VALUES ('imap_internal_date','timestamp'::regtype,0),
                             ('imap_internal_zone','text'::regtype,-1)) AS expected(col,typ,mod)
          JOIN pg_catalog.pg_type t ON t.oid=expected.typ
          LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=tree.relid
            AND a.attname=expected.col AND NOT a.attisdropped
          LEFT JOIN pg_catalog.pg_constraint k ON k.conrelid=tree.relid
            AND k.conname='messages_imap_internal_date_check'
         WHERE a.attnum IS NULL OR a.attnum<=0 OR a.atttypid<>expected.typ
            OR a.atttypmod<>expected.mod OR a.attcollation<>t.typcollation
            OR a.attnotnull OR a.atthasdef OR a.atthasmissing
            OR a.attidentity<>'' OR a.attgenerated<>'' OR a.attacl IS NOT NULL
            OR k.oid IS NULL OR k.contype<>'c' OR k.connoinherit
            OR NOT COALESCE((pg_catalog.to_jsonb(k)->>'conenforced')::boolean,true)
            OR pg_catalog.pg_get_expr(k.conbin,k.conrelid) IS DISTINCT FROM
               '(((imap_internal_date IS NULL) AND (imap_internal_zone IS NULL)) OR '
               '((imap_internal_date IS NOT NULL) AND (imap_internal_zone IS NOT NULL) AND '
               '((EXTRACT(year FROM imap_internal_date) >= (1)::numeric) AND '
               '(EXTRACT(year FROM imap_internal_date) <= (9999)::numeric)) AND '
               '(octet_length(imap_internal_zone) = 5) AND ((imap_internal_zone COLLATE "C") '
               '~ ''^[+-]([01][0-9]|2[0-3])[0-5][0-9]$''::text)))'
            OR EXISTS (
              SELECT FROM pg_catalog.pg_constraint other
               WHERE other.conrelid=tree.relid AND other.oid<>k.oid AND a.attnum=ANY(other.conkey)
            )
            OR EXISTS (
              SELECT FROM pg_catalog.pg_index i
               WHERE i.indrelid=tree.relid AND (i.indisunique OR i.indisexclusion)
                 AND (a.attnum=ANY(i.indkey) OR EXISTS (
                   SELECT FROM pg_catalog.pg_depend d
                    WHERE d.classid='pg_catalog.pg_class'::regclass AND d.objid=i.indexrelid
                      AND d.refclassid='pg_catalog.pg_class'::regclass
                      AND d.refobjid=tree.relid AND d.refobjsubid=a.attnum))
            )
      )
    ) THEN
      RAISE EXCEPTION 'V037 IMAP INTERNALDATE columns or check constraint differ from the installed ledger';
    END IF;
    -- End V037 IMAP INTERNALDATE target.
  ELSE
    -- V037 IMAP INTERNALDATE source.
    IF NOT (
      NOT EXISTS (
        SELECT FROM pg_catalog.pg_partition_tree(pg_catalog.to_regclass('public.messages')) tree
         WHERE EXISTS (
           SELECT FROM pg_catalog.pg_attribute a
            WHERE a.attrelid=tree.relid AND NOT a.attisdropped
              AND a.attname IN ('imap_internal_date','imap_internal_zone')
         ) OR EXISTS (
           SELECT FROM pg_catalog.pg_constraint k
            WHERE k.conrelid=tree.relid AND k.conname='messages_imap_internal_date_check'
         )
      )
    ) THEN
      RAISE EXCEPTION 'V037 IMAP INTERNALDATE metadata predates the migration';
    END IF;
    -- End V037 IMAP INTERNALDATE source.
  END IF;

  -- V036 EAS evidence. Verify before any blanket grants or column changes.
  IF NOT (
    EXISTS (
      SELECT FROM pg_catalog.pg_class c
       WHERE c.oid=pg_catalog.to_regclass('public.eas_device_partnerships')
         AND c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity
         AND c.relowner=(SELECT relowner FROM pg_catalog.pg_class
                         WHERE oid=pg_catalog.to_regclass('public.schema_migrations'))
         AND NOT pg_catalog.pg_has_role('setjoin_app',c.relowner,'MEMBER')
         AND (SELECT count(*)=1 AND bool_and((
                pol.polname='eas_device_partnerships_select' AND pol.polcmd='r'
                AND pol.polpermissive AND pol.polroles=ARRAY['setjoin_app'::regrole::oid]
                AND pol.polwithcheck IS NULL AND pg_catalog.regexp_replace(
                  pg_catalog.replace(pg_catalog.pg_get_expr(pol.polqual,pol.polrelid),'public.',''),
                  '[[:space:]]+', ' ', 'g') =
                  '((tenant_id = ( SELECT (NULLIF(current_setting(''app.current_tenant_id''::text, true),'
                  || ' ''''::text))::bigint AS "nullif")) AND (mailbox_id = ( SELECT'
                  || ' (NULLIF(current_setting(''app.current_mailbox_id''::text, true), ''''::text))::bigint AS'
                  || ' "nullif")) AND (EXISTS ( SELECT 1 FROM (mailboxes m JOIN users u ON (((u.id = m.user_id)'
                  || ' AND u.enabled AND (u.domain_id = m.domain_id)))) WHERE ((m.id ='
                  || ' eas_device_partnerships.mailbox_id) AND (m.domain_id = eas_device_partnerships.tenant_id)'
                  || ' AND m.enabled AND mailbox_lifecycle_access_allowed(m.id) AND (u.id = ( SELECT'
                  || ' (NULLIF(current_setting(''app.current_user_id''::text, true), ''''::text))::bigint AS'
                  || ' "nullif")) AND (u.id = eas_device_partnerships.user_id)))))'
              ) IS TRUE)
              FROM pg_catalog.pg_policy pol WHERE pol.polrelid=c.oid)
         AND NOT EXISTS (
           SELECT FROM pg_catalog.aclexplode(c.relacl) g
            WHERE g.grantor<>c.relowner OR g.is_grantable OR NOT (
              g.grantee=c.relowner
              OR (g.grantee='setjoin_app'::regrole AND g.privilege_type='SELECT')
              OR (g.grantee='setjoin_worker'::regrole
                  AND g.privilege_type IN ('SELECT','INSERT','UPDATE','DELETE'))))
         AND NOT EXISTS (
           SELECT FROM pg_catalog.pg_attribute a CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) g
            WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped AND g.grantee<>c.relowner)
         AND (SELECT count(*)=2 AND bool_and((
                t.tgenabled='O' AND t.tgtype=23 AND t.tgqual IS NULL AND t.tgnargs=0
                AND t.tgconstraint=0 AND (
                  (t.tgname='trg_eas_mailbox_owner_guard' AND t.tgattr::text='2 1 3'
                   AND t.tgfoid=pg_catalog.to_regprocedure('public.eas_mailbox_owner_guard()'))
                  OR (t.tgname='trg_eas_wipe_transition_guard' AND t.tgattr::text=''
                      AND t.tgfoid=pg_catalog.to_regprocedure('public.eas_wipe_transition_guard()'))
                )) IS TRUE)
              FROM pg_catalog.pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
         AND NOT EXISTS (
             SELECT FROM (VALUES
               ('eas_policy_phase',
                'CHECK ((((policy_status = ''revoked''::text) = (revoked_at IS NOT NULL)) AND ((policy_status'
                || ' <> ''offered''::text) OR (((policy_key % (2)::bigint) = 1) AND (policy_key <'
                || ' ''4294967295''::bigint))) AND ((policy_status <> ''active''::text) OR ((policy_key %'
                || ' (2)::bigint) = 0))))'),
               ('eas_wipe_evidence',
                'CHECK ((((wipe_state <> ''none''::text) = (wipe_requested_at IS NOT NULL)) AND ((wipe_state'
                || ' <> ''none''::text) = (wipe_requested_by IS NOT NULL)) AND ((wipe_state = ANY'
                || ' (ARRAY[''acknowledged''::text, ''executed''::text])) = (wipe_acked_at IS NOT NULL)) AND'
                || ' ((wipe_state = ''executed''::text) = (wipe_executed_at IS NOT NULL)) AND ((wipe_state ='
                || ' ''none''::text) OR ((policy_status = ''revoked''::text) AND (revoked_at <='
                || ' wipe_requested_at))) AND ((wipe_acked_at IS NULL) OR (wipe_acked_at >='
                || ' wipe_requested_at)) AND ((wipe_executed_at IS NULL) OR (wipe_executed_at >='
                || ' wipe_acked_at))))'),
               ('eas_delivery_evidence',
                'CHECK ((((wipe_delivered_at IS NULL) = (wipe_delivery_generation IS NULL)) AND'
                || ' ((wipe_delivered_at IS NULL) OR ((wipe_state <> ''none''::text) AND (wipe_requested_at IS'
                || ' NOT NULL) AND (wipe_delivered_at >= wipe_requested_at) AND (wipe_delivery_generation > 0)'
                || ' AND (wipe_delivery_generation <= grant_generation) AND ((wipe_acked_at IS NULL) OR'
                || ' (wipe_acked_at >= wipe_delivered_at))))))')
             ) AS wanted(name,definition)
             LEFT JOIN pg_catalog.pg_constraint k ON k.conrelid=c.oid AND k.conname=wanted.name
             WHERE k.oid IS NULL OR k.contype <> 'c' OR NOT k.convalidated OR k.connoinherit
                OR pg_catalog.pg_get_constraintdef(k.oid) IS DISTINCT FROM wanted.definition
           )
    )
  ) THEN
    RAISE EXCEPTION 'V036 requires intact EAS evidence, grants and isolation';
  END IF;
  -- End V036 EAS evidence.

  -- V036 conditional access inputs. Reject delegation and unknown readers
  -- before replacing the view or normalizing any runtime grants.
  IF EXISTS (
    SELECT FROM pg_catalog.pg_class c
      CROSS JOIN LATERAL (
        SELECT * FROM pg_catalog.aclexplode(c.relacl)
        UNION ALL
        SELECT g.* FROM pg_catalog.pg_attribute a CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) g
         WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
      ) g
     WHERE c.oid IN (pg_catalog.to_regclass('public.conditional_access_policies'),
                     pg_catalog.to_regclass('public.ca_signin_log'),
                     pg_catalog.to_regclass('public.conditional_access_policies_id_seq'),
                     pg_catalog.to_regclass('public.ca_signin_log_id_seq'),
                     pg_catalog.to_regclass('public.ca_runtime_policies'))
       AND (g.grantor <> c.relowner OR g.is_grantable
            OR g.grantee NOT IN (c.relowner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole)
            OR (g.grantee <> c.relowner AND
                CASE WHEN c.relkind = 'S' THEN g.privilege_type NOT IN ('SELECT','USAGE','UPDATE')
                     ELSE g.privilege_type NOT IN ('SELECT','INSERT','UPDATE','DELETE') END))
  ) THEN
    RAISE EXCEPTION 'V036 unexpected conditional access relation privileges';
  END IF;
  -- End V036 conditional access inputs.

  -- V023 created three invokers with PostgreSQL's default PUBLIC execution.
  -- Only a pristine installer can still have that first-load ACL. The
  -- application and worker grants are repaired separately after replacement.
  IF NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 36)
     AND current_user = session_user AND v_owner = current_user::regrole
     AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid = v_owner AND rolsuper) THEN
    v_bootstrap := NOT EXISTS (SELECT FROM public.users);
  END IF;
  -- Before the initial V035 handover, replay also creates reducers without
  -- an earlier ACL. The bootstrap role is the only creator in that fixture.
  SELECT r.signature INTO v_bad
    FROM pg_temp.v036_functions r
    JOIN pg_catalog.pg_proc p ON p.oid = pg_catalog.to_regprocedure(r.signature)
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) g
   WHERE p.proowner NOT IN (v_owner, 'setjoin_worker'::regrole)
      OR g.grantor <> p.proowner OR g.is_grantable OR g.privilege_type <> 'EXECUTE'
      OR NOT (
        g.grantee IN (p.proowner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole)
        OR (r.worker_owned AND r.is_definer AND g.grantee = 'setjoin_owner'::regrole)
        OR (v_bootstrap AND p.proowner = v_owner AND g.grantee = 0)
      )
   ORDER BY r.signature LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'V036 unexpected owner, settings or privileges for %', v_bad;
  END IF;
  IF NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 36) THEN
    DROP TABLE pg_temp.v036_functions;
  END IF;
END;
$v036_inputs$;
-- End V036 role inputs.

GRANT USAGE ON SCHEMA public TO setjoin_app, setjoin_worker;

GRANT SELECT, INSERT, UPDATE, DELETE
  ON ALL TABLES IN SCHEMA public
  TO setjoin_app, setjoin_worker;

GRANT USAGE, SELECT
  ON ALL SEQUENCES IN SCHEMA public
  TO setjoin_app, setjoin_worker;

GRANT EXECUTE
  ON ALL FUNCTIONS IN SCHEMA public
  TO setjoin_app, setjoin_worker;

-- Keep runtime execution explicit. The exceptions below must follow this pass.
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;

-- A current reducer replay can create the view on a V035 catalog.
-- Leave earlier installations without the projection on their original grants.
DO $ca_acl$
BEGIN
  IF pg_catalog.to_regclass('public.ca_runtime_policies') IS NULL THEN
    RETURN;
  END IF;
  -- V036 conditional access grants. Table revocation also clears column grants.
  REVOKE ALL ON TABLE public.conditional_access_policies, public.ca_signin_log,
    public.ca_runtime_policies FROM PUBLIC, setjoin_app, setjoin_worker;
  REVOKE ALL ON SEQUENCE public.conditional_access_policies_id_seq,
    public.ca_signin_log_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.conditional_access_policies,
    public.ca_signin_log TO setjoin_worker;
  GRANT SELECT, USAGE ON SEQUENCE public.conditional_access_policies_id_seq,
    public.ca_signin_log_id_seq TO setjoin_worker;
  GRANT SELECT ON TABLE public.ca_runtime_policies TO setjoin_app;
  -- End V036 conditional access grants.
END;
$ca_acl$;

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
    IF to_regprocedure('public.mailbox_lifecycle_mailbox_insert_sync()') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.mailbox_lifecycle_mailbox_insert_sync() FROM PUBLIC, setjoin_app;
    END IF;
    IF to_regprocedure('public.mailbox_lifecycle_mailbox_delete_guard()') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.mailbox_lifecycle_mailbox_delete_guard() FROM PUBLIC, setjoin_app;
    END IF;
    IF to_regprocedure('public.mailbox_lifecycle_mailbox_update_sync()') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.mailbox_lifecycle_mailbox_update_sync() FROM PUBLIC, setjoin_app;
    END IF;
    IF to_regprocedure('public.mailbox_lifecycle_alias_sync()') IS NOT NULL THEN
        REVOKE ALL ON FUNCTION public.mailbox_lifecycle_alias_sync() FROM PUBLIC, setjoin_app;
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

-- R4 webhook publication is a cross-tenant worker protocol. Keep the exact
-- reducer family off the app credential after the broad compatibility grant;
-- handlers that enroll user.deleted already run on DB_WORKER_DSN.
DO $$
DECLARE v_func regprocedure;
BEGIN
  FOR v_func IN
    SELECT to_regprocedure(signature)
      FROM (VALUES
        ('public.chat_ediscovery_message_json(bigint)'),
        ('public.meeting_local_capture_lease_expire(integer)'),
        ('public.revoke_user_sessions_internal(bigint,text,text,bigint,text,text)'),
        -- V017 worker-only mail functions.
        ('public.mail_external_ndr(bigint,text)'),
        ('public.mail_submission_held(bigint,bigint,timestamptz)'),
        ('public.mail_approval_evidence_guard()'),
        ('public.smtp_submit_resolved(bigint,bigint,text,text,text,jsonb,jsonb,text,text,text,text,text,bigint,boolean,jsonb,text,text,text,text)'),
        ('public.mail_grant_instance_guard()'),
        ('public.mail_policy_write_guard()'),
        ('public.scheduled_send_write_guard()'),
        ('public.mail_delegation_admin_allowed(bigint,bigint)'),
        ('public.mail_delegation_get(bigint,bigint)'),
        ('public.mail_delegation_policy_set(bigint,bigint,text,text)'),
        ('public.mail_delegation_admin_grant(bigint,bigint,text,text,text)'),
        ('public.mail_delegation_admin_revoke(bigint,bigint,bigint,text)'),
        ('public.mail_attachment_readable(text,bigint,bigint)'),
        ('public.mail_source_fingerprint(bigint,bigint,timestamptz,text)'),
        ('public.mail_source_fingerprint(bigint,bigint,timestamptz)'),
        ('public.mail_policy_fingerprint(bigint)'),
        ('public.mail_submit_identity(bigint,bigint,text,text,boolean)'),
        ('public.mail_render_wire(text,jsonb)'),
        ('public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text)'),
        ('public.deliver_internal(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz)'),
        ('public.mail_outbound_evaluate(bigint,bigint,jsonb,text)'),
        ('public.mail_sent_finalize(bigint,bigint,jsonb,timestamptz)'),
        ('public.mail_inline_stage(bigint,bigint,jsonb,boolean)'),
        ('public.mail_inline_prepare(bigint,bigint,jsonb)'),
        ('public.mail_work_record_first_response(bigint,bigint,text,bigint)'),
        ('public.mail_work_record_first_response(bigint,bigint,text,uuid,bigint,timestamptz,bigint,bigint,timestamptz)'),
        ('public.webhook_mail_committed_publish(bigint,bigint,bigint,timestamptz,uuid,text,text,text,text,integer)'),
        ('public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz)'),
        ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)'),
        ('public.mail_inline_submit(bigint,bigint,text,jsonb,jsonb)'),
        ('public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)'),
        -- End V017
        ('public.webhook_user_deleted_publish(bigint,bigint)'),
        ('public.webhook_user_changed_publish(bigint,bigint,text)'),
        ('public.webhook_migration_terminal_publish(bigint,text)'),
        ('public.webhook_mail_committed_publish(bigint,text,text,text,text,integer)'),
        ('public.smtp_inbound_deliver(jsonb,text,text)'),
        -- #779 settlement and channel governance use worker transactions.
        ('public.smtp_outbound_settle(bigint,bigint,integer,text,boolean[],text,text)'),
        ('public.rust_chat_classify_channel(bigint,bigint,text,integer,text)'),
        ('public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb)'),
        ('public.webhook_publication_claim(uuid,integer)'),
        ('public.webhook_publication_fanout(bigint,uuid)'),
        ('public.webhook_publication_complete(bigint,uuid,boolean,text)'),
        ('public.webhook_publication_prune(integer,integer)'),
        ('public.webhook_delivery_claim(uuid,integer,text)'),
        ('public.webhook_delivery_complete(bigint,uuid,boolean,boolean,integer,text,integer,text)'),
        -- The delivery workers own dispatch, settlement and effect keys.
        ('public.federation_ack(text,bigint)'),
        ('public.federation_outbox_operation(public.federation_outbox)'),
        ('public.webhook_delivery_operation(public.webhook_deliveries)'),
        ('public.webhook_delivery_payload(public.webhook_deliveries)'),
        ('public.webhook_delivery_guard()'),
        ('public.webhook_delivery_settle(bigint,uuid,boolean,boolean,integer,text,integer,text,uuid,boolean)'),
        -- L2-C4 (V253): the security-event outbox enqueue is the single writer
        -- of the FORCE-RLS-deny-all security_event_outbox. It deliberately
        -- avoids apply_worker_ownership (whose contract grants setjoin_app
        -- EXECUTE, V118:19-20) and carries its own webhook-shaped footer; this
        -- carve-out re-establishes the app denial after the broad :168 grant
        -- on every provisioning run.
        ('public.security_event_enqueue(text,jsonb)'),
        -- W-P1.5 / C4-RETENTION r2 (V261): the retention sweep is the ONE
        -- deleter of the FORCE-RLS-deny-all security_event_outbox. Like the
        -- enqueue reducer above, it is a SECURITY DEFINER owned by
        -- setjoin_worker with its own worker-only ACL footer; this carve-out
        -- re-establishes the app denial after the broad :168 grant on every
        -- provisioning run (the sweep must never be callable on the app
        -- credential).
        ('public.security_event_outbox_prune()'),
        -- PLAN-20260913 D2 / REDUCERS-004 (V259): ALL TWELVE auth_lockouts
        -- accessors. auth_lockouts is ENABLE+FORCE RLS with ZERO policies
        -- (deny-all to every runtime role), and these worker-owned SECURITY
        -- DEFINER functions are the table's only read/write surface — their
        -- ACL footers REVOKE setjoin_app at reducer-load time, but the
        -- post-load provisioning pass (install.sh post-load step,
        -- load-test-schema.sh 4/4) runs AFTER the reducers and its broad
        -- GRANT EXECUTE ON ALL FUNCTIONS (:168) would re-admit setjoin_app to
        -- every one of them. Registering the exact signatures here makes the
        -- worker-only denial survive every reprovisioning run. Signatures
        -- MUST stay byte-identical to the SQL definitions
        -- (sql/reducers: lockout_accessors.sql, lockout_escalate.sql,
        -- prune_lockouts.sql, push_lockout_accessors.sql,
        -- recovery_budget_accessors.sql). Astra impl-r2 P2:
        -- lockout_list gained its p_sort/p_dir arguments and lockout_count is
        -- new (the admin view's FULL filtered count) — both carry the same
        -- worker-only carve-out duty. The recovery_budget_* pair (ER5 s07
        -- residual) is the forgot-password per-account recovery budget — same
        -- deny-all FORCE posture, same worker-only duty.
        ('public.lockout_escalate(text,int)'),
        ('public.prune_old_lockouts(int,int)'),
        ('public.lockout_check(text[])'),
        ('public.lockout_clear(text[])'),
        ('public.lockout_arm(text,int)'),
        ('public.lockout_list(text,int,int,text,text)'),
        ('public.lockout_count(text)'),
        ('public.push_lockout_acquire(bigint)'),
        ('public.push_lockout_record(bigint,int,timestamptz)'),
        ('public.push_lockout_count_locked(bigint)'),
        ('public.recovery_budget_acquire(bigint)'),
        ('public.recovery_budget_record(bigint,int,timestamptz)'),
        -- A reducer replay can precede the V036 ledger entry.
        ('public.migration_apply_mail_object_v2(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz,timestamptz)'),
        ('public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz)'),
        -- #536: the Microsoft migration auxiliary-object reducers take a
        -- caller-chosen job id (SECURITY DEFINER, worker-owned); their own
        -- worker-only footers must survive this pass's broad grant too.
        ('public.rust_migration_apply_aux_object(bigint,uuid,text,text,text,text,text,text,jsonb,text)'),
        ('public.migration_aux_object_begin(bigint,uuid,text,text,text,text,text,text)'),
        ('public.migration_aux_object_complete(bigint,uuid,text,text,bigint)'),
        -- #526: preserve SMTP's cross-tenant worker-only wrapper after the broad grant.
        ('public.rust_smtp_inbound_security(jsonb,text,text,boolean,text)'),
        ('public.calendar_availability_caller(bigint)'),
        ('public.rust_smtp_imip_sender_authorized(text,text,text,boolean,bigint)'),
        ('public.rust_smtp_imip_cancel(text,text,text,integer,text,bigint,timestamptz)'),
        ('public.rust_smtp_imip_request_gate(jsonb,text)'),
        ('public.rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz)'),
        ('public.rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz)'),
        ('public.rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer)'),
        ('public.calendar_availability_visible(bigint,bigint,bigint,boolean)'),
        -- #473: bounded retention sweep for rust_operation_receipts (worker-only).
        ('public.prune_rust_operation_receipts(integer)'),
        -- #999 (V012): Notes account purge and receipt retention sweeps stay worker-only.
        ('public.notes_purge_user(bigint)'),
        ('public.notes_prune_operation_receipts(integer)'),
        ('public.notes_prune_import_batches(integer)'),
        ('public.prune_rule_applications(integer)'),
        ('public.rule_rescue_deferred_reply()'),
        -- #546c: worker/admin-only system_config & outbound_queue owning reducers.
        ('public.rust_system_config_upsert_batch(text[],text[],text)'),
        ('public.rust_system_config_upsert(text,text,boolean)'),
        ('public.rust_system_config_delete(text)'),
        ('public.rust_outbound_queue_enqueue(text,text,text,text)'),
        -- #546d: worker/admin-only reducers retiring Wave 1.8d cross-domain writes & dynamic-SQL sites.
        ('public.rust_system_config_upsert_batch_encrypted(text[],text[],boolean[],text)'),
        ('public.rust_mailbox_admin_set_quota(bigint,bigint,bigint,integer)'),
        ('public.rust_mailbox_alias_add(bigint,bigint,bigint,text,boolean)'),
        ('public.rust_mailbox_alias_remove(bigint,bigint,bigint)'),
        ('public.rust_mailbox_ensure_primary(bigint)'),
        ('public.rust_admin_bulk_role_job_retry(bigint,bigint,text)'),
        -- Preserve the private reducer ACLs before the V036 ledger entry.
        ('public.dmarc_report_settle(text,text,text[],text,text,text[],text)'),
        ('public.ca_policy_impact(bigint,text,text)'),
        ('public.ca_policy_promote(bigint,bigint)'),
        ('public.ca_signin_log_append(jsonb)'),
        ('public.ca_signin_log_prune(integer)'),
        ('public.ca_coverage_report()'),
        ('public.ca_lockout_guard(text,text,jsonb,jsonb,jsonb)'),
        ('public.ca_revalidate_active_lockout_policies()'),
        ('public.rust_ca_policy_soft_delete(bigint,bigint)'),
        ('public.rust_ca_policy_restore(bigint,bigint)'),
        ('public.rust_ca_policy_restore_from_audit(bigint,bigint)'),
        ('public.rust_ca_policy_promote(bigint,bigint)'),
        ('public.rust_ca_policy_impact_reach(bigint,bigint,text,text[])'),
        ('public.rust_ca_policy_import(bigint,jsonb,text)'),
        ('public.rust_ca_template_instantiate(bigint,text)'),
        ('public.rust_ca_named_location_set(bigint,bigint,text,text,text[],text[],boolean,boolean,text)'),
        ('public.rust_ca_named_location_restore(bigint,bigint,text)'),
        ('public.rust_ca_auth_strength_set(bigint,bigint,text,text,jsonb,text,boolean,text)'),
        ('public.rust_ca_revoke_user_sessions(bigint,bigint)'),
        ('public.rust_ca_resolve_user_groups(bigint[])'),
        ('public.rust_compliance_content_purge(bigint,bigint[],text,text)'),
        ('public.rust_compliance_content_search_kql(text,text[])'),
        -- #546d: V249 identity-address admission trigger functions hardened to
        -- worker-owned SECURITY DEFINER in V288 (never directly callable by setjoin_app).
        ('public.identity_address_admission_users()'),
        ('public.identity_address_admission_aliases()'),
        ('public.identity_address_admission_mailboxes()'),
        -- #548 (V290): durable WorkQueue worker/operator reducers stay strictly worker-only
        -- after the broad GRANT EXECUTE ON ALL FUNCTIONS pass above.
        ('public.work_queue_require_worker()'),
        ('public.work_enqueue(text,jsonb,text,timestamptz,smallint,integer)'),
        ('public.work_queue_claim(text,text[],integer,integer,integer)'),
        ('public.work_queue_heartbeat(bigint,integer,text,integer)'),
        ('public.work_queue_complete(bigint,integer,text)'),
        ('public.work_release(bigint,integer,text)'),
        ('public.work_cancel_pending(bigint)'),
        ('public.work_expedite(bigint)'),
        ('public.work_queue_fail(bigint,integer,text,text,double precision,boolean)'),
        ('public.rules_retro_active_count(bigint)'),
        ('public.rules_retro_payload_sweep_id(jsonb)'),
        ('public.rules_retro_execute_chunk(bigint,bigint,text,integer)'),
        ('public.rules_retro_dead_letter(jsonb,text)'),
        ('public.rules_retro_reopen(jsonb)'),
        ('public.work_queue_reclaim_expired(integer)'),
        ('public.work_queue_dlq_list(text,boolean,integer,integer)'),
        ('public.work_queue_dlq_inspect(bigint)'),
        ('public.work_queue_dlq_replay(bigint,boolean,boolean)'),
        ('public.work_queue_dlq_purge(bigint,text,integer,boolean)'),
        ('public.prune_work_dead_letters(integer,integer)'),
        -- A08 (#979): preserve worker-only reminder and mail-work dispatch after the blanket grant.
        ('public.scan_due_reminders()'),
        ('public.scheduled_action_remind(public.scheduled_actions)'),
        ('public.mail_work_outbox_dispatch_internal(bigint)'),
        ('public.promote_due_scheduled_actions(integer)'),
        ('public.execute_scheduled_action_work(uuid,text,integer,integer,boolean)'),
        -- #549 (V291): distributed SKIP LOCKED worker schedule leases stay strictly worker-only.
        ('public.worker_schedule_register(text,text,integer,text,text)'),
        ('public.worker_schedule_claim(text[],text,integer,integer)'),
        ('public.worker_schedule_heartbeat(text,bigint,text,integer)'),
        ('public.worker_schedule_complete(text,bigint,text,text,integer,text,timestamptz)'),
        ('public.worker_schedule_release(text,bigint,text)'),
        -- #550/#551 (V292/V293): Mark-and-Sweep S3 Blob GC worker-only SECURITY INVOKER reducers
        -- (blob_gc_reactivate* and blob_promote_recover_* are omitted so setjoin_app retains EXECUTE).
        ('public.blob_has_live_reference(text)'),
        ('public.blob_gc_live_sources(text)'),
        ('public.blob_is_held_or_retained(text,integer)'),
        ('public.blob_gc_mark(integer,integer,integer)'),
        ('public.blob_gc_claim_purging(text,integer,integer,integer)'),
        ('public.blob_gc_record_worm_lock(text,timestamptz,text)'),
        -- #552 (V294): scope_revocations retention pruner stays strictly worker-only.
        ('public.prune_scope_revocations(integer)'),
        -- #553 (V295): journal retention pruners stay strictly worker-only.
        ('public.prune_changes_journal(integer,integer)'),
        ('public.prune_chat_changes(integer,integer)'),
        ('public.prune_drive_changes(integer,integer)'),
        -- #557 (V298): content-addressed search extraction GC sweep, monotonic outbox/watermark helpers, and outbox trigger.
        ('public.search_scheduled_action_doc_id(uuid)'),
        ('public.search_extracted_text_gc_sweep(integer,integer)'),
        ('public.search_outbox_enqueue(text,text,bigint,bigint,bigint,timestamptz,text,uuid)'),
        ('public.search_outbox_claim_batch(text,bigint,integer)'),
        ('public.search_outbox_mark_processed(bigint[])'),
        ('public.search_watermark_advance(text,bigint,bigint,bigint,text)'),
        ('public.search_index_outbox_trg_fn()'),
        -- #558 (V299): HA single-writer search leader lease reducers, chat revision ID helper, and purge eviction trigger/helper.
        ('public.search_chat_revision_doc_id(bigint)'),
        ('public.search_leader_try_acquire(text,text,integer)'),
        ('public.search_leader_heartbeat(text,bigint,bigint,bigint,integer)'),
        ('public.search_leader_release(text,bigint)'),
        ('public.search_leader_current()'),
        ('public.search_purge_enqueue(text,bigint,bigint,timestamptz,bigint)'),
        ('public.search_purge_evict_trg_fn()'),
        -- #922 checks cross-mailbox raw references and runs only under the worker.
        ('public.purge_deleted_messages()'),
        ('public.deleted_message_purge_due(timestamptz,timestamptz,integer)'),
        -- #299 (V302): webauthn_login_replays retention pruner stays strictly worker-only.
        ('public.rust_identity_webauthn_replays_prune(integer)'),
        -- #769: historical admin policy replay uses an audited org-wide read.
        ('public.admin_transport_replay(jsonb,jsonb)'),
        ('public.admin_dlp_replay(text[],text[],real,text[],bigint,text)'),
        ('public.dlp_candidate_reason(text[],text[],real,text[],bigint,text,text,text,jsonb)'),
        -- #763: switch readiness and the audited switch writer use the admin transaction credential.
        ('public.admin_switch_readiness()'),
        ('public.admin_switch_update(bigint,text,boolean,text,text,boolean)'),
        ('public.feature_toggle_set(text,boolean,bigint,inet,text)'),
        -- V023 cleanup remains worker-only after the blanket function grant.
        ('public.drive_cleanup_lock_set(bigint[],bigint[],boolean,boolean,boolean)'),
        ('public.trg_drive_protected_chunk_fn()'),
        ('public.drive_cleanup_pin_spaces(bigint[],bigint[])'),
        ('public.drive_sweep_age_trash(bigint[],bigint[])'),
        ('public.drive_version_cleanup_pinned(bigint,bigint)'),
        ('public.drive_version_prune(bigint,integer)'),
        ('public.drive_node_destroy_hard(bigint)')
      ) AS exact_worker(signature)
     WHERE to_regprocedure(signature) IS NOT NULL
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM setjoin_app',v_func::text);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_worker',v_func::text);
  END LOOP;
END
$$;

-- ── Default privileges so FUTURE objects are covered automatically ───────────
-- ALTER DEFAULT PRIVILEGES applies only to objects created BY the role running it
-- (here the schema owner). At the flip, setjoin_owner creates new tables/partitions
-- and these defaults grant the runtime roles automatically — so a freshly-rolled
-- monthly partition is reachable by the app/worker roles without a manual GRANT.
-- (RLS isolation on that new partition is a SEPARATE concern handled via-parent —
-- see fork 6 / rls_partition_via_parent.pg.)
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO setjoin_app, setjoin_worker;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO setjoin_app, setjoin_worker;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT EXECUTE ON FUNCTIONS TO setjoin_app, setjoin_worker;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- ─────────────────────────────────────────────────────────────────────────────
-- Materialized-view refresh ownership (found by the 2026-07-03 RLS flip
-- rehearsal — the ONLY permission failure in a full e2e run under the flipped
-- credentials). REFRESH MATERIALIZED VIEW is owner-only (not grantable), and
-- the cron worker (setjoin_worker) runs "refresh-antiphish-contact-graph"
-- every 5m — so the worker must OWN the matview. Ownership of one matview
-- grants nothing beyond refreshing/altering that object. Idempotent; guarded
-- for pre-provisioning loads where the matview may not exist yet.
DO $$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE');
BEGIN
  IF EXISTS (SELECT FROM pg_catalog.pg_matviews
              WHERE schemaname = 'public' AND matviewname = 'antiphish_contact_graph'
                AND matviewowner <> 'setjoin_worker') THEN
    IF NOT v_had_create THEN
      GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    ALTER MATERIALIZED VIEW public.antiphish_contact_graph OWNER TO setjoin_worker;
    IF NOT v_had_create THEN
      REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
  END IF;
END $$;

-- Rust commit receipts are system metadata, owned by the DDL credential even
-- on a fresh cluster where V276 ran before roles existed. No user data / RLS.
-- Table-level SELECT/INSERT also cover the optional V335 payload_digest UUID
-- and remain valid when provisioning the preceding schema.
-- The blanket table GRANT above re-widens UPDATE/DELETE whenever this script
-- runs after V276/V284, so the V284 narrowing is restated here (idempotent; #473).
DO $$ BEGIN
  IF to_regclass('public.rust_operation_receipts') IS NOT NULL THEN
    ALTER TABLE public.rust_operation_receipts OWNER TO setjoin_owner;
    REVOKE ALL ON public.rust_operation_receipts FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT ON public.rust_operation_receipts TO setjoin_app;
    GRANT SELECT, INSERT, DELETE ON public.rust_operation_receipts TO setjoin_worker;
  END IF;
END $$;

-- The deploy fence (V280) is cleared only by an operator: the runtime roles may read, set and
-- update it, never delete it. The blanket table GRANT above re-admits DELETE whenever this
-- script runs after V280, so the narrowing is restated here (idempotent; #472).
DO $$ BEGIN
  IF to_regclass('public.deploy_remote_fence') IS NOT NULL THEN
    ALTER TABLE public.deploy_remote_fence OWNER TO setjoin_owner;
    REVOKE ALL ON public.deploy_remote_fence FROM setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT, UPDATE ON public.deploy_remote_fence TO setjoin_app, setjoin_worker;
  END IF;
END $$;

-- The SAML/OIDC link tables (V281/V282) are reachable only through their SECURITY DEFINER
-- reducers: the app role has no access and the worker may read, insert and delete. The blanket
-- GRANT above re-widens them whenever this script runs after the migrations, so the V281/V282
-- grants are restated here (idempotent; #472).
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['saml_assertion_replay','saml_link_completions','oidc_link_completions'] LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('ALTER TABLE public.%I OWNER TO setjoin_owner', t);
      EXECUTE format('REVOKE ALL ON public.%I FROM setjoin_app, setjoin_worker', t);
      EXECUTE format('GRANT SELECT, INSERT, DELETE ON public.%I TO setjoin_worker', t);
    END IF;
  END LOOP;
END $$;

-- V287 (#546c): prevent direct-leaf table access to mailbox_audit_log partitions
-- under setjoin_app; via-parent SELECT/INSERT through public.mailbox_audit_log
-- remains governed by the parent's FORCE RLS policy. Restated here so the
-- blanket GRANT ALL TABLES above does not re-widen existing leaf partitions.
DO $$
DECLARE
  v_part regclass;
BEGIN
  IF to_regclass('public.mailbox_audit_log') IS NOT NULL THEN
    FOR v_part IN
      SELECT inhrelid::regclass
        FROM pg_inherits
       WHERE inhparent = 'public.mailbox_audit_log'::regclass
    LOOP
      EXECUTE format('REVOKE ALL ON TABLE %s FROM setjoin_app', v_part);
    END LOOP;
  END IF;
END $$;

-- V307 (#719): agent_audit_log is append-only (SELECT + INSERT only on parent
-- for setjoin_app, zero direct-leaf access on partitions) and agent_org_policies
-- is org_global read-only for setjoin_app. Restate after the blanket GRANT above.
DO $$
DECLARE
  v_part regclass;
BEGIN
  IF to_regclass('public.agent_audit_log') IS NOT NULL THEN
    REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.agent_audit_log FROM PUBLIC, setjoin_app;
    FOR v_part IN
      SELECT inhrelid::regclass
        FROM pg_inherits
       WHERE inhparent = 'public.agent_audit_log'::regclass
    LOOP
      EXECUTE format('REVOKE ALL ON TABLE %s FROM setjoin_app', v_part);
    END LOOP;
  END IF;
  IF to_regclass('public.agent_org_policies') IS NOT NULL THEN
    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.agent_org_policies FROM PUBLIC, setjoin_app;
  END IF;
  IF to_regclass('public.agent_oauth_clients') IS NOT NULL THEN
    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.agent_oauth_clients FROM PUBLIC, setjoin_app;
  END IF;
END $$;

-- Durable WorkQueue tables and notify_intents (V290, #548) and worker_schedules (V291, #549)
-- are FORCE-RLS deny-all to setjoin_app and reachable only by setjoin_worker (BYPASSRLS) and
-- operators (app writes flow through narrow worker-owned SECURITY DEFINER seams). Restate
-- table and sequence grants here after the blanket GRANT above so reprovisioning preserves
-- the app denial.
DO $$
DECLARE
  t     text;
  v_seq text;
BEGIN
  FOREACH t IN ARRAY ARRAY['work_items','work_dead_letters','notify_intents','worker_schedules','scope_revocations','sync_tombstone_floor','tls_rpt_sessions'] LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('ALTER TABLE public.%I OWNER TO setjoin_owner', t);
      EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC, setjoin_app, setjoin_worker', t);
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO setjoin_worker', t);
      IF EXISTS (
        SELECT 1
          FROM pg_attribute
         WHERE attrelid = ('public.' || t)::regclass
           AND attname = 'id'
           AND NOT attisdropped
      ) THEN
        v_seq := pg_get_serial_sequence('public.' || t, 'id');
      ELSE
        v_seq := NULL;
      END IF;
      IF v_seq IS NOT NULL THEN
        EXECUTE format('REVOKE ALL ON SEQUENCE %s FROM PUBLIC, setjoin_app, setjoin_worker', v_seq);
        EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE %s TO setjoin_worker', v_seq);
      END IF;
    END IF;
  END LOOP;
END $$;

-- Restore restricted application access after blanket runtime grants.
DO $$
BEGIN
  IF to_regclass('public.blob_dedup_uploads') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.blob_dedup_uploads FROM PUBLIC, setjoin_app;
    GRANT SELECT, INSERT ON public.blob_dedup_uploads TO setjoin_app, setjoin_worker;
  END IF;
  IF to_regclass('public.mailbox_proxy_addresses') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.mailbox_proxy_addresses FROM PUBLIC, setjoin_app;
    REVOKE ALL ON SEQUENCE public.mailbox_proxy_addresses_id_seq FROM PUBLIC, setjoin_app;
    GRANT SELECT ON TABLE public.mailbox_proxy_addresses TO setjoin_app;
  END IF;
  IF to_regclass('public.mapi_ics_watermarks') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.mapi_ics_watermarks, public.mapi_ics_conflicts,
      public.eas_device_partnerships FROM PUBLIC, setjoin_app;
    GRANT SELECT ON TABLE public.mapi_ics_watermarks, public.mapi_ics_conflicts,
      public.eas_device_partnerships TO setjoin_app;
    REVOKE ALL ON FUNCTION public.eas_mailbox_owner_guard() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.ex13_lock_mailbox(bigint,bigint,boolean,boolean) FROM PUBLIC, setjoin_app;
  END IF;
  IF to_regclass('public.erp_tenant_settings') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.erp_tenant_settings, public.erp_companies, public.erp_company_memberships
      FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_companies_company_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT ON TABLE public.erp_tenant_settings, public.erp_companies, public.erp_company_memberships TO setjoin_app;
    GRANT SELECT, INSERT, UPDATE (erp_enabled) ON TABLE public.erp_tenant_settings TO setjoin_worker;
    GRANT SELECT, INSERT, UPDATE (is_active) ON TABLE public.erp_companies TO setjoin_worker;
    GRANT SELECT, INSERT, UPDATE (revoked_at, granted_by, created_at) ON TABLE public.erp_company_memberships TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_companies_company_id_seq TO setjoin_worker;
    REVOKE ALL ON FUNCTION public.erp_current_company_roles() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_company_tx_enter(bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_company_create(bigint,text,text,text,bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_change_membership(bigint,bigint,bigint,text,boolean) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_company_grant_membership(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_company_revoke_membership(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_group_consolidation_assert_readonly(bigint) FROM PUBLIC, setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_current_company_roles() TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_company_tx_enter(bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_company_create(bigint,text,text,text,bigint,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_company_grant_membership(bigint,bigint,bigint,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_company_revoke_membership(bigint,bigint,bigint,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_group_consolidation_assert_readonly(bigint) TO setjoin_app;
  END IF;
  IF to_regclass('public.erp_accounts') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.erp_accounts FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_journals FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_fiscal_periods FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_parties FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_sequences FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_journal_entries FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_journal_lines FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_accounts_account_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_journals_journal_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_fiscal_periods_period_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_parties_party_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_journal_entries_entry_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_journal_lines_line_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT ON TABLE public.erp_accounts TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_journals TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_fiscal_periods TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_parties TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_sequences TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_journal_entries TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_journal_lines TO setjoin_app;
    GRANT SELECT, INSERT (tenant_id,company_id,code,name,account_type) ON TABLE public.erp_accounts TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,code,name,journal_kind) ON TABLE public.erp_journals TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,code,start_date,end_date), UPDATE (state,reopened_reason) ON TABLE public.erp_fiscal_periods TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,code,legal_name,tax_id,is_customer,is_vendor,currency_code) ON TABLE public.erp_parties TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,series_key,prefix,next_value,padding), UPDATE (next_value) ON TABLE public.erp_sequences TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,journal_id,period_id,entry_number,posting_date,currency_code,reversal_of_entry_id,created_by), UPDATE (state,posted_at) ON TABLE public.erp_journal_entries TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,entry_id,account_id,party_id,debit_minor,credit_minor) ON TABLE public.erp_journal_lines TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_accounts_account_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_journals_journal_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_fiscal_periods_period_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_parties_party_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_journal_entries_entry_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_journal_lines_line_id_seq TO setjoin_worker;
    REVOKE ALL ON FUNCTION public.erp_accounting_member(bigint,bigint,boolean) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_accounting_event(public.erp_company_memberships,text,text,bigint,jsonb) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_account_create(bigint,bigint,text,text,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_journal_create(bigint,bigint,text,text,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_party_create(bigint,bigint,text,text,text,boolean,boolean,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_sequence_next(bigint,bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_fiscal_period_transition(bigint,bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_journal_line_guard() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_journal_entry_guard() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_book_entry(public.erp_company_memberships,bigint,bigint,date,text,jsonb,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_journal_entry_post(bigint,bigint,bigint,bigint,date,text,jsonb) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_journal_entry_reverse(bigint,bigint,bigint,bigint,date) FROM PUBLIC, setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_account_create(bigint,bigint,text,text,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_journal_create(bigint,bigint,text,text,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_party_create(bigint,bigint,text,text,text,boolean,boolean,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_sequence_next(bigint,bigint,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_fiscal_period_transition(bigint,bigint,bigint,text,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_journal_entry_post(bigint,bigint,bigint,bigint,date,text,jsonb) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_journal_entry_reverse(bigint,bigint,bigint,bigint,date) TO setjoin_app;
  END IF;
  IF to_regclass('public.erp_warehouses') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.erp_warehouses FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_products FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_lots FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_sales_orders FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_purchase_orders FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_invoices FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_stock_moves FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_warehouses_warehouse_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_products_product_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_lots_lot_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_sales_orders_order_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_purchase_orders_po_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_invoices_invoice_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_stock_moves_move_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT ON TABLE public.erp_warehouses TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_products TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_lots TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_sales_orders TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_purchase_orders TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_invoices TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_stock_moves TO setjoin_app;
    GRANT SELECT, INSERT (tenant_id,company_id,code,name), UPDATE (is_active) ON TABLE public.erp_warehouses TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,sku,name,uom,cost_method,unit_cost_minor,track_lots), UPDATE (is_active) ON TABLE public.erp_products TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,product_id,lot_code,expires_on), UPDATE (is_blocked) ON TABLE public.erp_lots TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,order_number,party_id,currency_code,total_minor,margin_minor,created_by), UPDATE (state) ON TABLE public.erp_sales_orders TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,po_number,party_id,currency_code,total_minor,created_by), UPDATE (state,approved_by) ON TABLE public.erp_purchase_orders TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,invoice_number,invoice_kind,party_id,po_id,order_id,journal_entry_id,currency_code,total_minor,reversal_of_invoice_id) ON TABLE public.erp_invoices TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,product_id,warehouse_id,lot_id,move_kind,qty_milli,unit_cost_minor,po_id,order_id,reference_key,created_by) ON TABLE public.erp_stock_moves TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_warehouses_warehouse_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_products_product_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_lots_lot_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_sales_orders_order_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_purchase_orders_po_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_invoices_invoice_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_stock_moves_move_id_seq TO setjoin_worker;
    REVOKE ALL ON FUNCTION public.erp_trade_member(bigint,bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_warehouse_create(bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_product_create(bigint,bigint,text,text,text,text,bigint,boolean) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_lot_create(bigint,bigint,bigint,text,date) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_sales_order_create(bigint,bigint,text,bigint,text,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_sales_order_confirm(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_purchase_order_create(bigint,bigint,text,bigint,text,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_purchase_order_approve(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_stock_move_guard() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_stock_move_post(bigint,bigint,bigint,bigint,bigint,text,bigint,bigint,text,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_vendor_bill_three_way_match(bigint,bigint,bigint,text,bigint,text,bigint,bigint) FROM PUBLIC, setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_warehouse_create(bigint,bigint,text,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_product_create(bigint,bigint,text,text,text,text,bigint,boolean) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_lot_create(bigint,bigint,bigint,text,date) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_sales_order_create(bigint,bigint,text,bigint,text,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_sales_order_confirm(bigint,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_purchase_order_create(bigint,bigint,text,bigint,text,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_purchase_order_approve(bigint,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_stock_move_post(bigint,bigint,bigint,bigint,bigint,text,bigint,bigint,text,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_vendor_bill_three_way_match(bigint,bigint,bigint,text,bigint,text,bigint,bigint) TO setjoin_app;
  END IF;
  IF to_regclass('public.erp_bom_edges') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.erp_bom_edges FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_expense_claims FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_timesheets FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_jurisdiction_packs FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_bank_statements FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_subscriptions FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_cn_einvoices FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_cn_seal_logs FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_expense_claims_claim_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_timesheets_timesheet_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_bank_statements_statement_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_subscriptions_sub_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_cn_einvoices_einvoice_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_cn_seal_logs_seal_log_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT ON TABLE public.erp_bom_edges TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_expense_claims TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_timesheets TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_jurisdiction_packs TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_bank_statements TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_subscriptions TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_cn_einvoices TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_cn_seal_logs TO setjoin_app;
    GRANT SELECT, INSERT (tenant_id,company_id,parent_product_id,component_product_id,qty_milli) ON TABLE public.erp_bom_edges TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,employee_user_id,total_minor,currency_code,receipt_sha256,state), UPDATE (state,approved_by) ON TABLE public.erp_expense_claims TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,employee_user_id,work_date,minutes,billable,note_ref_id) ON TABLE public.erp_timesheets TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,pack_code,pack_version), UPDATE (pack_version,is_active,activated_at) ON TABLE public.erp_jurisdiction_packs TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,external_ref,statement_date,amount_minor,currency_code,format_kind,reconciled_invoice_id) ON TABLE public.erp_bank_statements TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,party_id,plan_code,amount_minor,currency_code,cadence,next_bill_date), UPDATE (state) ON TABLE public.erp_subscriptions TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,invoice_id,fapiao_code,fapiao_number,vat_rate_bp,is_red_letter,total_minor) ON TABLE public.erp_cn_einvoices TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,seal_kind,contract_digest_sha256,requested_by,approved_by) ON TABLE public.erp_cn_seal_logs TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_expense_claims_claim_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_timesheets_timesheet_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_bank_statements_statement_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_subscriptions_sub_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_cn_einvoices_einvoice_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_cn_seal_logs_seal_log_id_seq TO setjoin_worker;
    REVOKE ALL ON FUNCTION public.erp_ops_member(bigint,bigint,text[],bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_bom_edge_add(bigint,bigint,bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_expense_claim_submit(bigint,bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_expense_claim_approve(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_timesheet_log(bigint,bigint,bigint,date,int,boolean,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_jurisdiction_pack_activate(bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_subscription_transition(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_cn_einvoice_issue(bigint,bigint,bigint,text,text,int,boolean) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_cn_seal_guard() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_cn_seal_record(bigint,bigint,text,text,bigint) FROM PUBLIC, setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_bom_edge_add(bigint,bigint,bigint,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_expense_claim_submit(bigint,bigint,bigint,text,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_expense_claim_approve(bigint,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_timesheet_log(bigint,bigint,bigint,date,int,boolean,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_jurisdiction_pack_activate(bigint,bigint,text,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_subscription_transition(bigint,bigint,bigint,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_cn_einvoice_issue(bigint,bigint,bigint,text,text,int,boolean) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_cn_seal_record(bigint,bigint,text,text,bigint) TO setjoin_app;
  END IF;
  IF to_regclass('public.erp_migration_batches') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.erp_migration_batches FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_migration_mappings FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_consolidation_groups FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_intercompany_eliminations FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_fixed_assets FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_payroll_runs FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_helpdesk_tickets FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON TABLE public.erp_custom_fields FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_migration_batches_batch_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_migration_mappings_mapping_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_consolidation_groups_group_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_intercompany_eliminations_elimination_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_fixed_assets_asset_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_payroll_runs_run_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_helpdesk_tickets_ticket_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.erp_custom_fields_field_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT ON TABLE public.erp_migration_batches TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_migration_mappings TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_consolidation_groups TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_intercompany_eliminations TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_fixed_assets TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_payroll_runs TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_helpdesk_tickets TO setjoin_app;
    GRANT SELECT ON TABLE public.erp_custom_fields TO setjoin_app;
    GRANT SELECT, INSERT (tenant_id,company_id,source_ref,created_by), UPDATE (state) ON TABLE public.erp_migration_batches TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,batch_id,entity_kind,legacy_id,target_id) ON TABLE public.erp_migration_mappings TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,group_code,currency_code,owner_user_id) ON TABLE public.erp_consolidation_groups TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,group_id,counterparty_company_id,reference_key,debit_minor,credit_minor,created_by) ON TABLE public.erp_intercompany_eliminations TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,asset_code,acquisition_cost_minor,salvage_value_minor,useful_life_months,depreciation_method), UPDATE (months_depreciated,accumulated_depreciation_minor) ON TABLE public.erp_fixed_assets TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,period_start,period_end,gross_minor,social_minor,tax_minor,net_minor,prepared_by), UPDATE (state,approved_by) ON TABLE public.erp_payroll_runs TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,subject,priority,due_at,assignee_user_id), UPDATE (state) ON TABLE public.erp_helpdesk_tickets TO setjoin_worker;
    GRANT SELECT, INSERT (tenant_id,company_id,entity_kind,field_key,field_type) ON TABLE public.erp_custom_fields TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_migration_batches_batch_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_migration_mappings_mapping_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_consolidation_groups_group_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_intercompany_eliminations_elimination_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_fixed_assets_asset_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_payroll_runs_run_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_helpdesk_tickets_ticket_id_seq TO setjoin_worker;
    GRANT USAGE ON SEQUENCE public.erp_custom_fields_field_id_seq TO setjoin_worker;
    REVOKE ALL ON FUNCTION public.erp_phase2_member(bigint,bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_migration_batch_guard() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_migration_mapping_guard() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_migration_batch_create(bigint,bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_migration_mapping_add(bigint,bigint,bigint,text,text,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_migration_batch_transition(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_consolidation_group_create(bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_intercompany_elimination_guard() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_intercompany_elimination_post(bigint,bigint,bigint,bigint,text,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_group_consolidation_totals(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_fixed_asset_register(bigint,bigint,text,bigint,bigint,int,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_fixed_asset_depreciate(bigint,bigint,bigint,int) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_payroll_run_prepare(bigint,bigint,date,date,bigint,bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_payroll_run_approve(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_helpdesk_ticket_create(bigint,bigint,text,text,timestamptz,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_helpdesk_ticket_transition(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.erp_custom_field_define(bigint,bigint,text,text,text) FROM PUBLIC, setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_migration_batch_create(bigint,bigint,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_migration_mapping_add(bigint,bigint,bigint,text,text,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_migration_batch_transition(bigint,bigint,bigint,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_consolidation_group_create(bigint,bigint,text,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_intercompany_elimination_post(bigint,bigint,bigint,bigint,text,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_group_consolidation_totals(bigint,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_fixed_asset_register(bigint,bigint,text,bigint,bigint,int,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_fixed_asset_depreciate(bigint,bigint,bigint,int) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_payroll_run_prepare(bigint,bigint,date,date,bigint,bigint,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_payroll_run_approve(bigint,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_helpdesk_ticket_create(bigint,bigint,text,text,timestamptz,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_helpdesk_ticket_transition(bigint,bigint,bigint,text) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.erp_custom_field_define(bigint,bigint,text,text,text) TO setjoin_app;
  END IF;
  IF to_regclass('public.pst_import_batches') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.recoverable_item_versions, public.tenant_quota_defaults,
      public.mailbox_quota_overrides, public.message_tracking_events, public.pst_import_batches,
      public.pst_import_items FROM PUBLIC, setjoin_app, setjoin_worker;
    REVOKE ALL ON SEQUENCE public.recoverable_item_versions_version_id_seq FROM PUBLIC, setjoin_app;
    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.message_retention_tags, public.retention_policies FROM PUBLIC, setjoin_app;
    GRANT SELECT ON TABLE public.mailbox_quota_overrides, public.message_tracking_events,
      public.pst_import_batches, public.pst_import_items TO setjoin_app;
    GRANT SELECT, INSERT ON TABLE public.recoverable_item_versions, public.message_tracking_events,
      public.pst_import_batches, public.pst_import_items TO setjoin_worker;
    GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_quota_defaults, public.mailbox_quota_overrides TO setjoin_worker;
    REVOKE ALL ON FUNCTION public.ex13_bound_owner(bigint,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.recoverable_item_capture() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.message_tracking_append(bigint,uuid,text,integer,text,text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.mailbox_quota_apply(bigint,text,bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.ex13_quota_limits(public.mailboxes) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.mailbox_quota_status(bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.ex13_quota_charge() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.pst_import_begin(bigint,bytea,bytea[]) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.pst_import_checkpoint(bigint,uuid) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.pst_import_item(bigint,uuid,integer,bytea) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.ex13_hold_authority() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.ex13_evidence_owner() FROM PUBLIC, setjoin_app;
    GRANT EXECUTE ON FUNCTION public.mailbox_quota_apply(bigint,text,bigint,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.mailbox_quota_status(bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.pst_import_checkpoint(bigint,uuid) TO setjoin_app;
  END IF;
  IF to_regclass('public.accepted_domains') IS NOT NULL THEN
    REVOKE ALL ON TABLE
      public.accepted_domains, public.coexistence_connectors, public.address_book_lists,
      public.address_book_policies, public.address_book_policy_assignments, public.journaling_rules,
      public.journaling_envelopes, public.journaling_dead_letter FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT ON TABLE public.address_book_policy_assignments TO setjoin_app;
    GRANT SELECT, INSERT, UPDATE ON TABLE public.accepted_domains, public.address_book_policies,
      public.address_book_policy_assignments, public.journaling_rules TO setjoin_worker;
    GRANT SELECT, INSERT, UPDATE (enabled) ON TABLE public.coexistence_connectors,
      public.address_book_lists TO setjoin_worker;
    GRANT SELECT, INSERT ON TABLE public.journaling_envelopes, public.journaling_dead_letter TO setjoin_worker;
    REVOKE ALL ON FUNCTION public.ex13_policy_admin(text) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.ex13_policy_audit() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.accepted_domain_apply(text,bigint,text,bigint,boolean) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.accepted_domain_route(bigint,text,boolean) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.abp_owner_guard() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.abp_check_lists(public.address_book_policies) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.address_book_policy_apply(bigint,bigint,text,bigint,bigint,bigint,bigint[],boolean) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.address_book_policy_assign(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.address_book_policy_resolve(bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.journaling_targets(bigint,bigint,bigint,text[]) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.journaling_rule_apply(bigint,bigint,text,bigint,bigint,bigint,text,boolean) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.journaling_retry(bigint,uuid,integer,text,bigint,bytea) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.journaling_failure(bigint,bigint,bigint,uuid,bigint,bigint,text,text,text,text[],bytea,boolean,text) FROM PUBLIC, setjoin_app;
    GRANT EXECUTE ON FUNCTION public.accepted_domain_apply(text,bigint,text,bigint,boolean) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.address_book_policy_apply(bigint,bigint,text,bigint,bigint,bigint,bigint[],boolean) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.address_book_policy_assign(bigint,bigint,bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.address_book_policy_resolve(bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.journaling_rule_apply(bigint,bigint,text,bigint,bigint,bigint,text,boolean) TO setjoin_app;
  END IF;
  IF to_regclass('public.address_book_list_members') IS NOT NULL THEN
    IF (SELECT count(*) FROM pg_catalog.pg_proc p
         WHERE p.oid = ANY(ARRAY[
           'public.ablm_member_guard()'::regprocedure,
           'public.address_book_list_member_apply(bigint,bigint,boolean)'::regprocedure,
           'public.nspi_viewer_policy_resolve(bigint)'::regprocedure,
           'public.nspi_gal_resolve_names(bigint,text[])'::regprocedure
         ])
           AND p.proowner = 'setjoin_worker'::regrole) <> 4 THEN
      RAISE EXCEPTION 'V038 NSPI GAL functions must be owned by setjoin_worker';
    END IF;
    REVOKE ALL ON TABLE public.address_book_list_members FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT, DELETE ON TABLE public.address_book_list_members TO setjoin_worker;
    REVOKE ALL ON FUNCTION public.ablm_member_guard() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.address_book_list_member_apply(bigint,bigint,boolean) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.nspi_viewer_policy_resolve(bigint) FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.nspi_gal_resolve_names(bigint,text[]) FROM PUBLIC, setjoin_app;
    GRANT EXECUTE ON FUNCTION public.address_book_list_member_apply(bigint,bigint,boolean) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.nspi_viewer_policy_resolve(bigint) TO setjoin_app;
    GRANT EXECUTE ON FUNCTION public.nspi_gal_resolve_names(bigint,text[]) TO setjoin_app;
  END IF;
  IF to_regclass('public.rule_applications') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.rule_applications FROM PUBLIC, setjoin_app;
    REVOKE ALL ON SEQUENCE public.rule_applications_id_seq FROM PUBLIC, setjoin_app;
    GRANT SELECT ON TABLE public.rule_applications TO setjoin_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.rule_applications TO setjoin_worker;
  END IF;
  IF to_regclass('public.rules_retro_sweeps') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.rules_retro_sweeps FROM PUBLIC, setjoin_app;
    GRANT SELECT ON TABLE public.rules_retro_sweeps TO setjoin_app;
    GRANT ALL ON TABLE public.rules_retro_sweeps TO setjoin_worker, setjoin_owner;
  END IF;

  -- Governance readiness is a bounded worker observation, independent of core health.
  IF to_regclass('public.feature_toggles') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.feature_toggles FROM PUBLIC, setjoin_app;
    GRANT SELECT ON TABLE public.feature_toggles TO setjoin_app;
  END IF;
  IF to_regclass('public.switch_sidecar_observations') IS NOT NULL THEN
    REVOKE ALL ON TABLE public.switch_sidecar_observations FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT, UPDATE ON TABLE public.switch_sidecar_observations TO setjoin_worker;
  END IF;

  -- V012 (#999): Notes runtime tables. App DML stays limited to the three
  -- user-data tables + operation receipts; the append-only audit log and its
  -- identity sequence are worker-only under FORCE RLS (zero policies).
  IF to_regclass('public.notes_notebooks') IS NOT NULL
     AND to_regclass('public.notes_sections') IS NOT NULL
     AND to_regclass('public.notes_pages') IS NOT NULL THEN
    ALTER TABLE public.notes_notebooks OWNER TO setjoin_owner;
    ALTER TABLE public.notes_sections OWNER TO setjoin_owner;
    ALTER TABLE public.notes_pages OWNER TO setjoin_owner;
    REVOKE ALL ON TABLE public.notes_notebooks, public.notes_sections, public.notes_pages
      FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT, UPDATE, DELETE
      ON TABLE public.notes_notebooks, public.notes_sections, public.notes_pages
      TO setjoin_app, setjoin_worker;
  END IF;
  IF to_regclass('public.notes_page_email_refs') IS NOT NULL THEN
    ALTER TABLE public.notes_page_email_refs OWNER TO setjoin_owner;
    REVOKE ALL ON TABLE public.notes_page_email_refs FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT, DELETE ON TABLE public.notes_page_email_refs TO setjoin_app, setjoin_worker;
  END IF;
  IF to_regprocedure('public.notes_import_origin(bigint,uuid)') IS NOT NULL THEN
    REVOKE ALL ON FUNCTION public.notes_import_origin(bigint,uuid) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION public.notes_import_origin(bigint,uuid) TO setjoin_app, setjoin_worker;
  END IF;
  IF to_regclass('public.notes_import_batches') IS NOT NULL THEN
    ALTER TABLE public.notes_import_batches OWNER TO setjoin_owner;
    ALTER TABLE public.notes_page_import_sources OWNER TO setjoin_owner;
    ALTER TABLE public.notes_import_items OWNER TO setjoin_owner;
    REVOKE ALL ON TABLE public.notes_import_batches FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT, UPDATE ON TABLE public.notes_import_batches TO setjoin_app;
    GRANT SELECT, DELETE ON TABLE public.notes_import_batches TO setjoin_worker;
    REVOKE ALL ON TABLE public.notes_page_import_sources FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT, UPDATE ON TABLE public.notes_page_import_sources TO setjoin_app;
    GRANT SELECT, DELETE ON TABLE public.notes_page_import_sources TO setjoin_worker;
    REVOKE ALL ON TABLE public.notes_import_items FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT, UPDATE ON TABLE public.notes_import_items TO setjoin_app;
    GRANT SELECT, DELETE ON TABLE public.notes_import_items TO setjoin_worker;
  END IF;
  IF to_regclass('public.notes_operation_receipts') IS NOT NULL THEN
    ALTER TABLE public.notes_operation_receipts OWNER TO setjoin_owner;
    REVOKE ALL ON TABLE public.notes_operation_receipts FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT ON TABLE public.notes_operation_receipts TO setjoin_app;
    GRANT SELECT, INSERT, DELETE ON TABLE public.notes_operation_receipts TO setjoin_worker;
  END IF;
  IF to_regclass('public.notes_notebook_members') IS NOT NULL THEN
    ALTER TABLE public.notes_notebook_members OWNER TO setjoin_owner;
    ALTER TABLE public.notes_page_attachments OWNER TO setjoin_owner;
    REVOKE ALL ON TABLE public.notes_notebook_members, public.notes_page_attachments FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.notes_notebook_members, public.notes_page_attachments TO setjoin_worker;
    GRANT SELECT (scope_id, notebook_id, member_user_id, role, can_download_attachments, acl_version, created_at, updated_at)
        ON TABLE public.notes_notebook_members TO setjoin_app;
    GRANT SELECT (id, page_id, notebook_id, filename, content_type, size_bytes, created_at)
        ON TABLE public.notes_page_attachments TO setjoin_app;
    REVOKE ALL ON SEQUENCE public.notes_notebook_members_scope_id_seq FROM PUBLIC, setjoin_app;
    GRANT USAGE, SELECT ON SEQUENCE public.notes_notebook_members_scope_id_seq TO setjoin_worker;
  END IF;
  IF to_regclass('public.notes_audit_log') IS NOT NULL THEN
    ALTER TABLE public.notes_audit_log OWNER TO setjoin_owner;
    REVOKE ALL ON TABLE public.notes_audit_log FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT ON TABLE public.notes_audit_log TO setjoin_worker;
    IF to_regclass('public.notes_audit_log_id_seq') IS NOT NULL THEN
      REVOKE ALL ON SEQUENCE public.notes_audit_log_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
      GRANT USAGE, SELECT ON SEQUENCE public.notes_audit_log_id_seq TO setjoin_worker;
    END IF;
  END IF;
END $$;

-- V012 (#999): preserve worker ownership of the Notes SECURITY DEFINER scope
-- helpers + audit append helper after the broad function grant above.
DO $notes_ownership$
DECLARE
  v_had_create boolean := false;
  v_sig        text;
BEGIN
  IF to_regprocedure('public.notes_account_active(bigint)') IS NOT NULL THEN
    SELECT has_schema_privilege('setjoin_worker', 'public', 'CREATE') INTO v_had_create;
    IF NOT v_had_create THEN
      GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    FOREACH v_sig IN ARRAY ARRAY[
      'public.notes_account_active(bigint)',
      'public.notes_notebook_role(bigint,uuid)',
      'public.notes_audit_write(bigint,uuid,text,text,uuid,text,uuid,text,inet)',
      'public.notes_mail_ref_can_read(bigint,bigint,bigint,timestamptz)',
      'public.notes_mail_ref_resolve_one(uuid,bigint,bigint,bigint,timestamptz)'
    ] LOOP
      IF to_regprocedure(v_sig) IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker', v_sig);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', v_sig);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app, setjoin_worker', v_sig);
      END IF;
    END LOOP;
    IF to_regclass('public.notes_notebook_members') IS NOT NULL THEN
      FOREACH v_sig IN ARRAY ARRAY[
        'public.notes_attachment_access(bigint,uuid)',
        'public.notes_author_projection(bigint,uuid,bigint)',
        'public.notes_permissions(bigint,uuid)',
        'public.notes_receipt_visible(bigint,uuid,uuid)',
        'public.notes_authorized_replay(bigint,uuid,text,text,jsonb)',
        'public.notes_shared_notebook_create(bigint,text,uuid,text,text,inet)',
        'public.notes_members_list(bigint,uuid)',
        'public.notes_member_set(bigint,uuid,bigint,text,boolean,bigint,uuid,text,text,inet)',
        'public.notes_member_revoke(bigint,uuid,bigint,bigint,uuid,text,text,inet)',
        'public.notes_attachments_list(bigint,uuid)',
        'public.notes_attachment_resolve(bigint,uuid,uuid,text)',
        'public.notes_attachment_download(bigint,uuid,uuid,text)',
        'public.notes_page_create_attached(bigint,uuid,jsonb,jsonb,uuid,text,text,inet)',
        'public.notes_attachment_add(bigint,uuid,bigint,jsonb,uuid,text,text,inet)',
        'public.notes_attachment_remove(bigint,uuid,uuid,bigint,uuid,text,text,inet)',
        'public.notes_page_share_copy(bigint,uuid,uuid,bigint,bigint,boolean,uuid[],uuid,text,text,inet)',
        'public.notes_page_save(bigint,uuid,bigint,text,jsonb,text[],text,uuid,text,text,inet)'
      ] LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker', v_sig);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', v_sig);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app, setjoin_worker', v_sig);
      END LOOP;
      FOREACH v_sig IN ARRAY ARRAY[
        'public.notes_account_active_internal(bigint)',
        'public.notes_receipt_replay(bigint,uuid,text,text)',
        'public.notes_notify_edit(bigint,bigint,text)',
        'public.notes_emit_scope_revoked(public.notes_notebook_members,bigint,text)',
        'public.notes_membership_revoked()',
        'public.notes_sync_snapshot(bigint)',
        'public.notes_lock_blobs(bigint,jsonb,boolean)',
        'public.notes_publish(bigint,text,uuid,uuid,jsonb,jsonb,uuid[],bigint,bigint,uuid,text,text,inet)'
      ] LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker', v_sig);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, setjoin_app', v_sig);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_worker', v_sig);
      END LOOP;
    END IF;
    IF NOT v_had_create THEN
      REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
  END IF;
END;
$notes_ownership$;

-- V017 owner scheduling relies on the worker-owned SECURITY DEFINER entry.
DO $schedule_ownership$
DECLARE
  v_had_create boolean := has_schema_privilege('setjoin_worker', 'public', 'CREATE');
BEGIN
  IF to_regprocedure('public.message_schedule(bigint,bigint,timestamptz,integer,jsonb)') IS NOT NULL THEN
    IF NOT v_had_create THEN
      GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    ALTER FUNCTION public.message_schedule(bigint,bigint,timestamptz,integer,jsonb) OWNER TO setjoin_worker;
    IF NOT v_had_create THEN
      REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
  END IF;
END;
$schedule_ownership$;

-- Mark-and-Sweep S3 Blob GC companion tables (V292, #550): FORCE RLS with zero policies
-- and worker-only table/sequence ACLs. The blanket GRANT above re-widens them whenever
-- this script runs after V292, so the worker-only posture is restated here (idempotent).
DO $$
DECLARE
  t text;
  s text;
BEGIN
  FOREACH t IN ARRAY ARRAY['blob_gc_state','blob_gc_shadow_runs','blob_gc_shadow_discrepancies','blob_gc_config'] LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('ALTER TABLE public.%I OWNER TO setjoin_owner', t);
      EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC, setjoin_app, setjoin_worker', t);
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO setjoin_worker', t);
    END IF;
  END LOOP;
  FOREACH s IN ARRAY ARRAY['blob_gc_shadow_runs_id_seq','blob_gc_shadow_discrepancies_id_seq'] LOOP
    IF to_regclass('public.' || s) IS NOT NULL THEN
      EXECUTE format('REVOKE ALL ON SEQUENCE public.%I FROM PUBLIC, setjoin_app, setjoin_worker', s);
      EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE public.%I TO setjoin_worker', s);
    END IF;
  END LOOP;
  -- Re-assert narrow SECURITY DEFINER ownership + ACLs on Mark-and-Sweep GC seams
  -- so provisioning is order-independent regardless of migration/reprovision order.
  DECLARE
    v_had_create boolean := false;
    v_sig        text;
  BEGIN
    SELECT has_schema_privilege('setjoin_worker', 'public', 'CREATE') INTO v_had_create;
    IF NOT v_had_create THEN
      GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    FOREACH v_sig IN ARRAY ARRAY[
      'public.blob_gc_reactivate(text)',
      'public.blob_gc_reactivate_v2(text,text)',
      'public.blob_promote_recover_enqueue(text,text,double precision)',
      'public.blob_promote_recover_complete(bigint,text,text)'
    ] LOOP
      IF to_regprocedure(v_sig) IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker', v_sig);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', v_sig);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app, setjoin_worker, setjoin_owner', v_sig);
      END IF;
    END LOOP;
    IF to_regprocedure('public.blob_live_catalog()') IS NOT NULL THEN
      ALTER FUNCTION public.blob_live_catalog() OWNER TO setjoin_worker;
      REVOKE ALL ON FUNCTION public.blob_live_catalog() FROM PUBLIC, setjoin_app;
      GRANT EXECUTE ON FUNCTION public.blob_live_catalog() TO setjoin_worker, setjoin_owner;
    END IF;
    IF NOT v_had_create THEN
      REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
  END;
END $$;

-- public.chat_changes (V295, #553): append-only per-channel monotonic journal.
-- setjoin_app may SELECT/INSERT (scoped by FORCE RLS chat_member_role policies),
-- never UPDATE/DELETE; worker-only pruning runs on setjoin_worker (BYPASSRLS).
DO $$ BEGIN
  IF to_regclass('public.chat_changes') IS NOT NULL THEN
    ALTER TABLE public.chat_changes OWNER TO setjoin_owner;
    REVOKE ALL ON public.chat_changes FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, INSERT ON public.chat_changes TO setjoin_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON public.chat_changes TO setjoin_worker;
  END IF;
END $$;

-- V297/V298/V299 (#556/#557/#558): two-tier search freshness staging, extraction cache,
-- monotonic outbox, and HA leader lease tables are worker-only (ENABLE + FORCE RLS, zero
-- policies, owned by setjoin_owner). Restated here so the blanket GRANT ON ALL TABLES above
-- does not re-widen setjoin_app.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'search_dirty_keys',
    'search_index_watermarks',
    'search_extracted_text',
    'search_index_outbox',
    'search_leader_leases'
  ] LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('ALTER TABLE public.%I OWNER TO setjoin_owner', t);
      EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC, setjoin_app, setjoin_worker', t);
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO setjoin_worker', t);
    END IF;
  END LOOP;
  IF to_regclass('public.search_index_outbox_seq_seq') IS NOT NULL THEN
    ALTER SEQUENCE public.search_index_outbox_seq_seq OWNER TO setjoin_owner;
    REVOKE ALL ON SEQUENCE public.search_index_outbox_seq_seq FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT USAGE, SELECT ON SEQUENCE public.search_index_outbox_seq_seq TO setjoin_worker;
  END IF;
  IF to_regprocedure('public.search_index_outbox_trg_fn()') IS NOT NULL
     OR to_regprocedure('public.search_purge_evict_trg_fn()') IS NOT NULL THEN
    DECLARE
      v_had_create boolean := false;
    BEGIN
      SELECT has_schema_privilege('setjoin_worker', 'public', 'CREATE') INTO v_had_create;
      IF NOT v_had_create THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
      END IF;
      IF to_regprocedure('public.search_index_outbox_trg_fn()') IS NOT NULL THEN
        ALTER FUNCTION public.search_index_outbox_trg_fn() OWNER TO setjoin_worker;
        REVOKE ALL ON FUNCTION public.search_index_outbox_trg_fn() FROM PUBLIC, setjoin_app;
        GRANT EXECUTE ON FUNCTION public.search_index_outbox_trg_fn() TO setjoin_worker;
      END IF;
      IF to_regprocedure('public.search_purge_evict_trg_fn()') IS NOT NULL THEN
        ALTER FUNCTION public.search_purge_evict_trg_fn() OWNER TO setjoin_worker;
        REVOKE ALL ON FUNCTION public.search_purge_evict_trg_fn() FROM PUBLIC, setjoin_app;
        GRANT EXECUTE ON FUNCTION public.search_purge_evict_trg_fn() TO setjoin_worker;
      END IF;
      IF NOT v_had_create THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
      END IF;
    END;
  END IF;
  DECLARE
    v_fn text;
  BEGIN
    FOREACH v_fn IN ARRAY ARRAY[
      'public.search_chat_revision_doc_id(bigint)',
      'public.search_leader_try_acquire(text,text,integer)',
      'public.search_leader_heartbeat(text,bigint,bigint,bigint,integer)',
      'public.search_leader_release(text,bigint)',
      'public.search_leader_current()',
      'public.search_fenced_settle_batch(text,bigint,bigint[],text,bigint,bigint,bigint,text)',
      'public.search_purge_enqueue(text,bigint,bigint,timestamptz,bigint)',
      'public.search_ediscovery_complete_atomic(bigint,bigint,bigint[],bigint,jsonb)',
      'public.search_ediscovery_complete_kql_atomic(bigint,bigint,text,text[],jsonb)'
    ] LOOP
      IF to_regprocedure(v_fn) IS NOT NULL THEN
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, setjoin_app', v_fn);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_worker', v_fn);
      END IF;
    END LOOP;
  END;
END $$;

-- V334. Repeat after both the fresh loader and package repair pass. Keep
-- policies command-only for the application and archived records read-only
-- for the worker. Do nothing on databases still running an earlier version.
DO $governance$
BEGIN
  IF to_regclass('public.retired_approval_records') IS NOT NULL THEN
    REVOKE ALL ON public.retired_approval_records FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT ON public.retired_approval_records TO setjoin_worker;
  END IF;
  IF to_regclass('public.approval_policy_generations') IS NOT NULL THEN
    REVOKE ALL ON public.approval_policy_generations FROM PUBLIC, setjoin_app, setjoin_worker;
    GRANT SELECT, UPDATE(generation) ON public.approval_policy_generations TO setjoin_worker;
    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.approval_policies FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.trg_approval_request_revision() FROM PUBLIC, setjoin_app;
    REVOKE ALL ON FUNCTION public.approval_expire_due() FROM PUBLIC, setjoin_app;
    GRANT EXECUTE ON FUNCTION public.approval_expire_due() TO setjoin_worker;
  END IF;
END;
$governance$;

-- V335 MAM invokers. Keep the same ownership on fresh loads and repairs.
DO $mam$
DECLARE v_fn text;
BEGIN
  IF to_regprocedure('public.rust_mam_device_reachable(bigint,bigint)') IS NOT NULL THEN
    FOREACH v_fn IN ARRAY ARRAY[
      'public.rust_mam_notify(bigint,bigint,text)',
      'public.rust_mam_device_reachable(bigint,bigint)',
      'public.rust_mam_global_policy_set(jsonb)',
      'public.rust_mam_group_policy_set(text,bigint,jsonb)',
      'public.rust_mam_group_policy_delete(text,bigint,text)',
      'public.rust_mam_device_policy_set(bigint,bigint,jsonb)',
      'public.rust_mam_device_policy_delete(bigint,text,bigint)',
      'public.rust_mam_device_event(bigint,bigint,boolean)'
    ] LOOP
      EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_owner', v_fn);
      EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', v_fn);
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app, setjoin_worker', v_fn);
    END LOOP;
  END IF;
END;
$mam$;

-- V035 follows the blanket grants in both the installer and embedded operator.
DO $v035_acl$
DECLARE
  v_fn record;
  v_table record;
BEGIN
  IF to_regclass('public.pst_import_deliveries') IS NULL
     AND to_regclass('public.pst_import_job_bindings') IS NULL
     AND to_regclass('public.ews_cutover_heads') IS NULL
     AND to_regclass('public.ews_target_write_journal') IS NULL THEN
    RETURN;
  END IF;
  -- V035 private evidence. The batch UNIQUE index also covers its composite FK.
  REVOKE ALL ON TABLE public.pst_import_deliveries, public.pst_import_job_bindings,
    public.ews_cutover_heads, public.ews_target_write_journal FROM PUBLIC, setjoin_app, setjoin_worker;
  GRANT SELECT, INSERT ON TABLE public.pst_import_deliveries TO setjoin_worker;
  GRANT SELECT, INSERT, UPDATE (checkpoint, checkpoint_sha256, settled, generation)
    ON TABLE public.pst_import_job_bindings TO setjoin_worker;
  GRANT SELECT, INSERT, UPDATE (fence_epoch, authority_epoch, version_sha256, signed_evidence,
    journal_sequence, journal_sha256, updated_at) ON TABLE public.ews_cutover_heads TO setjoin_worker;
  GRANT SELECT, INSERT ON TABLE public.ews_target_write_journal TO setjoin_worker;

  -- Ownership and application access are independent. The scoped ICS writer,
  -- checkpoint readers and invoker rule wrappers retain their caller grants.
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.guest_account_status(bigint)'::regprocedure, true, true, true, false),
    ('public.sync_tombstone_floor_at()'::regprocedure, true, true, true, false),
    ('public.calendar_free_busy(bigint,bigint[],timestamptz,timestamptz)'::regprocedure, true, true, true, false),
    ('public.calendar_check_conflict(bigint,bigint,timestamptz,timestamptz,bigint,bigint)'::regprocedure, true, true, true, false),
    ('public.calendar_book_resource(bigint,bigint,bigint,bigint,bigint)'::regprocedure, true, true, true, false),
    ('public.jmap_calendar_resource_list(bigint)'::regprocedure, true, true, true, false),
    ('public.calendar_process_itip_reply(text,text,text,text,integer,bigint,timestamptz)'::regprocedure, true, false, false, false),
    ('public.calendar_process_itip_cancel(text,bigint,text,text,integer)'::regprocedure, true, false, false, false),
    ('public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)'::regprocedure, true, true, true, false),
    ('public.eas_mailbox_owner_guard()'::regprocedure, false, true, true, false),
    ('public.ex13_lock_mailbox(bigint,bigint,boolean,boolean)'::regprocedure, false, true, false, false),
    ('public.ex13_ics_authority(bigint)'::regprocedure, true, true, true, false),
    ('public.ex13_lock_ics_mailbox(bigint,boolean)'::regprocedure, false, true, false, false),
    ('public.mapi_ics_scope_guard()'::regprocedure, false, true, false, false),
    ('public.mapi_ics_advance_v2(bigint,text,numeric,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea)'::regprocedure, true, true, true, true),
    ('public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea)'::regprocedure, true, true, true, true),
    ('public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea)'::regprocedure, true, true, true, true),
    ('public.eas_wipe_transition_guard()'::regprocedure, false, true, false, false),
    ('public.eas_partnership_apply(bigint,bigint,text,bigint,bigint)'::regprocedure, true, true, true, true),
    ('public.ex13_bound_owner(bigint,text)'::regprocedure, false, true, false, true),
    ('public.ex13_hold_authority()'::regprocedure, false, true, false, true),
    ('public.ex13_evidence_owner()'::regprocedure, false, true, false, true),
    ('public.recoverable_item_capture()'::regprocedure, false, true, true, true),
    ('public.message_tracking_append(bigint,uuid,text,integer,text,text)'::regprocedure, false, true, false, true),
    ('public.mailbox_quota_apply(bigint,text,bigint,bigint,bigint)'::regprocedure, true, true, true, true),
    ('public.ex13_quota_limits(public.mailboxes)'::regprocedure, false, true, false, true),
    ('public.mailbox_quota_status(bigint)'::regprocedure, true, true, true, true),
    ('public.ex13_quota_charge()'::regprocedure, false, true, true, true),
    ('public.pst_import_begin(bigint,bytea,bytea[])'::regprocedure, false, true, false, true),
    ('public.pst_import_checkpoint_v2(bigint,uuid)'::regprocedure, true, true, true, true),
    ('public.pst_import_checkpoint(bigint,uuid)'::regprocedure, true, true, true, true),
    ('public.pst_import_item(bigint,uuid,integer,bytea)'::regprocedure, false, true, false, true),
    ('public.calendar_lock_delegate_grants(bigint,bigint,text[])'::regprocedure, true, true, true, false),
    ('public.calendar_delegate_invitation(bigint,bigint,bigint,text,text,bigint,uuid[])'::regprocedure, true, true, true, false),
    ('public.calendar_delegate_invitation(bigint,bigint,bigint,text,text)'::regprocedure, true, true, false, false),
    ('public.jmap_calendar_event_set_create_with_replace(bigint,bigint,text,jsonb,jsonb)'::regprocedure, true, false, false, true),
    ('public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb)'::regprocedure, true, true, true, true),
    ('public.mail_delegation_policy_set(bigint,bigint,text,text)'::regprocedure, false, true, false, false),
    ('public.mail_deliver_attributed_v2(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text)'::regprocedure, false, true, false, false),
    ('public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text)'::regprocedure, false, true, false, false),
    ('public.mail_policy_write_guard()'::regprocedure, false, true, false, false),
    ('public.mail_submit_identity(bigint,bigint,text,text,boolean)'::regprocedure, false, true, false, false),
    ('public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz)'::regprocedure, false, true, true, false),
    ('public.migration_aux_object_begin(bigint,uuid,text,text,text,text,text,text)'::regprocedure, false, true, true, false),
    ('public.migration_orchestrate(bigint,text,jsonb)'::regprocedure, false, true, false, false),
    ('public.migration_recover_stuck()'::regprocedure, false, true, false, false),
    ('public.enforce_retention(integer)'::regprocedure, false, true, false, false),
    ('public.apply_rules_result(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean)'::regprocedure, true, false, false, false),
    ('public.rust_smtp_imip_request_gate(jsonb,text)'::regprocedure, false, true, false, false),
    ('public.rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz)'::regprocedure, false, true, false, false),
    ('public.rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer)'::regprocedure, false, true, false, false),
    ('public.rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz)'::regprocedure, false, true, false, false),
    ('public.rust_smtp_inbound_security_v2(jsonb,text,text,boolean,text)'::regprocedure, false, true, false, false),
    ('public.rust_smtp_inbound_security(jsonb,text,text,boolean,text)'::regprocedure, false, true, false, false),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)'::regprocedure, true, false, false, true),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)'::regprocedure, false, true, false, true),
    ('public.deliver_internal_v2(jsonb,text)'::regprocedure, false, true, false, false),
    ('public.deliver_json_internal_v2(jsonb,text)'::regprocedure, false, true, false, false),
    ('public.smtp_inbound_deliver_v2(jsonb,text,text)'::regprocedure, false, true, false, false),
    ('public.smtp_inbound_deliver(jsonb,text,text)'::regprocedure, false, true, false, false),
    ('public.ews_fence_bytes(jsonb,integer)'::regprocedure, false, true, false, false),
    ('public.ews_fence_progress_guard()'::regprocedure, false, true, false, false),
    ('public.ews_target_write_append(bigint,bigint,bigint,bigint,bytea,jsonb,jsonb)'::regprocedure, false, true, false, false),
    ('public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb)'::regprocedure, false, true, false, false)
  ) AS expected(fn, app_entry, worker_owned, is_definer, utc) LOOP
    IF v_fn.worker_owned AND EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc WHERE oid = v_fn.fn AND proowner <> 'setjoin_worker'::regrole
    ) THEN
      GRANT CREATE ON SCHEMA public TO setjoin_worker;
      EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker', v_fn.fn);
      REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
    EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, public, pg_temp', v_fn.fn);
    IF v_fn.utc THEN
      EXECUTE format('ALTER FUNCTION %s SET timezone = %L', v_fn.fn, 'UTC');
    END IF;
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, setjoin_app', v_fn.fn);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_worker', v_fn.fn);
    IF v_fn.app_entry THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app', v_fn.fn);
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p
      WHERE p.oid = v_fn.fn AND p.prosecdef = v_fn.is_definer
        AND (NOT v_fn.worker_owned OR p.proowner = 'setjoin_worker'::regrole)
        AND 'search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig)
        AND (NOT v_fn.utc OR EXISTS (SELECT FROM unnest(p.proconfig) cfg WHERE lower(cfg) = 'timezone=utc'))
        AND NOT pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE') = v_fn.app_entry
        AND pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')
    ) THEN
      RAISE EXCEPTION 'V035 unexpected function authority for %', v_fn.fn;
    END IF;
  END LOOP;

  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V035 unexpected runtime schema privilege';
  END IF;
  FOR v_table IN SELECT * FROM (VALUES
    ('public.pst_import_deliveries'::regclass, ARRAY[]::text[]),
    ('public.pst_import_job_bindings'::regclass, ARRAY['checkpoint','checkpoint_sha256','settled','generation']),
    ('public.ews_cutover_heads'::regclass, ARRAY['fence_epoch','authority_epoch','version_sha256',
      'signed_evidence','journal_sequence','journal_sha256','updated_at']),
    ('public.ews_target_write_journal'::regclass, ARRAY[]::text[])
  ) AS expected(rel, writable) LOOP
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_class c WHERE c.oid = v_table.rel AND c.relkind = 'r'
          AND c.relowner = 'setjoin_owner'::regrole AND c.relrowsecurity AND c.relforcerowsecurity
       )
       OR EXISTS (SELECT FROM pg_catalog.pg_policy WHERE polrelid = v_table.rel)
       OR pg_catalog.has_table_privilege('setjoin_app', v_table.rel,
            'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
       OR pg_catalog.has_any_column_privilege('setjoin_app', v_table.rel, 'SELECT,INSERT,UPDATE,REFERENCES')
       OR NOT pg_catalog.has_table_privilege('setjoin_worker', v_table.rel, 'SELECT')
       OR NOT pg_catalog.has_table_privilege('setjoin_worker', v_table.rel, 'INSERT')
       OR pg_catalog.has_table_privilege('setjoin_worker', v_table.rel,
            'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
       OR pg_catalog.has_any_column_privilege('setjoin_worker', v_table.rel, 'REFERENCES')
       OR EXISTS (
         SELECT FROM pg_catalog.pg_attribute a
         WHERE a.attrelid = v_table.rel AND a.attnum > 0 AND NOT a.attisdropped
           AND pg_catalog.has_column_privilege('setjoin_worker', v_table.rel, a.attnum, 'UPDATE')
               IS DISTINCT FROM (a.attname::text = ANY(v_table.writable))
       ) THEN
      RAISE EXCEPTION 'V035 unexpected policy or privileges on %', v_table.rel;
    END IF;
  END LOOP;
  -- End V035 private evidence.
END;
$v035_acl$;

-- V036 follows V035 in the database-local provisioning pass.
DO $v036_acl$
DECLARE
  v_fn record;
  v_bad text;
  v_missing_settings text;
BEGIN
  IF pg_catalog.to_regclass('public.schema_migrations') IS NULL THEN
    RETURN;
  END IF;
  IF NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 36) THEN
    RETURN;
  END IF;
  -- PostgreSQL checks a custom function SET clause separately from the
  -- transaction-local set_config calls used by the runtime.
  SELECT string_agg(setting, ', ' ORDER BY setting) INTO v_missing_settings
    FROM unnest(ARRAY['app.smtp_moderation_replay','app.smtp_submission_phase',
                      'app.smtp_vacation_creates']) AS required(setting)
   WHERE pg_catalog.has_parameter_privilege('setjoin_owner', setting, 'SET') IS NOT TRUE;
  IF v_missing_settings IS NOT NULL THEN
    RAISE EXCEPTION 'V036 requires cluster GRANT SET ON PARAMETER % TO setjoin_owner before schema apply or repair',
      v_missing_settings USING ERRCODE = '42501';
  END IF;
  -- V036 ERP allocation and migration. Keep the full FK index as well as
  -- the two independent uniqueness rules. Never rebuild indexes on a retry.
  IF NOT (
    (SELECT count(*)=7 AND bool_and(
             c.relkind='r' AND c.relpersistence='p' AND c.relowner='setjoin_owner'::regrole
             AND c.relrowsecurity AND c.relforcerowsecurity
             AND pg_catalog.has_table_privilege('setjoin_app',c.oid,'SELECT')
             AND NOT pg_catalog.has_table_privilege('setjoin_app',c.oid,'DELETE,TRUNCATE,TRIGGER,MAINTAIN')
             AND NOT pg_catalog.has_any_column_privilege('setjoin_app',c.oid,'INSERT,UPDATE,REFERENCES'))
       FROM pg_catalog.pg_class c
      WHERE c.oid IN (pg_catalog.to_regclass('public.erp_bank_statements'),
                      pg_catalog.to_regclass('public.erp_invoices'),
                      pg_catalog.to_regclass('public.erp_parties'),
                      pg_catalog.to_regclass('public.erp_migration_batches'),
                      pg_catalog.to_regclass('public.erp_migration_mappings'),
                      pg_catalog.to_regclass('public.erp_consolidation_groups'),
                      pg_catalog.to_regclass('public.erp_intercompany_eliminations')))
    AND NOT EXISTS (
      SELECT FROM (VALUES
        ('public.erp_statement_invoice_idx', false),
        ('public.erp_bank_statement_full_invoice_uidx', true)
      ) expected(name,full_match)
      LEFT JOIN pg_catalog.pg_index i ON i.indexrelid=pg_catalog.to_regclass(expected.name)
      WHERE i.indexrelid IS NULL OR i.indrelid<>pg_catalog.to_regclass('public.erp_bank_statements')
         OR NOT (i.indisready AND i.indisvalid AND i.indislive) OR i.indisprimary OR i.indisexclusion
         OR i.indisunique<>expected.full_match OR (expected.full_match AND NOT i.indimmediate)
         OR i.indnkeyatts<>3 OR i.indnatts<>3 OR i.indexprs IS NOT NULL
         OR pg_catalog.pg_get_indexdef(i.indexrelid,1,false)<>'tenant_id'
         OR pg_catalog.pg_get_indexdef(i.indexrelid,2,false)<>'company_id'
         OR pg_catalog.pg_get_indexdef(i.indexrelid,3,false)<>'reconciled_invoice_id'
         OR pg_catalog.pg_get_expr(i.indpred,i.indrelid) IS DISTINCT FROM
            CASE WHEN expected.full_match THEN '(reconciled_invoice_id IS NOT NULL)' END
    )
    AND EXISTS (
      SELECT FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_index i ON i.indexrelid=k.conindid
       WHERE k.conrelid=pg_catalog.to_regclass('public.erp_bank_statements')
         AND k.contype='u' AND k.convalidated AND NOT k.condeferrable
         AND i.indisunique AND i.indimmediate AND i.indisready AND i.indisvalid AND i.indislive
         AND i.indnkeyatts=3 AND i.indexprs IS NULL AND i.indpred IS NULL
         AND pg_catalog.pg_get_indexdef(i.indexrelid,1,false)='tenant_id'
         AND pg_catalog.pg_get_indexdef(i.indexrelid,2,false)='company_id'
         AND pg_catalog.pg_get_indexdef(i.indexrelid,3,false)='external_ref'
    )
    AND (SELECT count(*)=2 AND bool_and((
           t.tgenabled='O' AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0
           AND t.tgconstraint=0 AND (
             (t.tgname='erp_migration_batch_guard' AND t.tgtype=19
              AND t.tgrelid=pg_catalog.to_regclass('public.erp_migration_batches')
              AND t.tgfoid=pg_catalog.to_regprocedure('public.erp_migration_batch_guard()')
              AND t.tgattr::text=(SELECT a.attnum::text FROM pg_catalog.pg_attribute a
                                  WHERE a.attrelid=t.tgrelid AND a.attname='state' AND NOT a.attisdropped))
             OR (t.tgname='erp_migration_mapping_guard' AND t.tgtype=7 AND t.tgattr::text=''
                 AND t.tgrelid=pg_catalog.to_regclass('public.erp_migration_mappings')
                 AND t.tgfoid=pg_catalog.to_regprocedure('public.erp_migration_mapping_guard()'))
           )) IS TRUE)
      FROM pg_catalog.pg_trigger t
     WHERE t.tgfoid IN (pg_catalog.to_regprocedure('public.erp_migration_batch_guard()'),
                        pg_catalog.to_regprocedure('public.erp_migration_mapping_guard()')))
  ) THEN
    RAISE EXCEPTION 'V036 requires the ERP allocation indexes, isolation and migration guards';
  END IF;
  -- End V036 ERP allocation and migration.

  -- V036 Exchange receipt signatures.
  IF NOT (
    (SELECT count(*) = 2 AND bool_and(k.contype='c' AND k.convalidated AND NOT k.connoinherit
       AND pg_catalog.regexp_replace(pg_catalog.pg_get_constraintdef(k.oid),'[[:space:]]+',' ','g')
            IS NOT DISTINCT FROM wanted.definition)
       FROM (VALUES
         ('exchange_assessment_receipts_signature_algorithm_check',
          'CHECK (((signature_algorithm = ANY (ARRAY[''ed25519''::text, ''sm2''::text])) OR'
          || ' (((signature_algorithm = ''ml-dsa-65''::text) AND ((receipt -> ''algorithm''::text)'
          || ' = ''"ml-dsa-65"''::jsonb) AND ((receipt #> ''{claims,schemaVersion}''::text[])'
          || ' = ''"setjoin.exchange.receipt/v2"''::jsonb) AND ((receipt #> ''{claims,signing_algorithm}''::text[])'
          || ' = ''"ml-dsa-65"''::jsonb) AND (NOT (receipt ? ''signing_algorithm''::text))) IS TRUE)))'),
         ('exchange_assessment_receipts_signature_check',
          'CHECK ( CASE WHEN (signature_algorithm = ''ml-dsa-65''::text) THEN (octet_length(signature) = 3309)'
          || ' ELSE ((octet_length(signature) >= 64) AND (octet_length(signature) <= 512)) END)')
       ) AS wanted(name,definition)
       JOIN pg_catalog.pg_constraint k ON k.conrelid='public.exchange_assessment_receipts'::regclass
        AND k.conname=wanted.name)
  ) THEN
    RAISE EXCEPTION 'V036 requires both Exchange receipt signature constraints';
  END IF;
  -- End V036 Exchange receipt signatures.

  -- V036 enrollment and retention bodies. A grants retry cannot replace
  -- stale executable code. Compare prosrc across LF and CRLF reloads.
  IF NOT (
    (SELECT count(*) FROM pg_catalog.pg_proc
      WHERE pronamespace='public'::regnamespace AND proname='import_message') = 1
    AND NOT EXISTS (
      SELECT FROM (VALUES
        ('public.erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint)',
         '424e879850aba8895e6c944d56279022f8415e8aa8882845d000305aa949f69b', 1),
        ('public.erp_migration_batch_guard()',
         'ca05a59df63309de9400751afe7c5914f8e94ba559c5d5b7848df9e3db81c371', 0),
        ('public.erp_migration_mapping_guard()',
         'aa315e3ad6210eddb5fa6ab4da0cb82d475d33b593f7e46324beac0a6a54b454', 0),
        ('public.erp_intercompany_elimination_post(bigint,bigint,bigint,bigint,text,bigint,bigint)',
         'cfa24fdca669d080b982b32334c9e70614014efb7ca7cc414559744a58f98227', 0),
        ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)',
         'c17f9257c38f0e62b0d98e7d7ba911f50287ac688d943065ff52d2901f882c60', 0),
        ('public.drain_outbound_hot()',
         '883bb5abcecc89993837ae364331951a6f0cbfe718effee711442aadb49ede4f', 0),
        ('public.jmap_email_get(bigint,bigint[],text[])',
         '8e943184db22017b04df5892247d8d8098e9bd1758ce123003895857ecbed2e5', 1),
        ('public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)',
         '79b02ec577173858ab57f5aab3da1f6c37e121f71d2e22d47cc7852c829825df', 2),
        ('public.jmap_email_submission_get(bigint,bigint[])',
         '52a8cbb2f8af4623e53423b94e4545e658aebdbd1d70f31772e2fa1bed81d630', 1),
        ('public.jmap_email_submission_query(bigint,jsonb,integer,integer)',
         'd9008b0c497ba7f596f1dcf14cdf1be8a26b4fc6b75864f6c2516ca9305a8407', 3),
        ('public.mail_deliver_attributed_v3(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text,text)',
         '6b4f9e491b795215fb482f7247c9cf5a2ce113b6a36e39411ebf30c1856ddfe8', 0),
        ('public.mail_external_approval_decide(bigint,bigint,text,text,bigint)',
         '1db685b52553eee005274e36c6fc2b18a8a80a9fc18c725945bd8d6245e916c7', 0),
        ('public.mail_external_approval_decide(bigint,bigint,text,text)',
         '9c1c85d384e2b24d2a62d62dc56c574662264d3fc92cc1fdece55c42bef57fbc', 0),
        ('public.rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean)',
         'ef418ea713a47bac72bc03f8f9b9ca7f90298b0d7d641804ed17235831b33d81', 0),
        ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)',
         '5daf82cf61655bb2eee42cefe14128a29aa8cd2851da0dbd9fdf6666789b1e60', 5),
        ('public.smtp_submission_reserve(bigint,bigint,text,text,jsonb,text)',
         '7417d60e96781102ac53986fa46ef78baed9fd6dce6bc80e7c7bad92b20bd52e', 0),
        ('public.smtp_submission_plan(bigint,bigint,text,text,jsonb)',
         '3bee98a0d55020e66fccc2732d1b7421a9b2cc9fae07df5e8d8a931468bab3d6', 0),
        ('public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb)',
         '51acfe7a75df8ba846b0009d018115c7d54a28c9ef6d97d4687e70fcd431e8ff', 0),
        ('public.smtp_submit_resolved(bigint,bigint,text,text,text,jsonb,jsonb,text,text,text,text,text,bigint,boolean,jsonb,text,text,text,text)',
         'ed3874a3666b91d7f3c9c14487c30cef5bacc4c65c3964a86e224ea57ac5fbb0', 0),
        ('public.chat_channel_set_classification(bigint,bigint,text)',
         'ce05f5171b4a47dc92f70f64e50b8cd4c97711fb44416c90bba4541b330a1c8e', 0),
        ('public.ex13_lock_mailbox(bigint,bigint,boolean,boolean)',
         '2ad15c4965846c31be051bd2be03bb9d6227bf0c49b0e833e996c0358ee078a0', 1),
        ('public.eas_wipe_transition_guard()',
         '551464ef7385f38f04320e151da9ea9d1dd2bb8d935d22f4d2e25a0ddcf9634d', 0),
        ('public.eas_partnership_transition(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric)',
         '2dbee49186ecf459f743fb0f0931e71b58315f1c1b1555c5f1952c403e6aead5', 0),
        ('public.eas_partnership_apply(bigint,bigint,text,bigint,bigint)',
         '770d0e9c39ee3065d1efc89e65a1fc0b69cb53ada91198b13bae71307e371a3b', 1),
        ('public.eas_partnership_apply_bound(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric)',
         '5f2e98d9d968ab39e029674077f736c4cd3cb8d989aeb47c018839cdc0cacb11', 0),
        ('public.drive_file_lock(bigint,bigint,text,bigint,bigint,text,integer)',
         '5b3cd99443b24d3eeee153aacbaab9c14f50b742c6eed8c96d07a112ad77db09', 5),
        ('public.import_message(bigint,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz,bigint,text,bigint,bigint,timestamptz)',
         'c40c17774ef937eedf96c4ebfb77e48a10a5c318d1570c8335f8b4d3eeb7fe7a', 5),
        ('public.migration_apply_mail_object_v2(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz,timestamptz)',
         '5be6286141c57615e123f475bbf2b632cf2106b64793dd9c1fddfc44e131125e', 0),
        ('public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz)',
         '83ee56fd16fa7c02a579a53c628750e4c6620668b0b126d046c7c681f26dff9c', 0),
        ('public.drive_file_put_version(bigint,bigint,text,bigint,text,bigint,jsonb,text,text,bigint)',
         '10b74b96828ce3b2cb92a9ec3adfcbb7caf89640d4e418ccad4c7d433d68b0ef', 1),
        ('public.trg_drive_vc_refcount_inc_fn()',
         'd72a2aeedf9b87a978dc4c2b4c6a1adc9fae3a4a945469324fd0f192f1d4568b', 0),
        ('public.identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)',
         'c03fa35802192ee47b765dea47395f6c63bab95315c887cc6b40cfc716460ba7', 1),
        ('public.jmap_calendar_event_get(bigint,bigint[])',
         '435c3191b5f7e30155c0c4ae17007fbe4d3259f55228beff7ba8de54c723b395', 0),
        ('public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)',
         'a800f841174f9f2e49f71750c3d8369df77a31401af2408c45481a52a3cd76e0', 4),
        ('public.jmap_email_set_update(bigint,jsonb)',
         'ec30491d263dce4c3ed34b4907eb3d86d8a5d1b810b1330d9cd556fed4d705df', 0),
        ('public.jmap_mailbox_query(bigint,jsonb,jsonb,integer,integer)',
         'f9e5317565c5925343804134dee53d21c5269167d6e782d00f3a7beea5b44452', 4),
        ('public.jmap_mailbox_query_changes(bigint,jsonb,jsonb,text)',
         '198b7e13b5c8cfb86b4d4f3a91959505bd466be0e592735c21b6463db27b6bde', 3),
        ('public.imap_vanished_uids_since(bigint,bigint,bigint,boolean,bigint[])',
         '0afef42fe31640eaefb831303631a05d228b79a412c077200b931c9dcb74e052', 2),
        ('public.jmap_email_recover(bigint,bigint[])',
         '9490d36d415e0f5f783f62b191c31b3c498aa507195ed68c82802a068b848c05', 0),
        ('public.drive_worm_policy(text,text)',
         'c0c76734b5fb5fba75305be86f35b040d52cd4181e7382a7df5a6b2e95015043', 0)
      ) AS wanted(signature,source_sha256,defaults)
      LEFT JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(wanted.signature)
      WHERE p.oid IS NULL OR p.prokind<>'f' OR p.pronargdefaults<>wanted.defaults
         OR (p.proname IN ('drive_file_lock','import_message','migration_apply_mail_object_v2','migration_apply_mail_object',
                           'drain_outbound_hot','jmap_email_get','jmap_email_submission_set',
                           'jmap_email_submission_get','jmap_email_submission_query','mail_deliver_attributed_v3','mail_external_approval_decide',
                           'rule_apply_action','send','smtp_submission_reserve','smtp_submission_send','smtp_submit_resolved')
             AND (p.proisstrict OR p.provolatile<>'v'
                  OR p.proretset IS DISTINCT FROM (p.proname IN ('smtp_submission_send','smtp_submit_resolved'))
                  OR pg_catalog.pg_get_function_result(p.oid) IS DISTINCT FROM CASE
                    WHEN p.proname='drain_outbound_hot' THEN 'void'
                    WHEN p.proname='mail_external_approval_decide' THEN 'text'
                    WHEN p.proname='rule_apply_action' THEN 'boolean'
                    WHEN p.proname IN ('send','import_message') THEN 'bigint'
                    WHEN p.proname IN ('smtp_submission_send','smtp_submit_resolved')
                      THEN 'TABLE(message_id bigint, subject_user_id bigint, subject_mailbox_id bigint, publication_enrolled boolean)'
                    ELSE 'jsonb' END
                  OR pg_catalog.pg_get_expr(p.proargdefaults,0) IS DISTINCT FROM CASE
                    WHEN p.proname='drive_file_lock' THEN '''soft''::text, NULL::bigint, NULL::bigint, NULL::text, 480'
                    WHEN p.proname='import_message'
                      THEN 'NULL::bigint, NULL::text, NULL::bigint, NULL::bigint, NULL::timestamp with time zone'
                    WHEN p.proname='jmap_email_get' THEN 'NULL::text[]'
                    WHEN p.proname='jmap_email_submission_set' THEN 'NULL::jsonb, NULL::jsonb'
                    WHEN p.proname='jmap_email_submission_get' THEN 'NULL::bigint[]'
                    WHEN p.proname='jmap_email_submission_query' THEN 'NULL::jsonb, 0, 50'
                    WHEN p.proname='send' AND p.pronargs=20
                      THEN 'NULL::timestamp with time zone, false, false, NULL::bigint, NULL::timestamp with time zone'
                    ELSE NULL::text END))
         OR (p.proname IN ('identity_source_batch_begin','jmap_email_set_update',
                           'jmap_calendar_event_get','jmap_calendar_event_set_occurrence',
                           'jmap_mailbox_query','jmap_mailbox_query_changes')
             AND (p.proisstrict OR p.proretset OR p.prorettype<>'jsonb'::regtype
                  OR pg_catalog.pg_get_expr(p.proargdefaults,0) IS DISTINCT FROM CASE p.proname
                    WHEN 'identity_source_batch_begin' THEN 'NULL::uuid'
                    WHEN 'jmap_calendar_event_get' THEN NULL::text
                    WHEN 'jmap_calendar_event_set_occurrence' THEN '''{}''::jsonb, NULL::bigint, NULL::integer, false'
                    WHEN 'jmap_email_set_update' THEN NULL::text
                    WHEN 'jmap_mailbox_query' THEN 'NULL::jsonb, NULL::jsonb, 0, NULL::integer'
                    WHEN 'jmap_mailbox_query_changes' THEN 'NULL::jsonb, NULL::jsonb, ''0''::text'
                  END))
         OR pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
              pg_catalog.replace(p.prosrc,chr(13),''),'UTF8')),'hex') IS DISTINCT FROM wanted.source_sha256
    )
  ) THEN
    RAISE EXCEPTION 'V036 enrollment or retention definition drift';
  END IF;
  -- End V036 enrollment and retention bodies.

  -- V036 EAS enrollment contract. A grants retry never reconstructs a binding.
  IF NOT (
    EXISTS (
      SELECT FROM pg_catalog.pg_class c
       WHERE c.oid=pg_catalog.to_regclass('public.eas_device_partnerships')
         AND pg_catalog.has_table_privilege('setjoin_app',c.oid,'SELECT')
         AND NOT pg_catalog.has_table_privilege('setjoin_app',c.oid,
                'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
         AND NOT pg_catalog.has_any_column_privilege('setjoin_app',c.oid,'INSERT,UPDATE,REFERENCES')
         AND pg_catalog.has_table_privilege('setjoin_worker',c.oid,'SELECT')
         AND pg_catalog.has_table_privilege('setjoin_worker',c.oid,'INSERT')
         AND pg_catalog.has_table_privilege('setjoin_worker',c.oid,'UPDATE')
         AND pg_catalog.has_table_privilege('setjoin_worker',c.oid,'DELETE')
         AND NOT pg_catalog.has_table_privilege('setjoin_worker',c.oid,'TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
         AND NOT EXISTS (
           SELECT FROM (VALUES
             ('company_id','bigint'::regtype), ('wire_device_id','text'::regtype),
             ('enrollment_generation','numeric'::regtype), ('revocation_generation','numeric'::regtype),
             ('policy_version','numeric'::regtype), ('has_been_active','boolean'::regtype)
           ) AS wanted(name,kind)
           LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attname=wanted.name
           LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
           WHERE a.attnum IS NULL OR a.attisdropped OR a.attgenerated<>'' OR a.attidentity<>''
              OR a.atttypid<>wanted.kind OR a.atttypmod<>-1
              OR (wanted.name='wire_device_id' AND a.attcollation<>'pg_catalog."C"'::regcollation)
              OR a.attnotnull<>(wanted.name='has_been_active')
              OR pg_catalog.pg_get_expr(d.adbin,d.adrelid) IS DISTINCT FROM
                 CASE WHEN wanted.name='has_been_active' THEN 'false' END
         )
         AND NOT EXISTS (
             SELECT FROM (VALUES
               ('eas_device_partnerships_policy_status_check',
                'CHECK ((policy_status = ANY (ARRAY[''offered''::text, ''active''::text, ''revoked''::text,'
                || ' ''blocked''::text, ''unprovisioned''::text])))'),
               ('eas_enrollment_binding',
                'CHECK (((num_nonnulls(company_id, wire_device_id, enrollment_generation,'
                || ' revocation_generation, policy_version) = ANY (ARRAY[0, 5])) AND ((policy_status <> ALL'
                || ' (ARRAY[''blocked''::text, ''unprovisioned''::text])) OR (company_id IS NOT NULL))))'),
               ('eas_enrollment_limits',
                'CHECK (((company_id > 0) AND (wire_device_id ~ ''^[A-Za-z0-9]{1,32}$''::text) AND'
                || ' ((enrollment_generation >= (1)::numeric) AND (enrollment_generation <='
                || ' ''18446744073709551615''::numeric)) AND (enrollment_generation ='
                || ' trunc(enrollment_generation)) AND ((revocation_generation >= (1)::numeric) AND'
                || ' (revocation_generation <= ''18446744073709551615''::numeric)) AND (revocation_generation ='
                || ' trunc(revocation_generation)) AND ((policy_version >= (1)::numeric) AND (policy_version'
                || ' <= ''18446744073709551615''::numeric)) AND (policy_version = trunc(policy_version))))'),
               ('eas_activation_history',
                'CHECK ((((NOT has_been_active) OR (policy_key >= 2)) AND ((policy_status <>'
                || ' ''active''::text) OR has_been_active)))')
             ) AS wanted(name,definition)
             LEFT JOIN pg_catalog.pg_constraint k ON k.conrelid=c.oid AND k.conname=wanted.name
             WHERE k.oid IS NULL OR k.contype <> 'c' OR NOT k.convalidated OR k.connoinherit
                OR pg_catalog.pg_get_constraintdef(k.oid) IS DISTINCT FROM wanted.definition
           )
    )
  ) THEN
    RAISE EXCEPTION 'V036 requires exact EAS enrollment and activation constraints';
  END IF;
  -- End V036 EAS enrollment contract.

  -- V036 Drive trigger bindings. Check function OIDs separately from the
  -- deparsed event and predicate because the function prefix follows search_path.
  IF NOT (
    (SELECT count(*) = 4 AND bool_and(
             c.relkind = 'r' AND c.relrowsecurity AND c.relforcerowsecurity
             AND NOT pg_catalog.pg_has_role('setjoin_app', c.relowner, 'MEMBER'))
       FROM pg_catalog.pg_class c
      WHERE c.oid IN (pg_catalog.to_regclass('public.drive_chunks'),
                      pg_catalog.to_regclass('public.drive_file_versions'),
                      pg_catalog.to_regclass('public.drive_version_chunks'),
                      pg_catalog.to_regclass('public.drive_spaces')))
    AND (SELECT count(*) = 2 AND bool_and((
           t.tgenabled = 'O' AND NOT t.tgisinternal AND t.tgconstraint = 0 AND t.tgnargs = 0
           AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL AND (
             (t.tgrelid = pg_catalog.to_regclass('public.drive_version_chunks')
              AND t.tgfoid = pg_catalog.to_regprocedure('public.trg_drive_vc_refcount_inc_fn()')
              AND t.tgname = 'trg_drive_vc_refcount_inc' AND t.tgtype = 5
              AND t.tgattr::text = '' AND t.tgqual IS NULL)
             OR
             (t.tgrelid = pg_catalog.to_regclass('public.drive_spaces')
              AND t.tgfoid = pg_catalog.to_regprocedure('public.trg_drive_worm_policy_fn()')
              AND t.tgname = 'trg_drive_worm_policy' AND t.tgtype = 17 AND t.tgqual IS NOT NULL
              AND pg_catalog.split_part(pg_catalog.pg_get_triggerdef(t.oid), ' EXECUTE FUNCTION ', 1) =
                  'CREATE TRIGGER trg_drive_worm_policy AFTER UPDATE OF classification, retention_days, worm_mode'
                  || ' ON public.drive_spaces FOR EACH ROW WHEN (((new.classification = ''gxp''::text)'
                  || ' AND (((old.classification IS DISTINCT FROM new.classification)'
                  || ' OR (old.retention_days IS DISTINCT FROM new.retention_days))'
                  || ' OR (old.worm_mode IS DISTINCT FROM new.worm_mode))))')
           )) IS TRUE)
       FROM pg_catalog.pg_trigger t
      WHERE t.tgfoid IN (pg_catalog.to_regprocedure('public.trg_drive_vc_refcount_inc_fn()'),
                         pg_catalog.to_regprocedure('public.trg_drive_worm_policy_fn()')))
  ) THEN
    RAISE EXCEPTION 'V036 requires isolated Drive data and exact retention triggers';
  END IF;
  -- End V036 Drive trigger bindings.

  -- V036 outbound delivery checkpoints. The owner alone controls DDL.
  -- Clear column privileges too, so a partial grant cannot expose tokens.
  REVOKE ALL ON TABLE public.smtp_outbound_claims FROM PUBLIC, setjoin_app, setjoin_worker;
  REVOKE ALL (queue_id, mailbox_id, attempt, token, claimed_at, lease_until,
              in_flight, accepted, first_host)
    ON public.smtp_outbound_claims FROM PUBLIC, setjoin_app, setjoin_worker;
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.smtp_outbound_claims TO setjoin_worker;
  IF NOT (
    EXISTS (
      SELECT FROM pg_catalog.pg_class c
       WHERE c.oid = pg_catalog.to_regclass('public.smtp_outbound_claims')
         AND c.relkind = 'r' AND c.relpersistence = 'p' AND c.relowner = 'setjoin_owner'::regrole
         AND c.relrowsecurity AND c.relforcerowsecurity
         AND NOT EXISTS (SELECT FROM pg_catalog.pg_policy WHERE polrelid = c.oid)
         AND NOT EXISTS (
           SELECT FROM pg_catalog.aclexplode(c.relacl) g
            WHERE g.grantee <> c.relowner
              AND (g.grantee <> 'setjoin_worker'::regrole OR g.is_grantable
                   OR g.privilege_type NOT IN ('SELECT','INSERT','UPDATE','DELETE'))
         )
         AND NOT EXISTS (
           SELECT FROM pg_catalog.pg_attribute a CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) g
            WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND g.grantee <> c.relowner
         )
         AND NOT pg_catalog.has_table_privilege('setjoin_app', c.oid,
                 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
         AND NOT pg_catalog.has_any_column_privilege('setjoin_app', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
         AND pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'SELECT')
         AND pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'INSERT')
         AND pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'UPDATE')
         AND pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'DELETE')
         AND NOT pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
         AND NOT pg_catalog.has_any_column_privilege('setjoin_worker', c.oid, 'REFERENCES')
         AND EXISTS (
           SELECT FROM pg_catalog.pg_constraint fk
            WHERE fk.conrelid = c.oid AND fk.contype = 'f' AND fk.confdeltype = 'r' AND fk.convalidated
              AND fk.confrelid = pg_catalog.to_regclass('public.outbound_queue')
              AND fk.conkey = ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute
                                      WHERE attrelid = c.oid AND attname = 'queue_id' AND NOT attisdropped)]
              AND fk.confkey = ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute
                                       WHERE attrelid = fk.confrelid AND attname = 'id' AND NOT attisdropped)]
         )
    )
    AND EXISTS (
      SELECT FROM pg_catalog.pg_constraint
       WHERE conrelid = pg_catalog.to_regclass('public.outbound_queue_hot')
         AND conname = 'outbound_queue_hot_staging_check' AND contype = 'c' AND convalidated
    )
    AND (SELECT count(*) FROM pg_catalog.pg_trigger t
          WHERE t.tgrelid = pg_catalog.to_regclass('public.outbound_queue')
            AND t.tgfoid = pg_catalog.to_regprocedure('public.trg_outbound_queue_status_guard()')
            AND t.tgenabled = 'O' AND NOT t.tgisinternal AND t.tgconstraint = 0
            AND t.tgqual IS NULL AND t.tgattr::text = '' AND t.tgnargs = 0
            AND (t.tgname::text, t.tgtype::integer) IN (
              ('outbound_queue_insert_guard',7),
              ('outbound_queue_delete_guard',11),
              ('outbound_queue_status_guard',19)
            )) = 3
  ) THEN
    RAISE EXCEPTION 'V036 requires private durable claims and complete outbound guards';
  END IF;
  -- End V036 outbound delivery checkpoints.

  -- V036 function matrix. Preserve INVOKER owners and caller grants
  -- independently. In particular STORE must remain app-only, while COPY
  -- is a scoped worker-owned DEFINER. Never grant all worker helpers to app.
  FOR v_fn IN
    SELECT r.*, r.signature::regprocedure AS fn FROM pg_temp.v036_functions r
  LOOP
    IF v_fn.worker_owned AND EXISTS (
      SELECT FROM pg_catalog.pg_proc p WHERE p.oid = v_fn.fn AND p.proowner <> 'setjoin_worker'::regrole
    ) THEN
      GRANT CREATE ON SCHEMA public TO setjoin_worker;
      EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker', v_fn.fn);
      REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
    IF v_fn.signature='public.guest_active_preview(bigint,bigint,text)' THEN
      EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, public', v_fn.fn);
    ELSE
      EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, public, pg_temp', v_fn.fn);
    END IF;
    -- A function-local synchronous_commit would undo the worker's
    -- transaction-local durability request before the caller commits.
    IF EXISTS (
      SELECT FROM pg_catalog.pg_proc p CROSS JOIN LATERAL unnest(p.proconfig) cfg
       WHERE p.oid = v_fn.fn AND lower(cfg) LIKE 'synchronous_commit=%'
    ) THEN
      EXECUTE format('ALTER FUNCTION %s RESET synchronous_commit', v_fn.fn);
    END IF;
    IF v_fn.utc THEN
      EXECUTE format('ALTER FUNCTION %s SET timezone = %L', v_fn.fn, 'UTC');
    END IF;
    IF v_fn.local_setting = 'app.smtp_submission_phase=dispatch' THEN
      EXECUTE format('ALTER FUNCTION %s SET app.smtp_submission_phase = %L', v_fn.fn, 'dispatch');
    ELSIF v_fn.local_setting = 'app.smtp_moderation_replay=true' THEN
      EXECUTE format('ALTER FUNCTION %s SET app.smtp_moderation_replay = %L', v_fn.fn, 'true');
    ELSIF v_fn.local_setting = 'app.smtp_vacation_creates=[]' THEN
      EXECUTE format('ALTER FUNCTION %s SET app.smtp_vacation_creates = %L', v_fn.fn, '[]');
    END IF;
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, setjoin_app, setjoin_worker', v_fn.fn);
    IF v_fn.app_entry THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app', v_fn.fn);
    END IF;
    IF v_fn.worker_entry THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_worker', v_fn.fn);
    END IF;
    IF v_fn.worker_owned AND v_fn.is_definer THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_owner', v_fn.fn);
    ELSIF v_fn.worker_owned THEN
      EXECUTE format('REVOKE ALL ON FUNCTION %s FROM setjoin_owner', v_fn.fn);
    END IF;
  END LOOP;
  SELECT r.signature INTO v_bad FROM pg_temp.v036_functions r
  LEFT JOIN pg_catalog.pg_proc p ON p.oid = pg_catalog.to_regprocedure(r.signature)
  WHERE p.oid IS NULL OR p.prosecdef <> r.is_definer
     OR p.proowner IS DISTINCT FROM CASE WHEN r.worker_owned THEN 'setjoin_worker'::regrole::oid
          ELSE (SELECT relowner FROM pg_catalog.pg_class
                 WHERE oid = pg_catalog.to_regclass('public.schema_migrations')) END
     OR (CASE WHEN r.signature='public.guest_active_preview(bigint,bigint,text)'
              THEN 'search_path=pg_catalog, public' ELSE 'search_path=pg_catalog, public, pg_temp' END
         = ANY(p.proconfig)) IS NOT TRUE
     OR (r.utc AND NOT EXISTS (SELECT FROM unnest(p.proconfig) cfg WHERE lower(cfg) = 'timezone=utc'))
     OR (r.local_setting IS NOT NULL AND (r.local_setting = ANY(p.proconfig)) IS NOT TRUE)
     OR cardinality(p.proconfig) IS DISTINCT FROM 1 + r.utc::integer + (r.local_setting IS NOT NULL)::integer
     OR pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
     OR pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE') <> r.app_entry
     OR pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE') <> r.worker_entry
     -- Effective privileges alone cannot prove the explicit setjoin_owner
     -- grant on a worker definer because that role inherits setjoin_worker.
     OR (SELECT bool_and(g.grantor = p.proowner AND g.privilege_type = 'EXECUTE' AND NOT g.is_grantable)
                AND array_agg(g.grantee ORDER BY g.grantee) = ARRAY(
                  SELECT DISTINCT allowed.grantee FROM (VALUES
                    (p.proowner, true),
                    ('setjoin_app'::regrole::oid, r.app_entry),
                    ('setjoin_worker'::regrole::oid, r.worker_entry),
                    ('setjoin_owner'::regrole::oid, r.worker_owned AND r.is_definer)
                  ) AS allowed(grantee, admitted)
                  WHERE allowed.admitted ORDER BY allowed.grantee
                )
           FROM pg_catalog.aclexplode(p.proacl) g) IS NOT TRUE
  ORDER BY r.signature LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'V036 unexpected owner, settings or privileges for %', v_bad;
  END IF;
  DROP TABLE pg_temp.v036_functions;
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V036 unexpected runtime schema privilege';
  END IF;
  -- End V036 function matrix.

  -- V036 conditional access target.
  IF NOT (
    NOT EXISTS (
      SELECT FROM (VALUES
        ('public.conditional_access_policies', 'r', 'setjoin_worker'::regrole, ARRAY['DELETE','INSERT','SELECT','UPDATE']),
        ('public.ca_signin_log', 'r', 'setjoin_worker'::regrole, ARRAY['DELETE','INSERT','SELECT','UPDATE']),
        ('public.conditional_access_policies_id_seq', 'S', 'setjoin_worker'::regrole, ARRAY['SELECT','USAGE']),
        ('public.ca_signin_log_id_seq', 'S', 'setjoin_worker'::regrole, ARRAY['SELECT','USAGE']),
        ('public.ca_runtime_policies', 'v', 'setjoin_app'::regrole, ARRAY['SELECT'])
      ) AS expected(name, kind, grantee, privileges)
      LEFT JOIN pg_catalog.pg_class c ON c.oid = pg_catalog.to_regclass(expected.name)
      WHERE c.oid IS NULL OR c.relkind::text <> expected.kind OR c.relpersistence <> 'p'
         OR c.relowner IS DISTINCT FROM (SELECT relowner FROM pg_catalog.pg_class
                                          WHERE oid = pg_catalog.to_regclass('public.schema_migrations'))
         OR (SELECT bool_and(g.grantor = c.relowner AND g.grantee = expected.grantee AND NOT g.is_grantable)
                    AND array_agg(g.privilege_type ORDER BY g.privilege_type COLLATE "C") = expected.privileges
               FROM pg_catalog.aclexplode(c.relacl) g WHERE g.grantee <> c.relowner) IS NOT TRUE
         OR EXISTS (
              SELECT FROM pg_catalog.pg_attribute a CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) g
               WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND g.grantee <> c.relowner
            )
         OR CASE WHEN c.relkind = 'S' THEN
              pg_catalog.has_sequence_privilege('setjoin_app', c.oid, 'SELECT,USAGE,UPDATE')
              OR pg_catalog.has_sequence_privilege('setjoin_worker', c.oid, 'UPDATE')
            ELSE
              pg_catalog.has_table_privilege('setjoin_app', c.oid,
                'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
              OR pg_catalog.has_any_column_privilege('setjoin_app', c.oid, 'INSERT,UPDATE,REFERENCES')
              OR pg_catalog.has_any_column_privilege('setjoin_app', c.oid, 'SELECT') <> (c.relkind = 'v')
              OR pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
              OR (c.relkind = 'v' AND (
                pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'SELECT,INSERT,UPDATE,DELETE')
                OR pg_catalog.has_any_column_privilege('setjoin_worker', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')))
            END
    )
    AND EXISTS (
      SELECT FROM pg_catalog.pg_class c
       WHERE c.oid = pg_catalog.to_regclass('public.ca_signin_log')
         AND c.relrowsecurity AND c.relforcerowsecurity
         AND NOT EXISTS (SELECT FROM pg_catalog.pg_policy WHERE polrelid = c.oid)
         AND EXISTS (
           SELECT FROM pg_catalog.pg_trigger t
            WHERE t.tgrelid = c.oid AND t.tgname = 'ca_signin_log_append_only_trg'
              AND t.tgfoid = pg_catalog.to_regprocedure('public.ca_signin_log_append_only()')
              AND t.tgenabled = 'O' AND t.tgtype = 27 AND t.tgqual IS NULL
              AND t.tgattr::text = '' AND t.tgnargs = 0 AND NOT t.tgisinternal
         )
    )
    AND EXISTS (
      SELECT FROM pg_catalog.pg_class v
       WHERE v.oid = pg_catalog.to_regclass('public.ca_runtime_policies') AND v.relkind = 'v'
         AND v.reloptions = ARRAY['security_barrier=true']
         AND pg_catalog.pg_relation_is_updatable(v.oid, true) = 0
         AND pg_catalog.btrim(pg_catalog.regexp_replace(
               pg_catalog.replace(pg_catalog.replace(pg_catalog.pg_get_viewdef(v.oid, false),
                 'public.', ''), 'conditional_access_policies.', ''), '[[:space:]]+', ' ', 'g')) =
             'SELECT id, name, priority, state, scope_type, scope_target, exclude_users, exclude_groups,'
             || ' conditions, actions FROM conditional_access_policies WHERE ((deleted_at IS NULL) AND'
             || ' (state = ANY (ARRAY[''on''::text, ''report_only''::text]))) OFFSET 0;'
    )
  ) THEN
    RAISE EXCEPTION 'V036 requires private conditional access history and a read-only policy projection';
  END IF;
  -- End V036 conditional access target.
END;
$v036_acl$;

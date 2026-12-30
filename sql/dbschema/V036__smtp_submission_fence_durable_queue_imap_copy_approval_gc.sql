-- V036 installs durable submission, independent IMAP copies and approval MIME roots.
-- The migration runner owns the transaction and execution deadline.
DO $preflight$
DECLARE
  v_missing_settings text;
BEGIN
  IF current_user <> session_user OR (current_user <> 'setjoin_owner' AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V036 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V036 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35] THEN
    RAISE EXCEPTION 'V036 requires the V035 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_owner'
                 AND NOT (rolsuper OR rolbypassrls))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                    AND rolbypassrls AND NOT rolsuper)
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','USAGE')
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','SET')
     OR pg_catalog.pg_has_role('setjoin_worker','setjoin_owner','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_worker','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_owner','MEMBER')
     OR pg_catalog.has_database_privilege('setjoin_app',current_database(),'CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V036 requires isolated application and worker roles';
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
END;
$preflight$;

SELECT pg_catalog.set_config('search_path','public, pg_temp',true);

-- Lock and verify the historical shape before touching the activation bit.
LOCK TABLE public.eas_device_partnerships IN ACCESS EXCLUSIVE MODE;
DO $eas_source$
BEGIN
  IF NOT EXISTS (
    SELECT FROM pg_catalog.pg_constraint k
     WHERE k.conrelid='public.eas_device_partnerships'::regclass
       AND k.conname='eas_device_partnerships_policy_status_check'
       AND k.contype='c' AND k.convalidated AND NOT k.connoinherit
       AND pg_catalog.pg_get_constraintdef(k.oid) =
           'CHECK ((policy_status = ANY (ARRAY[''offered''::text, ''active''::text, ''revoked''::text])))'
  ) OR NOT EXISTS (
    SELECT FROM pg_catalog.pg_proc p
     WHERE p.oid=pg_catalog.to_regprocedure('public.eas_wipe_transition_guard()')
       AND p.proowner='setjoin_worker'::regrole AND NOT p.prosecdef
       AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
           pg_catalog.replace(p.prosrc,chr(13),''),'UTF8')),'hex') =
           'a2ae29d0436571e9e8fc1fee37052ee38225d939efe795843a4001a9cdf01874'
  ) THEN
    RAISE EXCEPTION 'V036 requires the V035 partnership status and wipe guard';
  END IF;
END;
$eas_source$;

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
  IF NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 35) THEN
    RETURN;
  END IF;
  SELECT relowner INTO STRICT v_owner FROM pg_catalog.pg_class
   WHERE oid = pg_catalog.to_regclass('public.schema_migrations');
  CREATE TEMP TABLE v036_functions ON COMMIT DROP AS
  SELECT * FROM (VALUES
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

  -- V023 created three invokers with PostgreSQL's default PUBLIC execution.
  -- Only a pristine installer can still have that first-load ACL. The
  -- application and worker grants are repaired separately after replacement.
  IF NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 36)
     AND current_user = session_user AND v_owner = current_user::regrole
     AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid = v_owner AND rolsuper) THEN
    v_bootstrap := NOT EXISTS (SELECT FROM public.users);
  END IF;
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
        OR (v_bootstrap AND p.proowner = v_owner AND g.grantee = 0
            AND r.signature IN ('public.drive_file_lock(bigint,bigint,text,bigint,bigint,text,integer)',
                                'public.meeting_join(bigint,bigint)',
                                'public.meeting_admit(bigint,bigint)'))
      )
   ORDER BY r.signature LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'V036 unexpected owner, settings or privileges for %', v_bad;
  END IF;
END;
$v036_inputs$;
-- End V036 role inputs.

-- The DDL owner is subject to FORCE RLS. Let the index build validate
-- all historical rows and serialize new allocations in this transaction.
-- A duplicate aborts the upgrade. Never choose a winner or edit a receipt.
CREATE UNIQUE INDEX erp_bank_statement_full_invoice_uidx
  ON public.erp_bank_statements (tenant_id, company_id, reconciled_invoice_id)
  WHERE reconciled_invoice_id IS NOT NULL;

-- Quiesce producers and drains before the maintenance window. A rewrite
-- needs WAL and temporary space for the old heap, indexes and this snapshot.
-- Keep the cold queue locked while checking the positional drain contract.
SET LOCAL synchronous_commit = on;
LOCK TABLE public.outbound_queue_hot IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.outbound_queue IN ACCESS EXCLUSIVE MODE;

DO $queue_shape$
DECLARE
  v_rel regclass;
  v_seq regclass := 'public.outbound_queue_id_seq'::regclass;
  v_shape text[] := ARRAY[
    'id:bigint','message_id:text','from_addr:text','rcpt_addrs:text[]','raw_ref:text',
    'dkim_signed:boolean','status:text','attempt_count:integer',
    'next_attempt_at:timestamp with time zone','last_error:text',
    'queued_at:timestamp with time zone','delivered_at:timestamp with time zone',
    'mailbox_id:bigint','dedup_key:text','forward_unwrap_links:boolean','message_pk:bigint'
  ];
BEGIN
  IF NOT EXISTS (
    SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_sequence s ON s.seqrelid = c.oid
     WHERE c.oid = v_seq AND c.relkind = 'S' AND c.relpersistence = 'p'
       AND c.relowner = current_user::regrole AND s.seqincrement = 1 AND NOT s.seqcycle
       AND s.seqtypid = 'bigint'::regtype AND s.seqcache = 1 AND s.seqmin = 1
       AND pg_catalog.pg_get_serial_sequence('public.outbound_queue','id')::regclass = v_seq
  ) THEN
    RAISE EXCEPTION 'V036 requires the persistent outbound queue sequence';
  END IF;
  FOREACH v_rel IN ARRAY ARRAY['public.outbound_queue_hot'::regclass,
                                'public.outbound_queue'::regclass] LOOP
    IF NOT EXISTS (
      SELECT FROM pg_catalog.pg_class c
       WHERE c.oid = v_rel AND c.relkind = 'r' AND c.relowner = current_user::regrole
         AND c.relnatts = 16 AND NOT c.relispartition AND NOT c.relrowsecurity
         AND (c.relpersistence = 'p' OR
              (v_rel = 'public.outbound_queue_hot'::regclass AND c.relpersistence = 'u'))
         AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits WHERE inhparent = c.oid)
    ) OR (SELECT array_agg(a.attname::text || ':' || pg_catalog.format_type(a.atttypid, a.atttypmod)
                            ORDER BY a.attnum)
            FROM pg_catalog.pg_attribute a
           WHERE a.attrelid = v_rel AND a.attnum > 0 AND NOT a.attisdropped)
         IS DISTINCT FROM v_shape
      OR NOT EXISTS (
        SELECT FROM pg_catalog.pg_attribute a
          JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
          JOIN pg_catalog.pg_constraint k ON k.conrelid = a.attrelid AND k.contype = 'p'
            AND k.conkey = ARRAY[a.attnum]
         WHERE a.attrelid = v_rel AND a.attname = 'id' AND NOT a.attisdropped
           AND pg_catalog.pg_get_expr(d.adbin, d.adrelid) = format('nextval(%L::regclass)',v_seq)
      ) THEN
      RAISE EXCEPTION 'V036 incompatible queue layout or ID default on %', v_rel;
    END IF;
  END LOOP;

  -- Only unclaimed, drainable states may be staged. Do not guess a safe
  -- disposition for pre-upgrade rows that could represent a live send.
  IF EXISTS (SELECT FROM public.outbound_queue_hot
              WHERE status IS NULL OR status NOT IN ('pending','deferred')) THEN
    RAISE EXCEPTION 'V036 requires drainable hot queue rows';
  END IF;

  -- The V035 drain ignored conflicts on id. Never permit an accepted
  -- envelope to disappear behind an existing cold row or deduplication key.
  IF EXISTS (SELECT FROM public.outbound_queue_hot h JOIN public.outbound_queue q USING (id))
     OR EXISTS (SELECT FROM public.outbound_queue_hot h JOIN public.outbound_queue q USING (dedup_key))
     OR EXISTS (SELECT FROM public.outbound_queue_hot h WHERE h.dedup_key IS NOT NULL
                 GROUP BY h.dedup_key HAVING count(*) > 1)
     OR EXISTS (SELECT FROM public.outbound_queue_id_seq s
                 WHERE greatest((SELECT max(id) FROM public.outbound_queue_hot),
                                (SELECT max(id) FROM public.outbound_queue))
                       >= s.last_value::numeric + s.is_called::int) THEN
    RAISE EXCEPTION 'V036 conflicting outbound queue IDs, sequence or deduplication evidence';
  END IF;
END;
$queue_shape$;

CREATE TEMP TABLE v036_hot_before ON COMMIT DROP AS
  TABLE public.outbound_queue_hot;

ALTER TABLE public.outbound_queue_hot SET LOGGED;
ALTER TABLE public.outbound_queue_hot ADD CONSTRAINT outbound_queue_hot_staging_check
  CHECK (status IS NOT NULL AND status IN ('pending','deferred'));

DO $queue_preserved$
BEGIN
  IF (SELECT count(*) FROM pg_catalog.pg_class
       WHERE relpersistence = 'p' AND (
           (relkind = 'r' AND oid IN ('public.outbound_queue'::regclass,'public.outbound_queue_hot'::regclass))
        OR (relkind = 'S' AND oid = 'public.outbound_queue_id_seq'::regclass)
       )) <> 3
     OR EXISTS (
       SELECT FROM pg_temp.v036_hot_before b FULL JOIN public.outbound_queue_hot h USING (id)
        WHERE ROW(b.*) IS DISTINCT FROM ROW(h.*)
     ) THEN
    RAISE EXCEPTION 'V036 persistent queue conversion failed to preserve accepted envelopes';
  END IF;
END;
$queue_preserved$;
DROP TABLE pg_temp.v036_hot_before;

-- The positional drain requires the same final column on both heaps.
-- Historical SMTP declarations are unknown. Never infer one from the object.
ALTER TABLE public.outbound_queue_hot ADD COLUMN requires_binarymime boolean NOT NULL DEFAULT false;
ALTER TABLE public.outbound_queue ADD COLUMN requires_binarymime boolean NOT NULL DEFAULT false;
DO $binary_history$
BEGIN
  IF EXISTS (SELECT FROM public.outbound_queue_hot WHERE requires_binarymime IS DISTINCT FROM false)
     OR EXISTS (SELECT FROM public.outbound_queue WHERE requires_binarymime IS DISTINCT FROM false) THEN
    RAISE EXCEPTION 'V036 changed a historical SMTP transfer declaration';
  END IF;
END;
$binary_history$;

-- Support exact approval reference probes, including long prefixed keys.
CREATE INDEX approval_requests_external_raw_ref_idx
  ON public.approval_requests USING hash ((payload->>'p_raw_ref'))
  WHERE consumer_type = 'mail.external_send' AND status IN ('pending','approved');

-- V036 outbound checkpoints, under the caller's owner transaction, synchronous_commit=on
-- and both ACCESS EXCLUSIVE queue locks. The hot heap is already LOGGED and
-- verified byte-for-byte. This block never drains or changes that heap.
-- Never drop a live checkpoint via the queue's DELETE or key update.
CREATE TABLE public.smtp_outbound_claims (
  queue_id bigint PRIMARY KEY REFERENCES public.outbound_queue(id) ON DELETE RESTRICT,
  mailbox_id bigint,
  attempt integer NOT NULL CHECK (attempt >= 0),
  token uuid NOT NULL DEFAULT gen_random_uuid(),
  claimed_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(claimed_at)),
  lease_until timestamptz NOT NULL CHECK (isfinite(lease_until)),
  in_flight integer,
  accepted boolean[] NOT NULL,
  first_host text,
  CHECK (cardinality(accepted) = 0 OR
         (array_ndims(accepted) = 1 AND array_lower(accepted,1) = 1)),
  CHECK (array_position(accepted, NULL) IS NULL),
  CHECK (in_flight IS NULL OR
         (in_flight BETWEEN 1 AND cardinality(accepted) AND NOT accepted[in_flight])),
  CHECK ((true = ANY(accepted)) = (coalesce(first_host,'') <> ''))
);
CREATE INDEX smtp_outbound_claims_expiry_idx ON public.smtp_outbound_claims(lease_until,queue_id);
ALTER TABLE public.smtp_outbound_claims OWNER TO setjoin_owner;
ALTER TABLE public.smtp_outbound_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.smtp_outbound_claims FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.smtp_outbound_claims FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.smtp_outbound_claims TO setjoin_worker;

ALTER TABLE public.outbound_queue
  DROP CONSTRAINT outbound_queue_status_check,
  ADD CONSTRAINT outbound_queue_status_check
    CHECK (status IN ('pending','sending','delivered','bounced','deferred','uncertain'));

-- V035 had no durable checkpoint between a possible remote acceptance and
-- local settlement. Preserve the complete original envelope, diagnostic,
-- delivery timestamp, attempt (even zero), identity and scheduling evidence.
-- Never convert delivered/bounced rows or synthesize traces, DSNs or receipts.
UPDATE public.outbound_queue q
   SET status = 'uncertain'
 WHERE q.status = 'sending'
    OR (q.status IN ('pending','deferred') AND (
          q.last_error IN ('reset by startup_recovery after crash','failed to mark delivered')
          OR q.last_error LIKE 'failed to mark delivered:%'));

-- A restored pre-V036 row may arrive after this maintenance window.
CREATE INDEX outbound_queue_legacy_unknown_idx ON public.outbound_queue(queued_at,id)
  WHERE status IN ('pending','deferred') AND (
        last_error IN ('reset by startup_recovery after crash','failed to mark delivered')
        OR last_error LIKE 'failed to mark delivered:%');

DO $legacy_hold$
BEGIN
  IF EXISTS (
    SELECT FROM public.outbound_queue q
     WHERE q.status = 'sending'
        OR (q.status IN ('pending','deferred') AND (
              q.last_error IN ('reset by startup_recovery after crash','failed to mark delivered')
              OR q.last_error LIKE 'failed to mark delivered:%'))
  ) THEN
    RAISE EXCEPTION 'V036 unresolved legacy SMTP delivery evidence';
  END IF;
END;
$legacy_hold$;

-- V036 EAS enrollment. V035 has no trustworthy wire ID or enrollment
-- generation. Leave all five fields NULL for every historical partnership.
ALTER TABLE public.eas_device_partnerships
  ADD COLUMN company_id bigint,
  ADD COLUMN wire_device_id text COLLATE "C",
  ADD COLUMN enrollment_generation numeric,
  ADD COLUMN revocation_generation numeric,
  ADD COLUMN policy_version numeric,
  ADD COLUMN has_been_active boolean NOT NULL DEFAULT false,
  DROP CONSTRAINT eas_device_partnerships_policy_status_check,
  ADD CONSTRAINT eas_device_partnerships_policy_status_check
    CHECK (policy_status IN ('offered','active','revoked','blocked','unprovisioned')),
  ADD CONSTRAINT eas_enrollment_binding CHECK (
    num_nonnulls(company_id,wire_device_id,enrollment_generation,revocation_generation,policy_version) IN (0,5)
    AND (policy_status NOT IN ('blocked','unprovisioned') OR company_id IS NOT NULL)),
  ADD CONSTRAINT eas_enrollment_limits CHECK (
    company_id > 0 AND wire_device_id ~ '^[A-Za-z0-9]{1,32}$'
    AND enrollment_generation BETWEEN 1 AND 18446744073709551615
    AND enrollment_generation = trunc(enrollment_generation)
    AND revocation_generation BETWEEN 1 AND 18446744073709551615
    AND revocation_generation = trunc(revocation_generation)
    AND policy_version BETWEEN 1 AND 18446744073709551615
    AND policy_version = trunc(policy_version)),
  ADD CONSTRAINT eas_activation_history CHECK (
    (NOT has_been_active OR policy_key >= 2)
    AND (policy_status <> 'active' OR has_been_active)) NOT VALID;
-- End V036 EAS enrollment.

-- V035 could accept a feed without applying its EXDATEs and moves. A 304
-- cannot repair that snapshot. Invalidate both validators and supersede
-- any old fetch claim, keeping URL, last fetch, failure history and status.
-- The direct migration connection alone assumes the BYPASSRLS worker
-- during this repair. Block concurrent reparenting in refresh lock order.
LOCK TABLE public.mailboxes, public.calendars, public.calendar_subscriptions,
  public.calendar_events IN SHARE ROW EXCLUSIVE MODE;
SET LOCAL ROLE setjoin_worker;
-- The old guard still protects wipe transitions. An activation-only change
-- returns through its unchanged-evidence path. Include detached owners and
-- revoked devices without making their current mailbox a new authority.
DO $eas_history$
DECLARE
  v_preserved boolean;
BEGIN
  WITH prior AS MATERIALIZED (
    SELECT e.tenant_id,e.user_id,e.mailbox_id,e.device_id,to_jsonb(e) AS evidence
      FROM public.eas_device_partnerships e
     WHERE e.policy_key >= 2
  ), updated AS (
    UPDATE public.eas_device_partnerships e SET has_been_active = true
      FROM prior p
     WHERE e.tenant_id=p.tenant_id AND e.user_id=p.user_id
       AND e.mailbox_id=p.mailbox_id AND e.device_id=p.device_id AND e.policy_key >= 2
     RETURNING to_jsonb(e) = (p.evidence || '{"has_been_active":true}'::jsonb) AS preserved
  )
  SELECT count(*)=(SELECT count(*) FROM prior) AND count(*)=count(*) FILTER (WHERE preserved)
    INTO v_preserved FROM updated;
  IF v_preserved IS NOT TRUE OR EXISTS (
    SELECT FROM public.eas_device_partnerships e
     WHERE e.has_been_active IS DISTINCT FROM (e.policy_key >= 2)
        OR num_nonnulls(e.company_id,e.wire_device_id,e.enrollment_generation,
                        e.revocation_generation,e.policy_version) <> 0
  ) THEN
    RAISE EXCEPTION 'V036 failed to preserve EAS partnership evidence';
  END IF;
END;
$eas_history$;

DO $webcal$
DECLARE
  v_sub record;
BEGIN
  FOR v_sub IN
    UPDATE public.calendar_subscriptions s
       SET etag = NULL, last_modified = NULL,
           updated_at = greatest(clock_timestamp(), s.updated_at + interval '1 microsecond')
      FROM public.calendars c JOIN public.mailboxes m ON m.id = c.mailbox_id
     WHERE c.id = s.calendar_id AND m.user_id = s.user_id
     RETURNING s.id, s.calendar_id, s.user_id, c.mailbox_id
  LOOP
    -- Preserve existing non-empty tags except for a master whose detached
    -- component needs repair. A UID and its overrides form one DAV resource.
    UPDATE public.calendar_events e
       SET etag = public.generate_etag(), jmap_state = e.jmap_state + 1, updated_at = now()
      FROM public.calendar_subscriptions s
      JOIN public.calendars c ON c.id = s.calendar_id
      JOIN public.mailboxes m ON m.id = c.mailbox_id AND m.user_id = s.user_id
     WHERE s.id = v_sub.id AND s.user_id = v_sub.user_id
       AND c.mailbox_id = v_sub.mailbox_id AND c.id = v_sub.calendar_id
       AND e.calendar_id = c.id
       AND (nullif(btrim(e.etag), '') IS NULL OR (
            e.recurrence_override IS NULL AND EXISTS (
              SELECT FROM public.calendar_events d
               WHERE d.calendar_id = e.calendar_id AND d.uid = e.uid
                 AND d.recurrence_override IS NOT NULL AND nullif(btrim(d.etag), '') IS NULL
            )));
    IF FOUND THEN
      PERFORM public.notify_calendar_state(v_sub.mailbox_id, NULL, v_sub.calendar_id, 'events_synced');
      PERFORM public.journal_resync(v_sub.mailbox_id, 'CalendarEvent');
    END IF;
  END LOOP;
END;
$webcal$;
SET LOCAL ROLE NONE;
ALTER TABLE public.eas_device_partnerships VALIDATE CONSTRAINT eas_activation_history;

-- Existing message identities and MIME remain untouched. The validated
-- outer Message-ID is optional IMAP metadata and can repeat across rows.
ALTER TABLE public.messages ADD COLUMN imap_append_message_id text;

-- Source: sql/reducers/import_export.sql

-- #19. Drop only the exact older forms. Their trailing defaults would
-- otherwise make existing positional and named imports ambiguous (42725).
DROP FUNCTION IF EXISTS public.import_message(
  BIGINT, BIGINT, TEXT, TEXT, TEXT, TEXT, JSONB, JSONB, JSONB, TEXT, TEXT,
  TEXT, TEXT, BIGINT, BOOL, BOOL, TEXT, TIMESTAMPTZ, BIGINT, TEXT);
DROP FUNCTION IF EXISTS public.import_message(
  BIGINT, BIGINT, TEXT, TEXT, TEXT, TEXT, JSONB, JSONB, JSONB, TEXT, TEXT,
  TEXT, TEXT, BIGINT, BOOL, BOOL, TEXT, TIMESTAMPTZ, BIGINT, TEXT, BIGINT, BIGINT);

CREATE OR REPLACE FUNCTION public.import_message(
  p_mailbox_id     BIGINT,
  p_tag_id         BIGINT,        -- NULL = Inbox tag
  p_message_id     TEXT,
  p_subject        TEXT,
  p_from_addr      TEXT,
  p_from_name      TEXT,
  p_to_addrs       JSONB,
  p_cc_addrs       JSONB,
  p_bcc_addrs      JSONB,
  p_in_reply_to    TEXT,
  p_references_hdr TEXT,
  p_body_text      TEXT,
  p_body_html      TEXT,
  p_size_bytes     BIGINT,
  p_is_read        BOOL,
  p_is_flagged     BOOL,
  p_raw_ref        TEXT,
  p_date           TIMESTAMPTZ,   -- receipt date, falling back to sent time then now()
  p_user_id        BIGINT DEFAULT NULL,  -- vestigial, never passed; signature stability only
  p_list_id        TEXT DEFAULT NULL,
  p_actor_id       BIGINT DEFAULT NULL,  -- NULL = system path (migration) → skip predicate
  p_domain_scope   BIGINT DEFAULT NULL,  -- caller's admin domain scope (0/NULL = none)
  p_sent_at        TIMESTAMPTZ DEFAULT NULL
) RETURNS BIGINT
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_tag_id      BIGINT;
  v_tag_name    TEXT;
  v_thread_id   TEXT;
  v_imap_uid    BIGINT;
  v_message_id  BIGINT;
  v_received_at TIMESTAMPTZ := COALESCE(p_date, p_sent_at, now());
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  -- 1. Resolve tag (default to Inbox). A supplied tag id MUST belong to the target
  -- mailbox: this runs on the BYPASSRLS worker pool, so an unowned tag id would
  -- otherwise write messages.folder_id pointing at another mailbox's tag (a
  -- cross-mailbox trust-boundary leak inside the privileged reducer).
  IF p_tag_id IS NOT NULL THEN
    v_tag_id := p_tag_id;
    SELECT name INTO v_tag_name FROM tags WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
    IF v_tag_name IS NULL THEN
      RAISE EXCEPTION 'Tag % does not belong to mailbox %', v_tag_id, p_mailbox_id
        USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'forbidden', 'mailbox_id', p_mailbox_id)::TEXT;
    END IF;
  ELSE
    v_tag_id := get_tag_id('Inbox', p_mailbox_id);
    v_tag_name := 'Inbox';
    IF v_tag_id IS NULL THEN
      RAISE EXCEPTION 'Mailbox has no Inbox tag'
        USING ERRCODE = 'BZ008', HINT = jsonb_build_object('type', 'missing_inbox', 'mailbox_id', p_mailbox_id)::TEXT;
    END IF;
  END IF;

  -- 2. Threading
  v_thread_id := compute_thread_id(p_message_id, p_in_reply_to, p_references_hdr, p_mailbox_id);

  -- 3. IMAP UID (tag-based)
  v_imap_uid := next_imap_uid_for_tag(v_tag_id);

  -- 3a. Quota enforcement
  IF NOT check_quota(p_mailbox_id, p_size_bytes) THEN
    RAISE EXCEPTION 'Mailbox over quota'
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- 3b. Serialize with Mark-and-Sweep GC / orphan cleanup (#551) in the same
  -- transaction that inserts the message row (holding the lock through COMMIT).
  IF p_raw_ref IS NOT NULL AND p_raw_ref <> '' AND p_raw_ref !~ E'[\r\n]' THEN
    PERFORM pg_catalog.pg_advisory_xact_lock(public.blob_gc_lock_key(p_raw_ref));
  END IF;

  -- 4. Insert message — statement-level authorization lives in this SELECT's
  -- WHERE (round 3/4): the actor claims ride INTO the reducer so authority is
  -- re-resolved LIVE at INSERT time, not at the route seam. p_actor_id IS NULL
  -- is the system path (migration orchestration — no human actor) and skips
  -- the predicate; actor 0 (unauthenticated fallback) matches no assignment
  -- and fails closed. A revocation during a slow upload inserts ZERO rows,
  -- RETURNING yields nothing, v_message_id stays NULL, and the caller reports
  -- the message failed — it is never inserted on stale authority.
  INSERT INTO messages (
    mailbox_id, folder_id,
    message_id, subject, from_addr, from_name,
    to_addrs, cc_addrs, bcc_addrs,
    in_reply_to, references_hdr,
    body_text, body_html,
    size_bytes, is_read, is_flagged,
    raw_ref, thread_id, imap_uid,
    received_at, sent_at,
    list_id
  )
  SELECT
    p_mailbox_id, v_tag_id,
    p_message_id, p_subject, p_from_addr, p_from_name,
    COALESCE(p_to_addrs, '[]'::JSONB),
    COALESCE(p_cc_addrs, '[]'::JSONB),
    COALESCE(p_bcc_addrs, '[]'::JSONB),
    p_in_reply_to, p_references_hdr,
    p_body_text, p_body_html,
    p_size_bytes, COALESCE(p_is_read, FALSE), COALESCE(p_is_flagged, FALSE),
    p_raw_ref, v_thread_id, v_imap_uid,
    v_received_at, COALESCE(p_sent_at, v_received_at),
    normalize_list_id(p_list_id)
  WHERE (
    p_actor_id IS NULL
    OR admin_can_reach_mailbox(p_actor_id, p_domain_scope, p_mailbox_id)
  )
  RETURNING id INTO v_message_id;

  -- 5.+6. Tag + notify connected clients — ONLY when a row was actually
  -- inserted; the revocation no-op path must leave no side effects.
  IF v_message_id IS NOT NULL THEN
    -- Register bare 64-hex raw body in public.blobs atomically under the held
    -- per-sha256 advisory lock (never on the revoked-authority no-op path).
    IF p_raw_ref IS NOT NULL AND p_raw_ref ~ '^[0-9a-f]{64}$' THEN
      PERFORM public.blob_gc_register_and_reactivate(
        p_raw_ref,
        p_raw_ref,
        GREATEST(COALESCE(p_size_bytes, 0), 0),
        'message/rfc822'
      );
    END IF;

    -- Add tag (trigger handles counters)
    PERFORM tag_message(v_message_id, v_received_at, v_tag_name, p_mailbox_id, 'import', TRUE);

    -- Notify connected clients
    PERFORM app_notify(
      'tag:' || p_mailbox_id,
      jsonb_build_object(
        'event', 'imported',
        'message_id', v_message_id,
        'tag_id', v_tag_id
      )::TEXT
    );
  END IF;

  RETURN v_message_id;
END;
$$;

-- Changing the argument list creates a new function with fresh privileges.
REVOKE ALL ON FUNCTION public.import_message(
  BIGINT, BIGINT, TEXT, TEXT, TEXT, TEXT, JSONB, JSONB, JSONB, TEXT, TEXT,
  TEXT, TEXT, BIGINT, BOOL, BOOL, TEXT, TIMESTAMPTZ, BIGINT, TEXT, BIGINT, BIGINT, TIMESTAMPTZ)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.import_message(
  BIGINT, BIGINT, TEXT, TEXT, TEXT, TEXT, JSONB, JSONB, JSONB, TEXT, TEXT,
  TEXT, TEXT, BIGINT, BOOL, BOOL, TEXT, TIMESTAMPTZ, BIGINT, TEXT, BIGINT, BIGINT, TIMESTAMPTZ)
  TO setjoin_app, setjoin_worker;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- Source: sql/reducers/migration_apply_mail_object.sql

CREATE OR REPLACE FUNCTION public.migration_apply_mail_object_v2(
  p_job_id bigint,
  p_operation_id uuid,
  p_source_object_id text,
  p_source_version text,
  p_source_folder_id text,
  p_source_change text,
  p_content_hash text,
  p_tag_id bigint,
  p_message_id text,
  p_subject text,
  p_from_addr text,
  p_from_name text,
  p_to_addrs jsonb,
  p_cc_addrs jsonb,
  p_bcc_addrs jsonb,
  p_in_reply_to text,
  p_references_hdr text,
  p_body_text text,
  p_body_html text,
  p_size_bytes bigint,
  p_is_read boolean,
  p_is_flagged boolean,
  p_raw_ref text,
  p_date timestamptz,
  p_sent_at timestamptz
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_instance_id uuid;
  v_mailbox_id bigint;
  v_user_id bigint;
  v_existing public.migration_source_objects%ROWTYPE;
  v_operation public.migration_object_operations%ROWTYPE;
  v_target_id bigint;
  v_target_received_at timestamptz;
  v_removed_bytes bigint;
  v_had_existing boolean := false;
  v_outcome text;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='Migration worker required';
  END IF;
  -- Lock only the mailbox during discovery. Recheck the binding under the
  -- job lock before locking the instance, matching migration_source_bind.
  SELECT m.id, m.user_id INTO v_mailbox_id, v_user_id
    FROM public.mailboxes m
    JOIN public.migration_jobs j ON j.target_mailbox_id=m.id AND j.user_id=m.user_id
   WHERE j.id=p_job_id FOR UPDATE OF m;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Migration target mailbox is missing'
      USING ERRCODE='BZ270', HINT=jsonb_build_object('type','notFound','job_id',p_job_id)::text;
  END IF;
  PERFORM 1 FROM public.migration_jobs j
   WHERE j.id=p_job_id AND j.target_mailbox_id=v_mailbox_id AND j.user_id=v_user_id
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE serialization_failure USING MESSAGE='Migration target binding changed';
  END IF;
  SELECT i.id INTO v_instance_id FROM public.migration_source_instances i
   WHERE i.job_id=p_job_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Migration source instance is not bound'
      USING ERRCODE='BZ265', HINT='Call migration_source_bind first';
  END IF;
  IF p_source_object_id IS NULL OR p_source_object_id = ''
     OR p_source_change NOT IN ('upsert','move','delete') THEN
    RAISE EXCEPTION 'Invalid source object envelope' USING ERRCODE='BZ265';
  END IF;

  INSERT INTO public.migration_object_operations (
    operation_id, job_id, source_instance_id, object_type, source_object_id,
    source_version, source_folder_id, source_change, content_hash, state)
  VALUES (p_operation_id, p_job_id, v_instance_id, 'mail', p_source_object_id,
    COALESCE(p_source_version,''), COALESCE(p_source_folder_id,''), p_source_change,
    p_content_hash, 'accepted')
  ON CONFLICT (operation_id) DO NOTHING;

  SELECT * INTO v_operation FROM public.migration_object_operations
   WHERE operation_id=p_operation_id AND job_id=p_job_id AND source_instance_id=v_instance_id
   FOR UPDATE;
  IF NOT FOUND OR v_operation.object_type <> 'mail'
     OR v_operation.source_object_id <> p_source_object_id
     OR v_operation.source_version <> COALESCE(p_source_version,'')
     OR v_operation.source_change <> p_source_change
     OR v_operation.content_hash IS DISTINCT FROM p_content_hash THEN
    RAISE EXCEPTION 'Migration operation replay conflict' USING ERRCODE='BZ266';
  END IF;
  IF v_operation.state = 'completed' THEN
    RETURN jsonb_build_object('replayed',true,'outcome','replayed','targetKind',v_operation.target_kind,
      'targetId',v_operation.target_id);
  END IF;

  SELECT * INTO v_existing FROM public.migration_source_objects
   WHERE source_instance_id = v_instance_id AND object_type='mail'
     AND source_object_id = p_source_object_id FOR UPDATE;
  v_had_existing := FOUND;

  IF FOUND AND v_existing.source_version = COALESCE(p_source_version,'')
     AND ((p_source_change = 'delete' AND v_existing.projection_state='tombstoned')
       OR (p_source_change <> 'delete' AND v_existing.projection_state='applied'
           AND v_existing.source_folder_id=COALESCE(p_source_folder_id,''))) THEN
    UPDATE public.migration_object_operations SET state='completed',
      target_kind=v_existing.target_kind, target_id=v_existing.target_id,
      completed_at=now() WHERE operation_id=p_operation_id AND job_id=p_job_id AND source_instance_id=v_instance_id;
    RETURN jsonb_build_object('replayed',true,'outcome','unchanged','targetKind',v_existing.target_kind,
      'targetId',v_existing.target_id);
  END IF;

  -- Graph message delta is folder-scoped. During a move, the destination
  -- upsert and old-folder removal can arrive in either order. Once an applied
  -- object names a different current folder, the old-folder removal is stale
  -- evidence and must not tombstone the destination projection.
  IF v_had_existing AND p_source_change='delete'
     AND v_existing.projection_state='applied'
     AND v_existing.source_folder_id<>'' AND COALESCE(p_source_folder_id,'')<>''
     AND v_existing.source_folder_id<>p_source_folder_id THEN
    UPDATE public.migration_object_operations SET state='completed',
      target_kind=v_existing.target_kind,target_id=v_existing.target_id,completed_at=now()
     WHERE operation_id=p_operation_id AND job_id=p_job_id AND source_instance_id=v_instance_id;
    RETURN jsonb_build_object('replayed',false,'outcome','unchanged',
      'targetKind',v_existing.target_kind,'targetId',v_existing.target_id);
  END IF;

  IF p_source_change <> 'delete' AND (p_size_bytes IS NULL OR p_size_bytes < 0) THEN
    RAISE EXCEPTION 'Invalid migration message size'
      USING ERRCODE='BZ265', HINT=jsonb_build_object('type','invalidArguments','job_id',p_job_id)::text;
  END IF;

  IF v_had_existing AND v_existing.projection_state='applied' THEN
    SELECT received_at INTO v_target_received_at FROM public.messages
     WHERE id=v_existing.target_id AND mailbox_id=v_mailbox_id FOR UPDATE;
    IF FOUND THEN
      -- Release live bytes before import_message checks the replacement.
      -- A local soft delete already released its bytes.
      DELETE FROM public.messages
       WHERE id=v_existing.target_id AND received_at=v_target_received_at
         AND mailbox_id=v_mailbox_id
       RETURNING CASE WHEN is_deleted THEN 0 ELSE size_bytes END INTO v_removed_bytes;
      IF v_removed_bytes > 0 THEN
        UPDATE public.mailboxes SET used_bytes=GREATEST(0,used_bytes-v_removed_bytes)
         WHERE id=v_mailbox_id;
      END IF;
    END IF;
  END IF;

  IF p_source_change = 'delete' THEN
    INSERT INTO public.migration_source_objects (
      source_instance_id,object_type,source_object_id,source_version,
      source_folder_id,projection_state,target_kind,target_id,content_hash,
      applied_operation_id,applied_at)
    VALUES (v_instance_id,'mail',p_source_object_id,COALESCE(p_source_version,''),
      COALESCE(p_source_folder_id,''),'tombstoned',NULL,NULL,p_content_hash,
      p_operation_id,now())
    ON CONFLICT (source_instance_id,object_type,source_object_id) DO UPDATE SET
      source_version=EXCLUDED.source_version, source_folder_id=EXCLUDED.source_folder_id,
      projection_state='tombstoned', target_kind=NULL, target_id=NULL,
      content_hash=EXCLUDED.content_hash, applied_operation_id=EXCLUDED.applied_operation_id,
      applied_at=now();
  ELSE
    -- System migration path (round 4, Astra r13): import_message carries an
    -- authorization tail (p_actor_id/p_domain_scope). This reducer has no human
    -- actor, so the tail is passed as explicit NULLs by name — p_actor_id IS NULL
    -- selects the reducer's system arm that skips the statement-level
    -- authorization predicate, and named notation pins the tail so positional
    -- drift can never land an actor in the vestigial p_user_id/p_list_id params
    -- or resolve against a stale overload.
    v_target_id := public.import_message(v_mailbox_id,p_tag_id,p_message_id,p_subject,
      p_from_addr,p_from_name,p_to_addrs,p_cc_addrs,p_bcc_addrs,p_in_reply_to,
      p_references_hdr,p_body_text,p_body_html,p_size_bytes,p_is_read,p_is_flagged,
      p_raw_ref,p_date,
      p_actor_id => NULL, p_domain_scope => NULL, p_sent_at => p_sent_at);
    -- import_message holds the mailbox lock but only checks headroom.
    UPDATE public.mailboxes SET used_bytes=used_bytes+p_size_bytes
     WHERE id=v_mailbox_id AND used_bytes+p_size_bytes <= quota_bytes;
    IF NOT FOUND OR v_target_id IS NULL THEN
      RAISE EXCEPTION 'Mailbox over quota'
        USING ERRCODE='BZ001', HINT=jsonb_build_object('type','over_quota','mailbox_id',v_mailbox_id)::text;
    END IF;

    INSERT INTO public.migration_source_objects (
      source_instance_id,object_type,source_object_id,source_version,
      source_folder_id,projection_state,target_kind,target_id,content_hash,
      applied_operation_id,applied_at)
    VALUES (v_instance_id,'mail',p_source_object_id,COALESCE(p_source_version,''),
      COALESCE(p_source_folder_id,''),'applied','message',v_target_id,p_content_hash,
      p_operation_id,now())
    ON CONFLICT (source_instance_id,object_type,source_object_id) DO UPDATE SET
      source_version=EXCLUDED.source_version, source_folder_id=EXCLUDED.source_folder_id,
      projection_state='applied', target_kind='message', target_id=EXCLUDED.target_id,
      content_hash=EXCLUDED.content_hash, applied_operation_id=EXCLUDED.applied_operation_id,
      applied_at=now();
  END IF;

  UPDATE public.migration_object_operations SET state='completed',
    target_kind=CASE WHEN p_source_change='delete' THEN NULL ELSE 'message' END,
    target_id=CASE WHEN p_source_change='delete' THEN NULL ELSE v_target_id END,
    completed_at=now() WHERE operation_id=p_operation_id AND job_id=p_job_id AND source_instance_id=v_instance_id;

  v_outcome := CASE
    WHEN p_source_change='delete' THEN 'deleted'
    WHEN p_source_change='move' THEN 'moved'
    WHEN v_had_existing AND v_existing.source_folder_id<>COALESCE(p_source_folder_id,'') THEN 'moved'
    WHEN v_had_existing THEN 'updated'
    ELSE 'imported'
  END;
  RETURN jsonb_build_object('replayed',false,'outcome',v_outcome,'targetKind',
    CASE WHEN p_source_change='delete' THEN NULL ELSE 'message' END,
    'targetId',CASE WHEN p_source_change='delete' THEN NULL ELSE v_target_id END);
END;
$$;

-- Preserve the exact one-date ABI for older workers, including named calls.
-- Both entry points use the same operation ledger and transaction.
CREATE OR REPLACE FUNCTION public.migration_apply_mail_object(
  p_job_id bigint,
  p_operation_id uuid,
  p_source_object_id text,
  p_source_version text,
  p_source_folder_id text,
  p_source_change text,
  p_content_hash text,
  p_tag_id bigint,
  p_message_id text,
  p_subject text,
  p_from_addr text,
  p_from_name text,
  p_to_addrs jsonb,
  p_cc_addrs jsonb,
  p_bcc_addrs jsonb,
  p_in_reply_to text,
  p_references_hdr text,
  p_body_text text,
  p_body_html text,
  p_size_bytes bigint,
  p_is_read boolean,
  p_is_flagged boolean,
  p_raw_ref text,
  p_date timestamptz
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  RETURN public.migration_apply_mail_object_v2(
    p_job_id,p_operation_id,p_source_object_id,p_source_version,p_source_folder_id,
    p_source_change,p_content_hash,p_tag_id,p_message_id,p_subject,p_from_addr,p_from_name,
    p_to_addrs,p_cc_addrs,p_bcc_addrs,p_in_reply_to,p_references_hdr,p_body_text,p_body_html,
    p_size_bytes,p_is_read,p_is_flagged,p_raw_ref,p_date,NULL::timestamptz);
END;
$$;

-- Keep both worker-only entry points in the post-provisioning exclusions.
ALTER FUNCTION public.migration_apply_mail_object_v2(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.migration_apply_mail_object_v2(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz,timestamptz) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.migration_apply_mail_object_v2(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz,timestamptz) TO setjoin_worker, setjoin_owner;
ALTER FUNCTION public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz) TO setjoin_worker, setjoin_owner;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

-- Source: sql/reducers/admin_reset_password.sql

CREATE OR REPLACE FUNCTION admin_reset_password(
    p_actor_id       BIGINT,
    p_target_id      BIGINT,
    p_domain_scope   BIGINT,
    p_password_hash  TEXT,
    p_must_change    BOOLEAN
) RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_domain_scope BIGINT := NULLIF(p_domain_scope, 0);
    v_revocation_id BIGINT;
BEGIN
    IF NOT public.rls_caller_is_privileged()
       AND (p_actor_id IS NULL OR NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_actor_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
    IF p_actor_id IS NULL OR p_target_id IS NULL OR p_password_hash IS NULL THEN
        RAISE EXCEPTION 'administrator password reset target not found'
            USING ERRCODE='BZ060',
                  HINT='{"type":"admin_reset_target_not_found"}';
    END IF;

    -- Global administrative lock order: authority topology precedes the person
    -- fence, which precedes user/OAuth/session rows.
    PERFORM admin_authority_fence();
    PERFORM identity_auth_person_fence(p_target_id);

    -- Locks the target users row and enforces self/domination/last-SA policy.
    PERFORM admin_protection_check(
        p_actor_id, p_target_id, 'password_reset', NULL
    );

    IF NOT EXISTS (SELECT 1 FROM users WHERE id=p_target_id) THEN
        RAISE EXCEPTION 'administrator password reset target not found'
            USING ERRCODE='BZ060',
                  HINT='{"type":"admin_reset_target_not_found"}';
    END IF;

    -- Authorize against the state protected by admin_protection_check's row
    -- lock, not the stale pre-bcrypt state observed by the gateway.
    -- The gateway's JWT permission claim may be stale after an assignment is
    -- revoked. Require one live persisted assignment that simultaneously owns
    -- the password-reset permission and current reach; zero assignments are a
    -- denial here, never admin_can_manage's compatibility fail-open.
    IF NOT admin_can_manage_with_permission(
             p_actor_id, p_target_id, 'users.password_reset'
           )
       OR (v_domain_scope IS NOT NULL AND NOT EXISTS (
            SELECT 1
              FROM users
             WHERE id=p_target_id
               AND COALESCE(guest_account_host_domain(id), domain_id)
                   = v_domain_scope
       ))
    THEN
        RAISE EXCEPTION 'administrator password reset target not found'
            USING ERRCODE='BZ061',
                  HINT='{"type":"admin_reset_target_out_of_scope"}';
    END IF;

    -- Guest classification happens only after the privacy-preserving current
    -- reach decision, so an out-of-scope guest and an unknown member are
    -- indistinguishable. In-scope guests keep the friendly conflict contract.
    IF is_guest_account(p_target_id) THEN
        RAISE EXCEPTION 'guest accounts are managed through the guest console'
            USING ERRCODE='BZ221',
                  HINT='{"type":"guest_target_requires_guest_console"}';
    END IF;

    UPDATE users
       SET password_hash=p_password_hash,
           must_change_password=COALESCE(p_must_change, TRUE)
     WHERE id=p_target_id
       AND (v_domain_scope IS NULL
            OR COALESCE(guest_account_host_domain(id), domain_id)
               = v_domain_scope);

    IF NOT FOUND THEN
        RAISE EXCEPTION 'administrator password reset target not found'
            USING ERRCODE='BZ060',
                  HINT='{"type":"admin_reset_target_not_found"}';
    END IF;

    SELECT public.revoke_user_sessions_internal(
        p_target_id,
        'all',
        'admin_password_reset',
        p_actor_id,
        NULL,
        NULL
    ) INTO v_revocation_id;

    -- WP3 audit coverage: a credential reset is a core lifecycle transition —
    -- durable evidence in the same transaction as the mutation and revocation
    -- (never the hash itself, only the fact + must_change flag).
    PERFORM audit_write(
        p_actor_id, 'admin_reset_password', 'user', p_target_id,
        NULL,
        jsonb_build_object('must_change_password', COALESCE(p_must_change, TRUE),
                           'sessions_revoked', v_revocation_id),
        NULL, NULL, 'core');

    RETURN v_revocation_id;
END;
$$;

-- Source: sql/reducers/agent_mail_upsert_draft.sql

CREATE OR REPLACE FUNCTION public.agent_mail_draft_pending_approval(
  p_mailbox_id bigint, p_draft_id bigint, p_received_at timestamptz
) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT (public.rls_caller_is_privileged() OR (
           NULLIF(current_setting('app.current_user_id', true), '')::bigint IS NOT NULL
           AND public.rls_mailbox_in_scope(p_mailbox_id)))
     AND EXISTS (
       SELECT 1 FROM public.approval_requests a
        WHERE a.consumer_type = 'mail.external_send' AND a.status = 'pending'
          AND a.payload->>'p_mailbox_id' = p_mailbox_id::text
          AND a.payload->>'p_source_message_id' = p_draft_id::text
          AND CASE WHEN pg_input_is_valid(a.payload->>'p_source_received_at', 'timestamptz')
                   THEN (a.payload->>'p_source_received_at')::timestamptz = p_received_at
                   ELSE true END
     )
$$;

CREATE OR REPLACE FUNCTION agent_mail_upsert_draft(
  p_mailbox_id    BIGINT,
  p_actor_user_id BIGINT,
  p_draft_id      BIGINT DEFAULT NULL,
  p_draft         JSONB DEFAULT '{}'::JSONB
) RETURNS JSONB AS $$
DECLARE
  v_agent_grant_id TEXT := NULLIF(current_setting('app.current_agent_grant_id', TRUE), '');
  v_drafts_tag_id  BIGINT;
  v_from_email     TEXT;
  v_from_name      TEXT;
  v_to             JSONB;
  v_cc             JSONB;
  v_bcc            JSONB;
  v_subject        TEXT;
  v_body_text      TEXT;
  v_in_reply_to    TEXT;
  v_references     TEXT;
  v_create_obj     JSONB;
  v_create_res     JSONB;
  v_msg_id         BIGINT;
  v_thread_id      TEXT;
  v_new_state      BIGINT;
  v_msg            public.messages%ROWTYPE;
  v_raw_msg        TEXT;
  v_attach_bytes   BIGINT;
  v_new_size       BIGINT;
  v_now            TIMESTAMPTZ := now();
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_actor_user_id IS NULL
       OR p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
       OR p_mailbox_id IS NULL
       OR NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_draft IS NULL OR jsonb_typeof(p_draft) <> 'object' THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'draft payload must be a JSON object');
  END IF;

  IF p_draft_id IS NULL THEN
    SELECT id INTO v_drafts_tag_id
      FROM public.tags
     WHERE mailbox_id = p_mailbox_id
       AND name = 'Drafts'
       AND exclusive_group = 'location'
     LIMIT 1;

    IF v_drafts_tag_id IS NULL THEN
      RETURN jsonb_build_object('status', 'error', 'detail', 'Drafts tag not found for mailbox');
    END IF;

    v_to := CASE WHEN jsonb_typeof(p_draft->'to') = 'array' THEN p_draft->'to' ELSE '[]'::jsonb END;
    v_cc := CASE WHEN jsonb_typeof(p_draft->'cc') = 'array' THEN p_draft->'cc' ELSE '[]'::jsonb END;
    v_bcc := CASE WHEN jsonb_typeof(p_draft->'bcc') = 'array' THEN p_draft->'bcc' ELSE '[]'::jsonb END;
    v_subject := COALESCE(p_draft->>'subject', '');
    v_body_text := COALESCE(p_draft->>'bodyText', '');
    v_in_reply_to := NULLIF(btrim(COALESCE(p_draft->>'inReplyTo', '')), '');
    v_references := NULLIF(btrim(COALESCE(p_draft->>'references', '')), '');

    SELECT email, display_name
      INTO v_from_email, v_from_name
      FROM public.mailboxes
     WHERE id = p_mailbox_id;

    v_create_obj := jsonb_build_object(
      'mailboxIds', jsonb_build_object(v_drafts_tag_id::text, TRUE),
      'from', jsonb_build_array(jsonb_build_object(
        'email', COALESCE(v_from_email, ''),
        'name', COALESCE(v_from_name, '')
      )),
      'to', v_to,
      'cc', v_cc,
      'bcc', v_bcc,
      'subject', v_subject,
      'bodyValues', jsonb_build_object('text', jsonb_build_object('value', v_body_text))
    );
    IF v_in_reply_to IS NOT NULL THEN
      v_create_obj := v_create_obj || jsonb_build_object('inReplyTo', v_in_reply_to);
    END IF;
    IF v_references IS NOT NULL THEN
      v_create_obj := v_create_obj || jsonb_build_object('references', v_references);
    END IF;

    v_create_res := public.jmap_email_set_create(p_mailbox_id, jsonb_build_object('draft', v_create_obj));
    v_msg_id := NULLIF(v_create_res->'created'->'draft'->>'id', '')::bigint;
    IF v_msg_id IS NULL THEN
      RETURN jsonb_build_object(
        'status', 'rejected',
        'error', COALESCE(v_create_res->'notCreated'->'draft', '{}'::jsonb)
      );
    END IF;

    SELECT thread_id INTO v_thread_id
      FROM public.messages
     WHERE id = v_msg_id AND mailbox_id = p_mailbox_id;

    INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
    VALUES (
      p_mailbox_id,
      p_actor_user_id,
      'email_set',
      v_msg_id,
      jsonb_strip_nulls(jsonb_build_object(
        'operation', 'agent_mail_upsert_draft_create',
        'agent_grant_id', v_agent_grant_id
      ))
    );

    RETURN jsonb_build_object(
      'status', 'ok',
      'created', TRUE,
      'draftId', v_msg_id::text,
      'threadId', COALESCE(v_thread_id, ''),
      'mailboxId', p_mailbox_id,
      'subject', v_subject,
      'state', COALESCE(v_create_res->>'newState', '')
    );
  END IF;

  -- Update existing draft in place: acquire canonical #481 mailbox lock first.
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  SELECT m.* INTO v_msg
    FROM public.messages m
   WHERE m.id = p_draft_id
     AND m.mailbox_id = p_mailbox_id
     AND NOT m.is_deleted
   FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF EXISTS (
    SELECT 1
      FROM public.message_tags mt
      JOIN public.tags t ON t.id = mt.tag_id
     WHERE mt.message_id = v_msg.id
       AND mt.received_at = v_msg.received_at
       AND t.mailbox_id = p_mailbox_id
       AND (
         (t.exclusive_group = 'location' AND t.name = 'Spam')
         OR t.exclusive_group = 'quarantine'
         OR t.name = 'Quarantined'
       )
  ) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'spam_or_quarantined_excluded');
  END IF;

  IF NOT v_msg.is_draft THEN
    RETURN jsonb_build_object('status', 'not_draft');
  END IF;

  IF public.agent_mail_draft_pending_approval(p_mailbox_id, v_msg.id, v_msg.received_at) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'pending_approval');
  END IF;

  v_to := CASE WHEN p_draft ? 'to' AND jsonb_typeof(p_draft->'to') = 'array'
               THEN p_draft->'to' ELSE v_msg.to_addrs END;
  v_cc := CASE WHEN p_draft ? 'cc' AND jsonb_typeof(p_draft->'cc') = 'array'
               THEN p_draft->'cc' ELSE v_msg.cc_addrs END;
  v_bcc := CASE WHEN p_draft ? 'bcc' AND jsonb_typeof(p_draft->'bcc') = 'array'
                THEN p_draft->'bcc' ELSE v_msg.bcc_addrs END;
  v_subject := CASE WHEN p_draft ? 'subject'
                    THEN COALESCE(p_draft->>'subject', '')
                    ELSE COALESCE(v_msg.subject, '') END;
  v_body_text := CASE WHEN p_draft ? 'bodyText'
                      THEN COALESCE(p_draft->>'bodyText', '')
                      ELSE COALESCE(v_msg.body_text, '') END;
  v_references := CASE WHEN p_draft ? 'references'
                       THEN NULLIF(btrim(COALESCE(p_draft->>'references', '')), '')
                       ELSE v_msg.references_hdr END;
  -- Omission preserves the exact local key, even when the Message-ID has
  -- duplicates. Explicit edits use the same mailbox resolver as Email/set
  -- creation. A clear or unresolved reference must drop the old key too.
  IF p_draft ? 'inReplyTo' THEN
    SELECT parent.id, parent.received_at, parent.message_id, parent.thread_id
      INTO v_msg.reply_parent_id, v_msg.reply_parent_received_at, v_in_reply_to, v_thread_id
      FROM public.resolve_reply_parent(p_mailbox_id, p_draft->'inReplyTo') parent
     WHERE parent.id <> v_msg.id;
    IF NOT (p_draft ? 'references') AND v_in_reply_to IS DISTINCT FROM v_msg.in_reply_to THEN
      v_references := NULL;
    END IF;
    v_thread_id := COALESCE(v_thread_id,
      public.compute_thread_id(v_msg.message_id, NULL, v_references, p_mailbox_id));
  ELSE
    v_in_reply_to := v_msg.in_reply_to;
    v_thread_id := v_msg.thread_id;
  END IF;

  v_raw_msg := 'Message-ID: ' || v_msg.message_id || E'\r\n';
  IF v_msg.from_name IS NOT NULL AND v_msg.from_name <> '' THEN
    v_raw_msg := v_raw_msg || 'From: ' || public.email_header_value(v_msg.from_name)
              || ' <' || public.email_header_value(v_msg.from_addr) || '>' || E'\r\n';
  ELSE
    v_raw_msg := v_raw_msg || 'From: ' || public.email_header_value(v_msg.from_addr) || E'\r\n';
  END IF;

  IF v_in_reply_to IS NOT NULL THEN
    v_raw_msg := v_raw_msg || 'In-Reply-To: ' || public.email_header_value(v_in_reply_to) || E'\r\n';
  END IF;
  v_raw_msg := v_raw_msg || 'To: ' || public.email_header_value(COALESCE((
    SELECT string_agg(
      COALESCE(NULLIF(r->>'name', ''), r->>'email') || ' <' || (r->>'email') || '>',
      ', '
    )
    FROM jsonb_array_elements(v_to) AS r
  ), '')) || E'\r\n';

  IF jsonb_array_length(v_cc) > 0 THEN
    v_raw_msg := v_raw_msg || 'Cc: ' || public.email_header_value(COALESCE((
      SELECT string_agg(
        COALESCE(NULLIF(r->>'name', ''), r->>'email') || ' <' || (r->>'email') || '>',
        ', '
      )
      FROM jsonb_array_elements(v_cc) AS r
    ), '')) || E'\r\n';
  END IF;

  v_raw_msg := v_raw_msg || 'Subject: ' || public.email_header_value(v_subject) || E'\r\n';
  v_raw_msg := v_raw_msg || 'Date: ' || to_char(v_now, 'Dy, DD Mon YYYY HH24:MI:SS +0000') || E'\r\n';
  v_raw_msg := v_raw_msg || 'Content-Type: text/plain; charset=utf-8' || E'\r\n\r\n' || v_body_text;

  SELECT COALESCE(SUM(size_bytes), 0) INTO v_attach_bytes
    FROM public.message_attachments
   WHERE message_id = v_msg.id AND received_at = v_msg.received_at;

  v_new_size := octet_length(v_raw_msg) + v_attach_bytes;
  IF v_new_size > 26214400 THEN
    RETURN jsonb_build_object(
      'status', 'rejected',
      'error', jsonb_build_object('type', 'tooLarge', 'description', 'message exceeds the 25 MB size limit')
    );
  END IF;
  IF v_new_size > v_msg.size_bytes AND NOT public.check_quota(p_mailbox_id, v_new_size - v_msg.size_bytes) THEN
    RETURN jsonb_build_object(
      'status', 'rejected',
      'error', jsonb_build_object('type', 'overQuota', 'description', 'mailbox is over quota')
    );
  END IF;

  UPDATE public.messages
     SET to_addrs       = v_to,
         cc_addrs       = v_cc,
         bcc_addrs      = v_bcc,
         subject        = v_subject,
         body_text      = v_body_text,
         body_html      = NULL,
         in_reply_to    = v_in_reply_to,
         reply_parent_id = v_msg.reply_parent_id,
         reply_parent_received_at = v_msg.reply_parent_received_at,
         thread_id      = v_thread_id,
         references_hdr = v_references,
         raw_ref        = v_raw_msg,
         size_bytes     = v_new_size
   WHERE id = v_msg.id
     AND mailbox_id = p_mailbox_id
     AND received_at = v_msg.received_at;

  v_new_state := public.bump_email_state(p_mailbox_id);
  PERFORM public.append_email_change(p_mailbox_id, v_new_state, v_msg.id, 'updated');
  PERFORM public.app_notify('tag:' || p_mailbox_id, json_build_object(
    'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
  PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');

  INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
  VALUES (
    p_mailbox_id,
    p_actor_user_id,
    'email_set',
    v_msg.id,
    jsonb_strip_nulls(jsonb_build_object(
      'operation', 'agent_mail_upsert_draft_update',
      'agent_grant_id', v_agent_grant_id
    ))
  );

  RETURN jsonb_build_object(
    'status', 'ok',
    'created', FALSE,
    'draftId', v_msg.id::text,
    'threadId', v_thread_id,
    'mailboxId', p_mailbox_id,
    'subject', v_subject,
    'state', v_new_state::text
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/chat_ediscovery_read.sql

CREATE OR REPLACE FUNCTION chat_ediscovery_message_json(p_message_id BIGINT) RETURNS JSONB
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT jsonb_build_object(
    'messageId', m.id, 'channelId', m.channel_id, 'authorId', m.author_id,
    -- Pillar C1 Task 4 (N1 fix): a federated inbound row (federation_apply_
    -- chat) has author_id NULL — federatedSenderAddr is the attribution for
    -- those rows (NULL for every ordinary local message, unchanged).
    'federatedSenderAddr', m.federated_sender_addr,
    'seq', m.seq, 'createdAt', m.created_at, 'editedAt', m.edited_at,
    'deletedAt', m.deleted_at, 'msgType', m.msg_type, 'body', m.body, 'payload', m.payload,
    'revisions', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                   'id', rv.id, 'priorBody', rv.prior_body,
                   'editedBy', rv.edited_by, 'createdAt', rv.created_at) ORDER BY rv.id)
                   FROM chat_message_revisions rv WHERE rv.message_id = m.id), '[]'::jsonb),
    'reactions', COALESCE((SELECT jsonb_agg(jsonb_build_object('emoji', r.emoji, 'userId', r.user_id))
                   FROM chat_message_reactions r WHERE r.message_id = m.id), '[]'::jsonb),
    'attachments', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                   'id', a.id, 'filename', a.filename, 'contentType', a.content_type,
                   'sizeBytes', a.size_bytes, 'fileNodeId', a.file_node_id,
                   'versionId', a.version_id,
                   'sha256', (SELECT v.content_sha256 FROM drive_file_versions v WHERE v.id = a.version_id)
                 ) ORDER BY a.ordinal)
                   FROM chat_message_attachments a WHERE a.message_id = m.id), '[]'::jsonb),
    'poll', (SELECT jsonb_build_object(
               'question', p.question, 'multi', p.multi, 'closesAt', p.closes_at,
               'options', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                            'id', o.id, 'ordinal', o.ordinal, 'label', o.label) ORDER BY o.ordinal)
                            FROM chat_poll_options o WHERE o.poll_id = p.id), '[]'::jsonb),
               'votes', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                            'optionId', v.option_id, 'userId', v.user_id, 'createdAt', v.created_at))
                            FROM chat_poll_votes v WHERE v.poll_id = p.id), '[]'::jsonb))
               FROM chat_polls p WHERE p.message_id = m.id)
  ) FROM chat_messages m WHERE m.id = p_message_id
$$;

-- Source: sql/reducers/revoke_user_sessions.sql

CREATE OR REPLACE FUNCTION revoke_user_sessions(
  p_user_id    BIGINT,
  p_scope      TEXT,
  p_reason     TEXT,
  p_created_by BIGINT,
  p_jti        TEXT,
  p_family_id  TEXT
) RETURNS BIGINT LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF NOT public.rls_caller_is_privileged() AND (
       p_user_id IS NULL
       OR NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_user_id
       OR (p_created_by IS NOT NULL AND p_created_by IS DISTINCT FROM p_user_id)) THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  RETURN public.revoke_user_sessions_internal(p_user_id,p_scope,p_reason,p_created_by,p_jti,p_family_id);
END;
$$;

CREATE OR REPLACE FUNCTION public.revoke_user_sessions_internal(
  p_user_id    BIGINT,
  p_scope      TEXT,
  p_reason     TEXT,
  p_created_by BIGINT,
  p_jti        TEXT,
  p_family_id  TEXT
) RETURNS BIGINT AS $$
DECLARE
  v_id      BIGINT;
  v_payload JSONB;
  v_expires_at TIMESTAMPTZ := statement_timestamp() + interval '31 days';
BEGIN
  IF p_scope NOT IN ('all', 'family', 'jti') THEN
    RAISE EXCEPTION 'illegal revocation scope %', p_scope
      USING ERRCODE = 'BZ097',
            HINT = jsonb_build_object('type', 'bad_scope', 'scope', p_scope)::TEXT;
  END IF;
  IF (p_scope = 'jti' AND NULLIF(trim(p_jti), '') IS NULL)
     OR (p_scope = 'family' AND NULLIF(trim(p_family_id), '') IS NULL) THEN
    RAISE EXCEPTION 'revocation scope % requires its exact token identifier', p_scope
      USING ERRCODE = 'BZ097',
            HINT = jsonb_build_object('type', 'missing_scope_identifier', 'scope', p_scope)::TEXT;
  END IF;

  -- Serialize every revocation against privileged identity-link completion.
  -- Whichever transaction obtains this person fence first defines the outcome:
  -- a committed revocation deletes all pending elevations before a callback can
  -- bind a durable provider subject. The first-factor possession gate (v7 §2.2)
  -- makes this the SAME fence every grant issuance/consumption transaction
  -- takes first, so a committed revocation is always visible to a later
  -- issuance/consumption and an in-flight one always finishes before a
  -- revocation proceeds.
  PERFORM identity_auth_person_fence(p_user_id);
  DELETE FROM identity_auth_link_elevations
   WHERE user_id=p_user_id AND consumed_at IS NULL;

  -- A global credential/session revocation is complete only when the durable
  -- OAuth anchors and both runtime-session stores are closed under the same
  -- person fence. Narrow family/jti denylist events intentionally do not widen
  -- into an all-session revocation.
  IF p_scope = 'all' THEN
    UPDATE oauth_tokens
       SET revoked_at=COALESCE(revoked_at,statement_timestamp()),
           revoked_by=COALESCE(revoked_by,p_created_by)
     WHERE user_id=p_user_id
       AND revoked_at IS NULL;
    -- oidc_tokens is the OIDC PROVIDER's own token store for federated
    -- relying-party clients (authserver internal/federation/oidc_op_token_store.go)
    -- — a DISTINCT table from first-party oauth_tokens. A global revocation
    -- (disable, admin reset, suspected compromise) that spared it would leave
    -- the disabled user's OP sessions indefinitely renewable: the OP refresh
    -- grant only checks revoked_at/refresh_expires_at, so the surviving rows
    -- would mint fresh access tokens forever. Narrow family/jti events below
    -- intentionally do not widen into the OP store (no family concept there).
    UPDATE oidc_tokens
       SET revoked_at=COALESCE(revoked_at,statement_timestamp())
     WHERE user_id=p_user_id
       AND revoked_at IS NULL;
    DELETE FROM ws_subscriptions WHERE user_id=p_user_id;
    DELETE FROM sessions WHERE user_id=p_user_id;
    -- Possession-gate artifacts (v7 §2.5): scope 'all' deletes EVERY proof
    -- grant and ceremony for the user — artifact deletion kills
    -- pre-revocation grants outright; the §2.2 durable in-tx recheck is the
    -- belt-and-braces for requests already admitted.
    DELETE FROM mfa_reauth_step_ups WHERE user_id=p_user_id;
    DELETE FROM webauthn_ceremonies WHERE user_id=p_user_id;
    -- One greatest watermark per user is sufficient; audit_write below keeps
    -- the immutable historical evidence separately from this enforcement set.
    DELETE FROM session_revocations
     WHERE user_id=p_user_id AND scope='all';
  ELSIF p_scope = 'family' THEN
    -- A family revocation must close both refresh capability and currently
    -- issued access tokens. The family anchor rows supply the exact durable
    -- lifetime; 31 days is the access-token compatibility floor.
    SELECT GREATEST(
             COALESCE(MAX(expires_at), statement_timestamp()),
             statement_timestamp() + interval '31 days'
           )
      INTO v_expires_at
      FROM oauth_tokens
     WHERE user_id=p_user_id
       AND family_id::text=p_family_id;
    UPDATE oauth_tokens
       SET revoked_at=COALESCE(revoked_at,statement_timestamp()),
           revoked_by=COALESCE(revoked_by,p_created_by)
     WHERE user_id=p_user_id
       AND family_id::text=p_family_id
       AND revoked_at IS NULL;
    -- Narrow predicate (v7 §2.5): only the revoked family's grants and
    -- ceremonies die; another family's legal artifacts survive and complete.
    DELETE FROM mfa_reauth_step_ups
     WHERE user_id=p_user_id AND refresh_family_id=p_family_id;
    DELETE FROM webauthn_ceremonies
     WHERE user_id=p_user_id AND refresh_family_id=p_family_id;
    DELETE FROM session_revocations
     WHERE user_id=p_user_id AND scope='family' AND family_id=p_family_id;
  ELSE
    -- Access JWTs are capped at 30 days by authserver config validation. When
    -- a best-effort web-session row exists, retain the exact later expiry.
    SELECT GREATEST(
             COALESCE(MAX(expires_at), statement_timestamp()),
             statement_timestamp() + interval '31 days'
           )
      INTO v_expires_at
      FROM sessions
     WHERE user_id=p_user_id AND id=p_jti;
    DELETE FROM sessions WHERE user_id=p_user_id AND id=p_jti;
    DELETE FROM mfa_reauth_step_ups
     WHERE user_id=p_user_id AND session_jti=p_jti;
    DELETE FROM webauthn_ceremonies
     WHERE user_id=p_user_id AND session_jti=p_jti;
    DELETE FROM session_revocations
     WHERE user_id=p_user_id AND scope='jti' AND jti=p_jti;
  END IF;

  INSERT INTO session_revocations(
    user_id, scope, jti, family_id, reason, created_by, expires_at
  )
  VALUES (
    p_user_id, p_scope, p_jti, p_family_id, p_reason, p_created_by, v_expires_at
  )
  RETURNING id, jsonb_build_object(
    'user_id',    user_id,
    'scope',      scope,
    'not_before', not_before,
    'jti',        jti,
    'family_id',  family_id,
    'expires_at', expires_at
  ) INTO v_id, v_payload;

  -- CA-0b: audit every sensitive revocation write in-txn.
  PERFORM audit_write(p_created_by, 'revoke_user_sessions', 'user', p_user_id, NULL, v_payload, NULL, NULL, 'core');

  PERFORM app_notify('session_revoke', v_payload::TEXT);
  RETURN v_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp;

-- Source: sql/reducers/rust_compliance_chat_command.sql

CREATE OR REPLACE FUNCTION rust_compliance_chat_command(
 p_actor bigint,p_signed boolean,p_action text,p_data jsonb,p_ip text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
 SET search_path=pg_catalog,public AS $$
DECLARE
 v_hold bigint;
 v_result jsonb;
 v_custodian bigint;
BEGIN
 IF NOT public.rls_caller_is_privileged()
    AND (p_signed IS TRUE OR p_actor IS NULL OR NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_actor) THEN
     RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
 END IF;
 IF p_actor IS NULL OR p_actor<=0 THEN RETURN '{"status":403}'::jsonb; END IF;
 IF p_action='hold' THEN
  v_custodian := (p_data->>'custodianUserId')::bigint;
  IF v_custodian IS NOT NULL AND NOT admin_can_reach(p_actor,v_custodian) THEN
   RETURN '{"status":403,"error":"target user is outside your administrative scope"}'::jsonb;
  END IF;
  SELECT chat_case_hold_set(p_actor,(p_data->>'caseId')::bigint,v_custodian,
   (p_data->>'channelId')::bigint,p_data->>'reason') INTO v_hold
  WHERE p_actor>0 AND (p_signed OR EXISTS (
   SELECT 1 FROM admin_role_assignments ra JOIN admin_role_groups rg ON rg.id=ra.role_group_id
   WHERE ra.user_id=p_actor AND 'chat.compliance_manage'=ANY(rg.permissions)
    AND (ra.expires_at IS NULL OR ra.expires_at>now())
    AND admin_assignment_active(ra.eligible,ra.activated_until)));
  IF NOT FOUND THEN RETURN '{"status":403}'::jsonb; END IF;
  BEGIN
   PERFORM audit_write(p_actor,'chat_case_hold_set','chat_case_hold',v_hold,
    NULL,NULL,NULLIF(p_ip,'')::inet,'','core');
  EXCEPTION WHEN OTHERS THEN NULL;
  END;
  RETURN jsonb_build_object('status',201,'body',jsonb_build_object('holdId',v_hold));
 END IF;
 IF p_action='release' THEN
  v_hold:=(p_data->>'holdId')::bigint;
  PERFORM chat_case_hold_release(p_actor,v_hold,p_data->>'reason')
   WHERE p_actor>0 AND (p_signed OR EXISTS (SELECT 1 FROM admin_role_assignments ra JOIN admin_role_groups rg ON rg.id=ra.role_group_id WHERE ra.user_id=p_actor AND 'chat.compliance_manage'=ANY(rg.permissions) AND (ra.expires_at IS NULL OR ra.expires_at>now()) AND admin_assignment_active(ra.eligible,ra.activated_until)));
  IF NOT FOUND THEN RETURN '{"status":403}'::jsonb; END IF;
  BEGIN
   PERFORM audit_write(p_actor,'chat_case_hold_release','chat_case_hold',v_hold,
    NULL,NULL,NULLIF(p_ip,'')::inet,'','core');
  EXCEPTION WHEN OTHERS THEN NULL;
  END;
  RETURN '{"status":204}'::jsonb;
 END IF;
 IF p_action='search' THEN
  SELECT chat_ediscovery_search(p_actor,(p_data->>'caseId')::bigint,p_data->'query',
   (p_data->>'beforeId')::bigint,(p_data->>'han')::boolean,(p_data->>'limit')::int)
  INTO v_result WHERE p_actor>0 AND (p_signed OR EXISTS (SELECT 1 FROM admin_role_assignments ra JOIN admin_role_groups rg ON rg.id=ra.role_group_id WHERE ra.user_id=p_actor AND 'chat.ediscovery'=ANY(rg.permissions) AND (ra.expires_at IS NULL OR ra.expires_at>now()) AND admin_assignment_active(ra.eligible,ra.activated_until)));
  IF NOT FOUND THEN RETURN '{"status":403}'::jsonb; END IF;
  BEGIN
   PERFORM audit_write(p_actor,'chat_ediscovery_search','ediscovery_case',(p_data->>'caseId')::bigint,
    NULL,NULL,NULLIF(p_ip,'')::inet,'','core');
  EXCEPTION WHEN OTHERS THEN NULL;
  END;
  RETURN jsonb_build_object('status',200,'raw',v_result::text);
 END IF;
 IF p_action='read' THEN
  SELECT chat_ediscovery_read(p_actor,(p_data->>'caseId')::bigint,(p_data->>'channelId')::bigint,
   (p_data->>'beforeId')::bigint,(p_data->>'limit')::int)
  INTO v_result WHERE p_actor>0 AND (p_signed OR EXISTS (SELECT 1 FROM admin_role_assignments ra JOIN admin_role_groups rg ON rg.id=ra.role_group_id WHERE ra.user_id=p_actor AND 'chat.ediscovery'=ANY(rg.permissions) AND (ra.expires_at IS NULL OR ra.expires_at>now()) AND admin_assignment_active(ra.eligible,ra.activated_until)));
  IF NOT FOUND THEN RETURN '{"status":403}'::jsonb; END IF;
  BEGIN
   PERFORM audit_write(p_actor,'chat_ediscovery_read','channel',(p_data->>'channelId')::bigint,
    NULL,NULL,NULLIF(p_ip,'')::inet,'','core');
  EXCEPTION WHEN OTHERS THEN NULL;
  END;
  RETURN jsonb_build_object('status',200,'raw',v_result::text);
 END IF;
 IF p_action='export' THEN
  SELECT chat_ediscovery_export_begin(p_actor,(p_data->>'caseId')::bigint,
   ARRAY(SELECT value::bigint FROM jsonb_array_elements_text(p_data->'query'->'channels')),p_data->'query')
  INTO v_result WHERE p_actor>0 AND (p_signed OR EXISTS (SELECT 1 FROM admin_role_assignments ra JOIN admin_role_groups rg ON rg.id=ra.role_group_id WHERE ra.user_id=p_actor AND 'chat.ediscovery'=ANY(rg.permissions) AND (ra.expires_at IS NULL OR ra.expires_at>now()) AND admin_assignment_active(ra.eligible,ra.activated_until)));
  IF NOT FOUND THEN RETURN '{"status":403}'::jsonb; END IF;
  BEGIN
   PERFORM audit_write(p_actor,'chat_ediscovery_export','ediscovery_case',(p_data->>'caseId')::bigint,
    NULL,NULL,NULLIF(p_ip,'')::inet,'','core');
  EXCEPTION WHEN OTHERS THEN NULL;
  END;
  RETURN jsonb_build_object('status',200,'raw',v_result::text);
 END IF;
 RAISE EXCEPTION 'unsupported chat oversight operation' USING ERRCODE='22023';
END;
$$;

-- Source: sql/reducers/rust_platform_sod_mode_set.sql

CREATE OR REPLACE FUNCTION rust_platform_sod_mode_set(
 p_actor bigint,p_enabled boolean,p_ip text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
 v_violations jsonb;
 v_before boolean;
BEGIN
 IF NOT public.rls_caller_is_privileged()
    AND (p_actor IS NULL OR NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_actor) THEN
     RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
 END IF;
 PERFORM public.admin_authority_fence();
 IF public.admin_org_wide_grant(p_actor, ARRAY['security.write']) IS NOT TRUE THEN
  RAISE EXCEPTION 'Organization-wide security.write grant required' USING ERRCODE = '42501';
 END IF;
 PERFORM public.feature_registry_lock();
 SELECT enabled INTO v_before FROM public.feature_toggles WHERE key='dengbao.sod_mode' FOR UPDATE;
 IF p_enabled THEN
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
          'violationType', violation_type, 'subject', subject, 'detail', detail)), '[]'::jsonb)
    INTO v_violations FROM admin_sod_precheck();
  IF jsonb_array_length(v_violations) > 0 THEN
   RETURN jsonb_build_object('violations', v_violations);
  END IF;
 END IF;
 INSERT INTO feature_toggles (key, enabled, updated_at)
 VALUES ('dengbao.sod_mode', p_enabled, now())
 ON CONFLICT (key) DO UPDATE SET enabled = p_enabled, updated_at = now();
 PERFORM audit_write(p_actor,
  CASE WHEN p_enabled THEN 'sod_mode_enable' ELSE 'sod_mode_disable' END,
  'feature_toggle', NULL, jsonb_build_object('key','dengbao.sod_mode','enabled',coalesce(v_before,false)),
  jsonb_build_object('key','dengbao.sod_mode','enabled',p_enabled,'sidecarReadiness',public.admin_switch_readiness()), NULLIF(p_ip, '')::inet, '', 'core');
 RETURN jsonb_build_object('enabled', p_enabled);
END;
$$;

-- Source: sql/reducers/blob_gc.sql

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
        SELECT 1 FROM public.recoverable_item_versions rv
         WHERE rv.raw_ref = p_sha256 AND length(rv.raw_ref) = 64 AND rv.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.recoverable_item_versions rv
          CROSS JOIN LATERAL jsonb_array_elements(rv.attachment_blobs) elem
         WHERE rv.attachment_blobs @> jsonb_build_array(jsonb_build_object('sha256',p_sha256))
           AND elem->>'sha256' = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.notes_page_attachments npa
         WHERE npa.blob_sha256 = p_sha256
    ) OR EXISTS (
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
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved')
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
        SELECT rv.raw_ref FROM public.recoverable_item_versions rv
         WHERE length(rv.raw_ref) = 64 AND rv.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT elem->>'sha256' FROM public.recoverable_item_versions rv
          CROSS JOIN LATERAL jsonb_array_elements(rv.attachment_blobs) elem
        UNION
        SELECT npa.blob_sha256 FROM public.notes_page_attachments npa
        UNION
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
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved')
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

    IF EXISTS (
        SELECT 1 FROM public.recoverable_item_versions rv
         WHERE rv.raw_ref = p_sha256 AND length(rv.raw_ref) = 64 AND rv.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'recoverable_item_versions.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.recoverable_item_versions rv
          CROSS JOIN LATERAL jsonb_array_elements(rv.attachment_blobs) elem
         WHERE rv.attachment_blobs @> jsonb_build_array(jsonb_build_object('sha256',p_sha256))
           AND elem->>'sha256' = p_sha256
    ) THEN
        v_sources := array_append(v_sources, 'recoverable_item_versions.attachment_blobs');
    END IF;
    IF EXISTS (SELECT 1 FROM public.notes_page_attachments npa WHERE npa.blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'notes_page_attachments.blob_sha256');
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
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved')
           AND ar.payload->>'p_raw_ref' = p_sha256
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

-- Source: sql/reducers/calendar_recurrence.sql

CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_occurrence(
  p_mailbox_id     BIGINT,
  p_master_id      BIGINT,
  p_recurrence_id  TIMESTAMPTZ,
  p_scope          TEXT,
  p_patch          JSONB DEFAULT '{}'::JSONB,
  p_actor_user_id  BIGINT DEFAULT NULL,
  p_explicit_sequence INT DEFAULT NULL,
  p_suppress_invite BOOLEAN DEFAULT FALSE
) RETURNS JSONB SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_master      public.calendar_events%ROWTYPE;
  v_override    public.calendar_events%ROWTYPE;
  v_before      public.calendar_events%ROWTYPE;
  v_next        public.calendar_events%ROWTYPE;
  v_owner_mbox  bigint;
  v_actor       bigint := nullif(current_setting('app.current_user_id', true), '')::bigint;
  v_sent_by     text;
  v_delegation  jsonb;
  v_organizer   text;
  v_created_at  timestamptz;
  v_meeting     boolean;
  v_actor_mbox  bigint;
  v_grants      uuid[];
  v_grant       uuid;
  v_next_seq    integer;
  v_cancelled   boolean;
  v_cancel_seq  integer;
  v_calendar_id BIGINT;
  v_new_id      BIGINT;
  v_new_rrule   TEXT;
  v_tail_rrule  TEXT;
  v_remaining   INTEGER;
  v_new_state   BIGINT;
  v_excluded    BOOLEAN;
  v_event_name  TEXT := 'event_updated';
  v_new_uid     TEXT;
  v_attendees   JSONB;
  v_invite_payload JSONB;
  v_rrule_err   TEXT;
BEGIN
  IF p_mailbox_id IS NULL OR p_scope IS NULL OR p_recurrence_id IS NULL OR p_scope NOT IN ('this', 'following', 'series') THEN
    RETURN jsonb_build_object('type', 'invalidArguments',
      'description', 'scope must be this, following, or series');
  END IF;

  IF NOT public.rls_caller_is_privileged() AND
     (public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE
      OR p_explicit_sequence IS NOT NULL OR p_suppress_invite IS DISTINCT FROM false
      OR (p_actor_user_id IS NOT NULL AND p_actor_user_id IS DISTINCT FROM v_actor)) THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  IF p_explicit_sequence IS NOT NULL AND
     (p_explicit_sequence NOT BETWEEN 0 AND 2147483646 OR p_suppress_invite IS NOT TRUE
      OR p_scope <> 'this') THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid occurrence sequence');
  END IF;
  v_actor := coalesce(p_actor_user_id, v_actor);
  SELECT c.id, c.mailbox_id, ce.organizer_email, ce.created_at, ce.is_meeting
    INTO v_calendar_id, v_owner_mbox, v_organizer, v_created_at, v_meeting
    FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id
   WHERE ce.id = p_master_id AND ce.recurrence_override IS NULL
     AND (c.mailbox_id = p_mailbox_id OR (p_scope = 'this' AND ce.classification = 'PUBLIC'
       AND EXISTS (SELECT 1 FROM public.calendar_acls a WHERE a.calendar_id = c.id
                    AND a.user_id = v_actor AND a.permission IN ('write','admin'))));

  -- A delegated series can live on the actor's calendar. Include its
  -- organizer in the mailbox and grant lock pass before touching the series.
  IF p_scope = 'series' AND v_actor IS NOT NULL AND NOT p_suppress_invite AND v_meeting
     AND v_organizer IS NOT NULL THEN
    SELECT g.actor_mailbox_id, g.grant_instances INTO STRICT v_actor_mbox, v_grants
      FROM public.calendar_lock_delegate_grants(p_mailbox_id, v_actor, ARRAY[v_organizer]) g;
  ELSE
    PERFORM 1 FROM public.mailboxes WHERE id IN (p_mailbox_id, v_owner_mbox) ORDER BY id FOR KEY SHARE;
  END IF;
  PERFORM 1 FROM public.calendars WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox
   ORDER BY id FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Recurring master event not found in this account'
      USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
  END IF;
  v_excluded := COALESCE((p_patch->>'excluded')::BOOLEAN, FALSE);
  IF v_owner_mbox <> p_mailbox_id THEN
    SELECT m.email INTO v_sent_by
      FROM public.mailboxes m JOIN public.calendar_acls a ON a.user_id = m.user_id
     WHERE m.id = p_mailbox_id AND m.is_primary AND m.enabled AND m.user_id = v_actor
       AND a.calendar_id = v_calendar_id AND a.permission IN ('write','admin')
     FOR SHARE OF a;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
  ELSIF v_grants IS NOT NULL AND NOT v_excluded
     AND NOT EXISTS (SELECT 1 FROM public.mailboxes m WHERE m.id = v_owner_mbox
                      AND m.user_id = v_actor AND lower(m.email) = lower(v_organizer)) THEN
    -- A delegated master and an attendee copy can both be on the actor's
    -- calendar. Only the creation record identifies the original grant.
    SELECT l.details INTO v_delegation FROM public.mailbox_audit_log l
     WHERE l.mailbox_id = v_owner_mbox AND l.actor_user_id = v_actor
       AND l.occurred_at >= v_created_at AND l.action = 'calendar_delegated_create'
       AND l.details @> jsonb_build_object('calendarId', v_calendar_id, 'eventId', p_master_id,
                                          'organizerEmail', v_organizer)
     ORDER BY l.occurred_at DESC, l.id DESC LIMIT 1;
    IF FOUND THEN
      SELECT d.sent_by, d.grant_instance INTO v_sent_by, v_grant
        FROM public.calendar_delegate_invitation(v_owner_mbox, v_calendar_id, v_actor,
          v_organizer, v_delegation->>'mode', v_actor_mbox, v_grants) d
       WHERE d.grant_instance::text = v_delegation->>'grantInstance';
    END IF;
  END IF;

  SELECT ce.* INTO v_master
  FROM public.calendar_events ce
  WHERE ce.id = p_master_id
    AND ce.calendar_id = v_calendar_id
    AND ce.recurrence_override IS NULL
    AND (p_scope <> 'series' OR (ce.created_at = v_created_at AND ce.is_meeting = v_meeting
         AND ce.organizer_email IS NOT DISTINCT FROM v_organizer))
    AND (v_owner_mbox = p_mailbox_id OR ce.classification = 'PUBLIC')
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Recurring master event not found in this account'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","master_id":"' || p_master_id || '"}';
  END IF;

  PERFORM 1 FROM public.calendar_events
  WHERE calendar_id = v_calendar_id
    AND uid = v_master.uid
    AND id <> p_master_id
  ORDER BY id FOR UPDATE;

  IF NOT public.calendar_valid_timezone(v_master.timezone)
     OR NOT public.calendar_valid_timezone(p_patch->>'timeZone') THEN
    RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone');
  END IF;
  IF p_patch->>'timeZone' = '' THEN
    p_patch := p_patch || '{"timeZone":"UTC"}'::jsonb;
  END IF;

  -- BZ123: reject a recurrence id that is not a real occurrence of this series —
  -- a typo or a timezone-shifted instant from the client would otherwise silently
  -- create/exclude a phantom slot. Valid when it's an RDATE, an EXDATE already
  -- recorded, an existing detached override, or a real expand_recurrence slot.
  IF NOT (
    p_recurrence_id = ANY(coalesce(v_master.rdate, '{}'))
    OR p_recurrence_id = ANY(coalesce(v_master.exdate, '{}'))
    OR EXISTS (SELECT 1 FROM public.calendar_events WHERE calendar_id = v_calendar_id
               AND uid = v_master.uid AND recurrence_override = p_recurrence_id)
    OR (v_master.rrule IS NOT NULL AND EXISTS (
      SELECT 1 FROM public.expand_recurrence_tz(v_master.start_at, v_master.end_at, v_master.rrule,
        p_recurrence_id, p_recurrence_id + interval '1 second', v_master.timezone)
       WHERE occ_start = p_recurrence_id))
  ) THEN
    RAISE EXCEPTION 'recurrenceId % is not an occurrence of event %', p_recurrence_id, p_master_id
      USING ERRCODE = 'BZ123',
            HINT = '{"type":"invalidArguments"}';
  END IF;

  IF p_scope = 'this' THEN
    SELECT * INTO v_override FROM public.calendar_events
     WHERE calendar_id = v_calendar_id AND uid = v_master.uid AND recurrence_override = p_recurrence_id;
    IF v_sent_by IS NOT NULL AND v_override.classification <> 'PUBLIC' THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
    v_cancelled := v_override.id IS NULL AND p_recurrence_id = ANY(coalesce(v_master.exdate, '{}'));
    -- A cancellation belongs to this instant, never to the series. The
    -- master lock protects both the EXDATE and the matching audit entry.
    IF v_cancelled THEN
      SELECT max((a.details->>'sequence')::integer) INTO v_cancel_seq
        FROM public.mailbox_audit_log a
       WHERE a.mailbox_id = v_owner_mbox AND a.action = 'calendar_occurrence_cancelled'
         AND a.details @> jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id,
                                             'originalEpoch', extract(epoch FROM p_recurrence_id));
      -- Imported EXDATE or expired evidence cannot authorize resurrection.
      IF p_explicit_sequence IS NOT NULL AND v_cancel_seq IS NULL AND NOT v_excluded THEN
        RETURN jsonb_build_object('ignored', true, 'reason', 'cancelled_occurrence');
      END IF;
    END IF;
    v_next_seq := greatest(v_master.sequence, v_override.sequence, v_cancel_seq);
    IF p_explicit_sequence IS NOT NULL AND
       (p_explicit_sequence < v_next_seq OR (NOT v_excluded AND
        (p_explicit_sequence <= v_override.sequence OR p_explicit_sequence <= v_cancel_seq))) THEN
      RETURN jsonb_build_object('ignored', true, 'reason', 'stale_sequence');
    END IF;

    IF v_override.id IS NULL THEN
      v_before := v_master;
      v_before.start_at := p_recurrence_id;
      v_before.end_at := p_recurrence_id + (v_master.end_at - v_master.start_at);
    ELSE
      v_before := v_override;
    END IF;
    v_next := v_before;
    IF NOT v_excluded THEN
      v_next.title := coalesce(p_patch->>'title', v_before.title);
      v_next.description := coalesce(p_patch->>'description', v_before.description);
      v_next.location := coalesce(p_patch->>'location', v_before.location);
      v_next.start_at := coalesce((p_patch->>'start')::timestamptz, v_before.start_at);
      v_next.end_at := coalesce((p_patch->>'end')::timestamptz, v_before.end_at);
      v_next.all_day := coalesce((p_patch->>'isAllDay')::boolean, v_before.all_day);
      v_next.timezone := coalesce(p_patch->>'timeZone', v_before.timezone);
      v_next.status := coalesce(p_patch->>'status', v_before.status);
      -- A new move inherits the master. Later patches keep the stored
      -- value unless the client explicitly changes this occurrence.
      v_next.transp := CASE p_patch->>'freeBusyStatus'
        WHEN 'free' THEN 'TRANSPARENT'
        WHEN 'busy' THEN 'OPAQUE'
        ELSE v_before.transp
      END;
      v_next.color := coalesce(p_patch->>'color', v_before.color);
      IF p_patch ? 'privacy' THEN
        v_next.classification := CASE p_patch->>'privacy'
          WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END;
      END IF;
      IF p_patch ? 'valarm' THEN v_next.valarm := p_patch->'valarm'; END IF;
    END IF;
    IF v_sent_by IS NOT NULL AND (v_next.classification <> 'PUBLIC'
        OR upper(p_patch->>'classification') IN ('PRIVATE','CONFIDENTIAL')) THEN
      RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
    END IF;
    IF v_next.timezone = '' THEN v_next.timezone := 'UTC'; END IF;
    IF NOT public.calendar_valid_timezone(v_next.timezone)
       OR (v_next.end_at > v_next.start_at) IS NOT TRUE THEN
      RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid occurrence timing');
    END IF;
    -- Compare the complete prospective row before changing any metadata.
    IF (v_excluded AND v_cancelled AND (p_explicit_sequence IS NULL OR p_explicit_sequence <= v_cancel_seq))
       OR (NOT v_excluded AND NOT v_cancelled AND p_explicit_sequence IS NULL
           AND v_before IS NOT DISTINCT FROM v_next) THEN
      RETURN jsonb_build_object('ok', true, 'scope', p_scope, 'eventId', v_before.id::text,
        'newState', (SELECT jmap_state::text FROM public.calendars
                      WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox), 'invitePayload', NULL);
    END IF;

    IF p_explicit_sequence IS NULL AND v_next_seq >= 2147483647 THEN
      RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Sequence exhausted');
    END IF;
    v_next_seq := coalesce(p_explicit_sequence, v_next_seq + 1);
    UPDATE public.calendar_events
    SET exdate = (
          SELECT array_agg(DISTINCT d)
          FROM unnest(COALESCE(exdate, ARRAY[]::TIMESTAMPTZ[]) || ARRAY[p_recurrence_id]) AS d
        ),
        updated_at = now(),
        etag = public.generate_etag()
    WHERE id = p_master_id AND calendar_id = v_calendar_id;

    IF v_excluded THEN
      -- Delete: remove the override row too if this occurrence was already
      -- detached by a prior edit (re-delete of a detached occurrence).
      DELETE FROM public.calendar_events
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override = p_recurrence_id;
      INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
      VALUES (v_owner_mbox, v_actor, 'calendar_occurrence_cancelled', jsonb_build_object(
        'calendarId', v_calendar_id, 'masterId', p_master_id,
        'originalEpoch', extract(epoch FROM p_recurrence_id), 'sequence', v_next_seq));
      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      -- Upsert the override event: a copy of the master at the occurrence instant,
      -- sharing the master uid, with recurrence_override set and the patch applied.
      -- ON CONFLICT targets the pre-existing
      -- calendar_events_calendar_id_uid_recurrence_key unique constraint — a repeat
      -- edit of the same occurrence updates the row instead of raising a
      -- unique_violation (the crash this used to be).
      INSERT INTO public.calendar_events AS target (
        calendar_id, uid, component_type, title, description, location, url,
        start_at, end_at, all_day, timezone, status, transp,
        is_meeting, meeting_url, organizer_email, organizer_name,
        color, classification, valarm,
        recurrence_override, parent_event_uid, etag, jmap_state, sequence
      ) VALUES (
        v_calendar_id, v_master.uid, v_master.component_type,
        v_next.title, v_next.description, v_next.location, v_master.url,
        v_next.start_at, v_next.end_at, v_next.all_day, v_next.timezone, v_next.status,
        v_next.transp, v_master.is_meeting, v_master.meeting_url,
        v_master.organizer_email, v_master.organizer_name,
        v_next.color, v_next.classification, v_next.valarm,
        p_recurrence_id, v_master.uid, public.generate_etag(), 1, v_next_seq
      )
      ON CONFLICT (calendar_id, uid, recurrence_override) DO UPDATE SET
        title          = EXCLUDED.title,
        description    = EXCLUDED.description,
        location       = EXCLUDED.location,
        start_at       = EXCLUDED.start_at,
        end_at         = EXCLUDED.end_at,
        all_day        = EXCLUDED.all_day,
        timezone       = EXCLUDED.timezone,
        status         = EXCLUDED.status,
        transp         = EXCLUDED.transp,
        color          = EXCLUDED.color,
        classification = EXCLUDED.classification,
        valarm         = EXCLUDED.valarm,
        updated_at     = now(),
        etag           = public.generate_etag(),
        sequence       = EXCLUDED.sequence,
        jmap_state     = target.jmap_state + 1
      RETURNING id INTO v_new_id;

      -- Copy attendees onto the override row (once — ON CONFLICT DO NOTHING
      -- against event_attendees_event_email_uniq means a second 'this' edit of
      -- the same occurrence does not clobber an attendee's RSVP already recorded
      -- against the override).
      INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
      SELECT v_new_id, ea.email, ea.name, ea.role, ea.status, ea.rsvp
      FROM public.event_attendees ea WHERE ea.event_id = p_master_id
      ON CONFLICT DO NOTHING;
    END IF;

  ELSIF p_scope = 'following' THEN
    -- Only the head gets a new UNTIL. Match whole parts in any order, as
    -- expand_recurrence_tz accepts mixed case and an optional RRULE: prefix.
    v_tail_rrule := v_master.rrule;
    SELECT string_agg(btrim(part), ';' ORDER BY ord)
             FILTER (WHERE btrim(part) <> '' AND btrim(part) !~* '^(UNTIL|COUNT)='),
           max(substring(upper(btrim(part)) FROM '^COUNT=(.+)$')::integer)
      INTO v_new_rrule, v_remaining
      FROM unnest(string_to_array(regexp_replace(btrim(v_master.rrule), '^RRULE:', '', 'i'), ';'))
           WITH ORDINALITY AS parts(part, ord);

    IF NOT v_excluded AND v_remaining IS NOT NULL THEN
      -- COUNT applies to generated slots before EXDATE and independently of
      -- RDATE. The exclusive range end leaves the split slot in the tail.
      SELECT v_remaining - count(*) INTO v_remaining
        FROM public.expand_recurrence_tz(v_master.start_at, v_master.end_at, v_master.rrule,
          v_master.start_at, p_recurrence_id, v_master.timezone);
      IF v_remaining <= 0 THEN
        RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'No remaining recurrence slots');
      END IF;
      v_tail_rrule := v_new_rrule || ';COUNT=' || v_remaining;
    END IF;
    v_new_rrule := v_new_rrule || ';UNTIL=' ||
      to_char((p_recurrence_id - INTERVAL '1 second') AT TIME ZONE 'UTC', 'YYYYMMDD"T"HH24MISS"Z"');

    UPDATE public.calendar_events
    SET rrule = v_new_rrule,
        updated_at = now(),
        etag = public.generate_etag()
    WHERE id = p_master_id AND calendar_id = v_calendar_id;

    IF v_excluded THEN
      -- Delete-following: truncate the rrule (above) and drop everything at/after
      -- the cut — a detached occurrence or exdate past the cut no longer belongs
      -- to any recurrence, so there is nothing to re-parent onto (contrast the
      -- non-excluded split, which creates a tail master to carry them).
      DELETE FROM public.calendar_events
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override >= p_recurrence_id;

      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(exdate) d WHERE d < p_recurrence_id)
      WHERE id = p_master_id AND calendar_id = v_calendar_id;

      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      v_new_uid := gen_random_uuid()::TEXT;

      INSERT INTO public.calendar_events (
        calendar_id, uid, component_type, title, description, location, url,
        start_at, end_at, all_day, timezone, status, transp,
        is_meeting, meeting_url, organizer_email, organizer_name,
        rrule, recurrence_override, etag, jmap_state
      ) VALUES (
        v_calendar_id,
        v_new_uid,
        v_master.component_type,
        COALESCE(p_patch->>'title', v_master.title),
        COALESCE(p_patch->>'description', v_master.description),
        COALESCE(p_patch->>'location', v_master.location),
        v_master.url,
        COALESCE((p_patch->>'start')::TIMESTAMPTZ, p_recurrence_id),
        COALESCE((p_patch->>'end')::TIMESTAMPTZ,
                 p_recurrence_id + (v_master.end_at - v_master.start_at)),
        COALESCE((p_patch->>'isAllDay')::BOOL, v_master.all_day),
        COALESCE(p_patch->>'timeZone', v_master.timezone),
        COALESCE(p_patch->>'status', v_master.status),
        v_master.transp,
        v_master.is_meeting,
        v_master.meeting_url,
        v_master.organizer_email,
        v_master.organizer_name,
        v_tail_rrule,
        NULL,
        public.generate_etag(),
        1
      ) RETURNING id INTO v_new_id;

      -- Re-parent tail overrides (>= cut) onto the new master's series — they no
      -- longer belong to the old (now UNTIL-truncated) master's recurrence.
      UPDATE public.calendar_events
      SET uid = v_new_uid, parent_event_uid = v_new_uid, updated_at = now(), etag = public.generate_etag()
      WHERE calendar_id = v_calendar_id AND uid = v_master.uid
        AND recurrence_override >= p_recurrence_id;

      -- Move tail exdates: trim on the old master, install on the new.
      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(exdate) d WHERE d < p_recurrence_id)
      WHERE id = p_master_id AND calendar_id = v_calendar_id;

      UPDATE public.calendar_events
      SET exdate = (SELECT array_agg(d) FROM unnest(COALESCE(v_master.exdate, ARRAY[]::TIMESTAMPTZ[])) d
                    WHERE d >= p_recurrence_id)
      WHERE id = v_new_id AND calendar_id = v_calendar_id;
    END IF;

  ELSE  -- 'series'
    IF v_excluded THEN
      -- Keep the locked series until we have read its roster and revisions.
      v_next := v_master;
      v_new_id := p_master_id;
      v_event_name := 'event_destroyed';
    ELSE
      IF p_patch ? 'recurrenceRule' THEN
        v_rrule_err := public.validate_rrule(p_patch->>'recurrenceRule');
        IF v_rrule_err IS NOT NULL THEN
          RETURN jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err);
        END IF;
      END IF;

      -- Detached revisions are independent. A retry of the same patch must
      -- neither consume a master sequence nor send another invitation.
      v_next := v_master;
      v_next.title := COALESCE(p_patch->>'title', v_master.title);
      v_next.description := COALESCE(p_patch->>'description', v_master.description);
      v_next.location := COALESCE(p_patch->>'location', v_master.location);
      v_next.start_at := COALESCE((p_patch->>'start')::TIMESTAMPTZ, v_master.start_at);
      v_next.end_at := COALESCE((p_patch->>'end')::TIMESTAMPTZ, v_master.end_at);
      v_next.all_day := COALESCE((p_patch->>'isAllDay')::BOOL, v_master.all_day);
      v_next.timezone := COALESCE(p_patch->>'timeZone', v_master.timezone);
      v_next.status := COALESCE(p_patch->>'status', v_master.status);
      v_next.rrule := COALESCE(p_patch->>'recurrenceRule', v_master.rrule);
      IF v_next IS NOT DISTINCT FROM v_master THEN
        RETURN jsonb_build_object('ok', true, 'scope', p_scope, 'eventId', p_master_id::text,
          'newState', (SELECT jmap_state::text FROM public.calendars
                        WHERE id = v_calendar_id AND mailbox_id = v_owner_mbox), 'invitePayload', NULL);
      END IF;
      IF (v_next.end_at > v_next.start_at) IS NOT TRUE OR v_master.sequence >= 2147483647 THEN
        RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid series timing or sequence');
      END IF;

      -- The master still matches the organizer used for the ordered lock pass.
      IF v_actor IS NOT NULL AND NOT p_suppress_invite AND v_master.is_meeting
         AND NOT EXISTS (SELECT 1 FROM public.mailboxes m WHERE m.id = v_owner_mbox
                          AND m.user_id = v_actor AND lower(m.email) = lower(v_master.organizer_email)) THEN
        IF v_delegation IS NOT NULL THEN
          IF v_grant IS NULL OR v_master.classification <> 'PUBLIC' THEN
            RAISE EXCEPTION 'Calendar delegation unavailable' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
          END IF;
        ELSIF NOT EXISTS (SELECT 1 FROM public.mailboxes m
                          WHERE m.id = v_owner_mbox AND m.user_id = v_actor) THEN
          RAISE EXCEPTION 'Calendar edit denied' USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
        END IF;
      END IF;

      UPDATE public.calendar_events ce SET
        title       = v_next.title,
        description = v_next.description,
        location    = v_next.location,
        start_at    = v_next.start_at,
        end_at      = v_next.end_at,
        all_day     = v_next.all_day,
        timezone    = v_next.timezone,
        status      = v_next.status,
        rrule       = v_next.rrule,
        sequence    = ce.sequence + 1,
        jmap_state  = ce.jmap_state + 1,
        updated_at  = now(),
        etag        = public.generate_etag()
      WHERE ce.id = p_master_id AND ce.calendar_id = v_calendar_id AND ce.recurrence_override IS NULL
      RETURNING ce.* INTO STRICT v_next;
      v_new_id := v_next.id;
      v_next_seq := v_next.sequence;
    END IF;
  END IF;

  -- Legacy JMAP meetings can have a roster but no stored organizer.
  IF NOT p_suppress_invite AND p_scope IN ('this','series') THEN
    IF v_master.organizer_email IS NULL THEN
      SELECT email, display_name INTO v_master.organizer_email, v_master.organizer_name
      FROM public.mailboxes WHERE id = v_owner_mbox;
    END IF;
    SELECT jsonb_agg(jsonb_build_object(
      'email', ea.email, 'name', ea.name, 'role', ea.role,
      'participationStatus', ea.status, 'expectReply', ea.rsvp
    ) ORDER BY ea.id) INTO v_attendees
    FROM public.event_attendees ea
    WHERE ea.event_id = v_master.id AND ea.role != 'resource'
      AND lower(ea.email) <> lower(v_master.organizer_email)
      -- Editing or removing an attendee's copy cannot revise the meeting.
      AND (p_scope = 'this' OR v_delegation IS NOT NULL OR EXISTS (
        SELECT 1 FROM public.resolve_identity(v_master.organizer_email) ri
         WHERE ri.primary_mailbox = v_owner_mbox));

    IF v_attendees IS NOT NULL AND jsonb_array_length(v_attendees) > 0 THEN
      IF p_scope = 'series' AND v_excluded THEN
        -- Cancelled instances can outlive their event rows in the audit log.
        SELECT greatest(max(ce.sequence), (
          SELECT max((a.details->>'sequence')::integer)
            FROM public.mailbox_audit_log a
           WHERE a.mailbox_id = v_owner_mbox AND a.action = 'calendar_occurrence_cancelled'
             AND a.details @> jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id)
        )) INTO v_next_seq
          FROM public.calendar_events ce
         WHERE ce.calendar_id = v_calendar_id AND ce.uid = v_master.uid;
        IF v_next_seq >= 2147483647 THEN
          RETURN jsonb_build_object('type', 'invalidArguments', 'description', 'Sequence exhausted');
        END IF;
        v_next_seq := v_next_seq + 1;
      END IF;

      v_invite_payload := jsonb_build_object(
        'eventId', v_new_id::TEXT,
        'calendarId', v_calendar_id::text,
        'sentBy', v_sent_by,
        'uid', v_master.uid,
        'organizerEmail', v_master.organizer_email,
        'organizerName', v_master.organizer_name,
        'title', v_next.title,
        'description', v_next.description,
        'location', v_next.location,
        'start', v_next.start_at,
        'end', v_next.end_at,
        'allDay', v_next.all_day,
        'timezone', v_next.timezone,
        'status', CASE WHEN v_excluded THEN 'cancelled' ELSE v_next.status END,
        'sequence', v_next_seq,
        'rrule', CASE WHEN p_scope = 'series' AND NOT v_excluded THEN v_next.rrule END,
        'attendees', v_attendees,
        'method', CASE WHEN v_excluded THEN 'CANCEL' ELSE 'REQUEST' END
      );
      IF p_scope = 'this' THEN
        v_invite_payload := v_invite_payload || jsonb_build_object(
          'recurrenceId', to_char(p_recurrence_id AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'));
      END IF;
    END IF;
  END IF;

  IF p_scope = 'series' AND v_excluded THEN
    -- Deleting the master cascades to its attendees. Remove all overrides too.
    DELETE FROM public.calendar_events WHERE calendar_id = v_calendar_id AND uid = v_master.uid;
  END IF;

  IF p_scope = 'this' AND v_sent_by IS NOT NULL AND NOT v_excluded THEN
    INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
    VALUES (v_owner_mbox, v_actor, 'calendar_shared_occurrence',
      jsonb_build_object('calendarId', v_calendar_id, 'masterId', p_master_id,
        'recurrenceId', p_recurrence_id, 'excluded', v_excluded, 'sequence', v_next_seq));
  END IF;
  v_new_state := public.notify_calendar_state(v_owner_mbox, v_new_id, v_calendar_id, v_event_name);

  RETURN jsonb_build_object(
    'ok', TRUE,
    'eventId', v_new_id::TEXT,
    'scope', p_scope,
    'newState', v_new_state::TEXT,
    'invitePayload', v_invite_payload
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/calendar_subscription_refresh.sql

CREATE OR REPLACE FUNCTION public.calendar_subscription_refresh(
  p_subscription_id BIGINT,
  p_calendar_id     BIGINT,
  p_events          JSONB
) RETURNS JSONB LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
DECLARE
  v_mailbox_id BIGINT;
  v_user_id BIGINT;
  v_master JSONB;
  v_item JSONB;
  v_uid TEXT;
  v_rule TEXT;
  v_detached JSONB;
  v_exdates TIMESTAMPTZ[];
  v_slots TIMESTAMPTZ[];
  v_moves TIMESTAMPTZ[];
  v_slot TIMESTAMPTZ;
  v_old public.calendar_events%ROWTYPE;
  v_next public.calendar_events%ROWTYPE;
  v_changed BOOLEAN;
  v_added INT := 0;
  v_updated INT := 0;
  v_deleted INT := 0;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'Subscription refresh requires a worker' USING ERRCODE = '42501';
  END IF;
  IF jsonb_typeof(p_events) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'Expected a complete subscription snapshot'
      USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
  END IF;

  -- Lock in the same order as unsubscribe and DAV. A delete that wins
  -- while we wait must defeat refresh before even the first event write.
  SELECT m.id, m.user_id INTO v_mailbox_id, v_user_id
    FROM public.calendar_subscriptions s
    JOIN public.calendars c ON c.id = s.calendar_id
    JOIN public.mailboxes m ON m.id = c.mailbox_id AND m.user_id = s.user_id
   WHERE s.id = p_subscription_id AND s.calendar_id = p_calendar_id
     FOR KEY SHARE OF m;
  IF FOUND THEN
    PERFORM 1 FROM public.calendars
     WHERE id = p_calendar_id AND mailbox_id = v_mailbox_id FOR NO KEY UPDATE;
  END IF;
  IF FOUND THEN
    PERFORM 1 FROM public.calendar_subscriptions s
      JOIN public.calendars c ON c.id = s.calendar_id AND c.mailbox_id = v_mailbox_id
      JOIN public.mailboxes m ON m.id = c.mailbox_id AND m.user_id = s.user_id
     WHERE s.id = p_subscription_id AND s.calendar_id = p_calendar_id
       AND s.user_id = v_user_id FOR UPDATE OF s;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Subscription not found or calendar does not belong to it'
      USING ERRCODE = 'BZ118',
            HINT = jsonb_build_object('type', 'notFound', 'subscription_id', p_subscription_id,
                                      'calendar_id', p_calendar_id)::text;
  END IF;

  -- Retain the last plain component for duplicate non-recurring UIDs.
  -- A series must have exactly one unambiguous master.
  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_events) AS e(item)
     WHERE jsonb_typeof(item->'uid') IS DISTINCT FROM 'string'
        OR btrim(item->>'uid') = '' OR item ? 'recurrenceId'
        OR (item ? 'detached' AND jsonb_typeof(item->'detached') <> 'array')
        OR (item ? 'exdates' AND jsonb_typeof(item->'exdates') <> 'array')
     ) OR EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_events) AS e(item)
     GROUP BY item->>'uid' HAVING count(*) > 1 AND
       bool_or(nullif(item->>'recurrenceRule', '') IS NOT NULL OR item ?| ARRAY['detached','exdates'])
  ) THEN
    RAISE EXCEPTION 'Invalid subscription master'
      USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
  END IF;

  FOR v_master IN
    SELECT DISTINCT ON (item->>'uid') item
      FROM jsonb_array_elements(p_events) WITH ORDINALITY AS e(item, pos)
     ORDER BY item->>'uid', pos DESC
  LOOP
    v_uid := v_master->>'uid';
    v_rule := v_master->>'recurrenceRule';
    v_detached := coalesce(v_master->'detached', '[]'::jsonb);
    IF length(v_rule) > 4096 OR public.validate_rrule(v_rule) IS NOT NULL
       OR jsonb_array_length(v_detached) > 4096
       OR jsonb_array_length(v_master->'exdates') > 4096
       OR (coalesce(v_rule, '') = '' AND
           (v_detached <> '[]'::jsonb OR jsonb_array_length(v_master->'exdates') > 0))
       OR EXISTS (
         SELECT 1 FROM jsonb_array_elements(v_detached) AS d(item)
          WHERE item->>'uid' IS DISTINCT FROM v_uid
             OR item ?| ARRAY['detached','exdates']
             OR nullif(item->>'recurrenceRule', '') IS NOT NULL
             OR item->>'recurrenceId' IS NULL
       ) THEN
      RAISE EXCEPTION 'Invalid subscription series'
        USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
    END IF;

    -- As in calendar_recurrence.sql, every original slot is an EXDATE.
    -- Only live exceptions have an override. A cancelled move removes it.
    SELECT array_agg(DISTINCT slot),
           array_agg(slot) FILTER (WHERE status IS DISTINCT FROM 'cancelled')
      INTO v_slots, v_moves
      FROM (SELECT (item->>'recurrenceId')::timestamptz AS slot, lower(item->>'status') AS status
              FROM jsonb_array_elements(v_detached) AS d(item)) AS instances;
    SELECT array_agg(DISTINCT slot ORDER BY slot) INTO v_exdates
      FROM (
        SELECT value::timestamptz AS slot FROM jsonb_array_elements_text(v_master->'exdates')
        UNION ALL SELECT unnest(v_slots)
      ) AS exclusions;
    IF cardinality(v_slots) <> jsonb_array_length(v_detached)
       OR cardinality(v_exdates) > 4096
       OR EXISTS (SELECT 1 FROM unnest(v_exdates) AS d(slot)
                   WHERE slot IS NULL OR NOT isfinite(slot) OR slot = '0001-01-01 00:00Z')
       OR (nullif(v_rule, '') IS NOT NULL AND v_master->>'start' IS NULL) THEN
      RAISE EXCEPTION 'Invalid subscription recurrence dates'
        USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
    END IF;

    DELETE FROM public.calendar_events
     WHERE calendar_id = p_calendar_id AND uid = v_uid
       AND recurrence_override IS NOT NULL
       AND NOT (recurrence_override = ANY(coalesce(v_moves, '{}'::timestamptz[])));
    v_changed := FOUND;

    -- Process the master last so an override-only edit rotates its ETag
    -- exactly once. No-op rows keep their IDs, timestamps and journal state.
    FOR v_item, v_slot IN
      SELECT item, (item->>'recurrenceId')::timestamptz AS slot
        FROM jsonb_array_elements(v_detached) AS d(item)
       WHERE lower(item->>'status') IS DISTINCT FROM 'cancelled'
      UNION ALL SELECT v_master, NULL::timestamptz
      ORDER BY slot NULLS LAST
    LOOP
      SELECT * INTO v_old FROM public.calendar_events
       WHERE calendar_id = p_calendar_id AND uid = v_uid
         AND recurrence_override IS NOT DISTINCT FROM v_slot FOR UPDATE;
      v_next := v_old;
      v_next.title := coalesce(nullif(v_item->>'title', ''), '(untitled)');
      v_next.description := v_item->>'description';
      v_next.location := v_item->>'location';
      v_next.all_day := coalesce((v_item->>'isAllDay')::boolean, false);
      v_next.timezone := v_item->>'timeZone';
      v_next.status := coalesce(nullif(lower(v_item->>'status'), ''), 'confirmed');
      v_next.start_at := (v_item->>'start')::timestamptz;
      v_next.end_at := (v_item->>'end')::timestamptz;
      IF v_slot IS NULL THEN
        v_next.rrule := v_rule;
        v_next.exdate := v_exdates;
        -- Preserve the existing feed contract for omitted plain-event dates.
        IF nullif(v_rule, '') IS NULL THEN
          v_next.start_at := coalesce(v_next.start_at, v_old.start_at);
          v_next.end_at := coalesce(v_next.end_at, v_old.end_at);
        END IF;
      ELSE
        v_next.parent_event_uid := v_uid;
        v_next.rrule := NULL;
        v_next.exdate := NULL;
        v_next.end_at := coalesce(v_next.end_at, v_next.start_at +
          ((v_master->>'end')::timestamptz - (v_master->>'start')::timestamptz));
      END IF;
      IF NOT isfinite(v_next.start_at) OR NOT isfinite(v_next.end_at)
         OR (nullif(v_rule, '') IS NOT NULL AND v_next.end_at < v_next.start_at)
         OR (v_slot IS NOT NULL AND (v_next.end_at > v_next.start_at) IS NOT TRUE) THEN
        RAISE EXCEPTION 'Invalid subscription occurrence timing'
          USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
      END IF;

      IF v_old.id IS NULL THEN
        INSERT INTO public.calendar_events (
          calendar_id, uid, title, description, location, all_day, timezone,
          rrule, exdate, start_at, end_at, status, parent_event_uid, recurrence_override, etag
        ) VALUES (
          p_calendar_id, v_uid, v_next.title, v_next.description, v_next.location,
          v_next.all_day, v_next.timezone, v_next.rrule, v_next.exdate, v_next.start_at,
          v_next.end_at, v_next.status, v_next.parent_event_uid, v_slot, public.generate_etag()
        );
        v_changed := true;
        IF v_slot IS NULL THEN v_added := v_added + 1; END IF;
      ELSIF v_next IS DISTINCT FROM v_old OR nullif(btrim(v_old.etag), '') IS NULL
            OR (v_slot IS NULL AND v_changed) THEN
        UPDATE public.calendar_events
           SET title = v_next.title, description = v_next.description, location = v_next.location,
               all_day = v_next.all_day, timezone = v_next.timezone, rrule = v_next.rrule,
               exdate = v_next.exdate, start_at = v_next.start_at, end_at = v_next.end_at,
               status = v_next.status, parent_event_uid = v_next.parent_event_uid,
               etag = public.generate_etag(), updated_at = now(), jmap_state = jmap_state + 1
         WHERE id = v_old.id AND calendar_id = p_calendar_id AND uid = v_uid
           AND recurrence_override IS NOT DISTINCT FROM v_slot;
        v_changed := true;
        IF v_slot IS NULL THEN v_updated := v_updated + 1; END IF;
      END IF;
    END LOOP;
  END LOOP;

  WITH gone AS (
    DELETE FROM public.calendar_events ce
     WHERE ce.calendar_id = p_calendar_id
       AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(p_events) AS e(item)
                        WHERE item->>'uid' = ce.uid)
     RETURNING uid
  )
  SELECT count(DISTINCT uid) INTO v_deleted FROM gone;

  IF v_added > 0 OR v_updated > 0 OR v_deleted > 0 THEN
    PERFORM public.notify_calendar_state(v_mailbox_id, NULL, p_calendar_id, 'events_synced');
    PERFORM public.journal_resync(v_mailbox_id, 'CalendarEvent');
  END IF;
  RETURN jsonb_build_object('calendarId', p_calendar_id::text, 'added', v_added,
                            'updated', v_updated, 'deleted', v_deleted);
EXCEPTION WHEN data_exception THEN
  RAISE EXCEPTION 'Invalid subscription event data'
    USING ERRCODE = 'BZ118', HINT = '{"type":"invalidArguments"}';
END;
$$;

-- Source: sql/reducers/calendar_subscriptions.sql

CREATE OR REPLACE FUNCTION calendar_subscription_create(
    p_mailbox_id BIGINT,
    p_user_id    BIGINT,
    p_name       TEXT,
    p_url        TEXT
) RETURNS TABLE (sub_id BIGINT, calendar_id BIGINT) LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    v_calendar BIGINT;
    v_sub      BIGINT;
BEGIN
    PERFORM 1 FROM users WHERE id = p_user_id FOR KEY SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account not found'
            USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
    END IF;
    PERFORM 1 FROM mailboxes
     WHERE id = p_mailbox_id AND user_id = p_user_id FOR KEY SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account not found'
            USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
    END IF;
    INSERT INTO calendars (mailbox_id, name, color)
        VALUES (p_mailbox_id, p_name, '#6366f1') RETURNING id INTO v_calendar;
    INSERT INTO calendar_subscriptions (user_id, calendar_id, url, last_fetch_at, last_status)
        VALUES (p_user_id, v_calendar, p_url, now(), 'pending') RETURNING id INTO v_sub;
    RETURN QUERY SELECT v_sub, v_calendar;
END;
$$;

CREATE OR REPLACE FUNCTION calendar_subscription_delete(
    p_mailbox_id      BIGINT,
    p_user_id         BIGINT,
    p_subscription_id BIGINT
) RETURNS BIGINT LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    v_cal_id      BIGINT;
    v_cal_mailbox BIGINT;
    v_rows        BIGINT := 0;
BEGIN
    IF COALESCE(p_mailbox_id, -1) < 0 THEN
        RETURN 0;
    END IF;
    SELECT c.id, c.mailbox_id INTO v_cal_id, v_cal_mailbox
      FROM calendar_subscriptions s
      JOIN calendars c ON c.id = s.calendar_id
      JOIN mailboxes m ON m.id = c.mailbox_id AND m.user_id = s.user_id
     WHERE s.id = p_subscription_id AND s.user_id = p_user_id
       AND (p_mailbox_id = 0 OR c.mailbox_id = p_mailbox_id);
    IF v_cal_id IS NULL THEN
        RETURN 0;
    END IF;
    -- The user-scoped HTTP delete supplies 0. Resolve its mailbox from the
    -- verified owner pair, and recheck both after waiting on any lock.
    PERFORM 1 FROM mailboxes
     WHERE id = v_cal_mailbox AND user_id = p_user_id ORDER BY id FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN 0;
    END IF;
    PERFORM 1 FROM calendars WHERE id = v_cal_id AND mailbox_id = v_cal_mailbox FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 0;
    END IF;
    DELETE FROM calendars c
     USING calendar_subscriptions s, mailboxes m
     WHERE c.id = v_cal_id
       AND c.mailbox_id = v_cal_mailbox
       AND m.id = c.mailbox_id AND m.user_id = p_user_id
       AND s.calendar_id = c.id
       AND s.id = p_subscription_id
       AND s.user_id = p_user_id;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows;
END;
$$;

-- Source: sql/reducers/chat_channel_set_classification.sql

CREATE OR REPLACE FUNCTION public.chat_channel_set_classification(
  p_admin_user_id BIGINT, p_channel_id BIGINT, p_new TEXT
) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_old     TEXT;
  v_ret     INT;
  v_worm    TEXT;
  v_room_id TEXT;
  v_chunk   RECORD;
  v_until   TIMESTAMPTZ;
  v_mode    TEXT;
  v_drive_until TIMESTAMPTZ;
BEGIN
  IF NOT public.rls_caller_is_privileged() OR p_admin_user_id IS NULL OR p_admin_user_id <= 0 THEN
    RAISE EXCEPTION 'chat compliance authority required'
      USING ERRCODE='42501', HINT='{"type":"forbidden"}';
  END IF;
  IF NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'feature.chat_compliance'), FALSE) THEN
    RAISE EXCEPTION 'chat compliance is disabled' USING ERRCODE='BZ195',
      HINT='{"type":"invalidArguments","detail":"compliance disabled"}';
  END IF;

  SELECT classification, retention_days, worm_mode, federated_room_id
    INTO v_old, v_ret, v_worm, v_room_id
    FROM public.chat_channels WHERE id = p_channel_id FOR UPDATE;
  IF v_old IS NULL THEN
    RAISE EXCEPTION 'channel % not found', p_channel_id
      USING ERRCODE='BZ195', HINT='{"type":"invalidArguments","detail":"channel not found"}';
  END IF;

  IF p_new IS DISTINCT FROM 'gxp' OR v_old <> 'regular' THEN
    RAISE EXCEPTION 'only a regular channel may be upgraded to gxp'
      USING ERRCODE='BZ195',
            HINT='{"type":"invalidArguments","detail":"only regular -> gxp is a valid transition"}';
  END IF;

  IF v_room_id IS NOT NULL THEN
    RAISE EXCEPTION 'a channel bound to a federated room cannot be classified gxp'
      USING ERRCODE='BZ210', HINT='{"type":"conflict","detail":"channel is bound to a federated room"}';
  END IF;

  IF v_ret IS NULL OR v_worm IS NULL THEN
    RAISE EXCEPTION 'gxp upgrade requires retention_days and worm_mode'
      USING ERRCODE='BZ195', HINT='{"type":"invalidArguments"}';
  END IF;

  v_until := now() + make_interval(days => v_ret);
  UPDATE public.chat_channels SET classification = 'gxp'
   WHERE id = p_channel_id AND classification='regular' AND federated_room_id IS NULL
     AND retention_days=v_ret AND worm_mode=v_worm AND public.rls_caller_is_privileged();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'chat classification changed'
      USING ERRCODE='BZ195', HINT='{"type":"invalidArguments"}';
  END IF;

  PERFORM chat_access_audit(p_admin_user_id, p_channel_id, 'classification.change', 'channel', p_channel_id,
    jsonb_build_object('classification', v_old), jsonb_build_object('classification', 'gxp'), NULL, NULL);

  -- Lock each physical object once in the same order as the Drive writers.
  -- Bind the exact attached revision. Other history and previews are outside
  -- the transition even if they live in this file.
  FOR v_chunk IN
    SELECT c.scope_key,c.sha256 FROM public.drive_chunks c
    JOIN (
      SELECT DISTINCT vc.scope_key,vc.chunk_sha256
        FROM public.chat_messages m
        JOIN public.chat_message_attachments a
          ON a.channel_id=m.channel_id AND a.message_id=m.id
        JOIN public.drive_file_versions v
          ON v.id=a.version_id AND v.file_node_id=a.file_node_id
        JOIN public.drive_version_chunks vc ON vc.version_id=v.id
       WHERE m.channel_id=p_channel_id AND vc.scope_key='g' AND vc.stream='content'
    ) attached ON (attached.scope_key,attached.chunk_sha256)=(c.scope_key,c.sha256)
    ORDER BY c.scope_key,c.sha256 FOR UPDATE OF c
  LOOP
    -- This separate statement sees acknowledgements committed during a
    -- lock wait. Only a GXP Drive content owner permits an Object Lock retry.
    SELECT p.mode,p.deadline INTO v_mode,v_drive_until
      FROM public.drive_worm_policy(v_chunk.scope_key,v_chunk.sha256) p;
    IF FOUND AND v_worm='compliance' AND v_mode IS DISTINCT FROM 'compliance' THEN
      RAISE EXCEPTION 'mixed retention policy unavailable'
        USING ERRCODE='BZ195', HINT='{"type":"invalidArguments"}';
    END IF;
    UPDATE public.drive_chunks c
       SET retain_until=greatest(c.retain_until,v_until,v_drive_until,
             CASE WHEN isfinite(c.worm_applied_until) THEN c.worm_applied_until END),
           worm_applied_until=CASE WHEN v_worm='compliance' AND v_mode='compliance'
                                   THEN NULL ELSE c.worm_applied_until END
     WHERE (c.scope_key,c.sha256)=(v_chunk.scope_key,v_chunk.sha256)
       AND c.scope_key='g' AND EXISTS (
         SELECT 1 FROM public.chat_message_attachments a
         JOIN public.chat_messages m ON m.id=a.message_id AND m.channel_id=a.channel_id
         JOIN public.drive_file_versions v ON v.id=a.version_id AND v.file_node_id=a.file_node_id
         JOIN public.drive_version_chunks vc ON vc.version_id=v.id AND vc.stream='content'
         WHERE a.channel_id=p_channel_id AND vc.scope_key=c.scope_key AND vc.chunk_sha256=c.sha256
       );
    IF NOT FOUND THEN
      RAISE EXCEPTION 'chat attachment retention changed'
        USING ERRCODE='BZ195', HINT='{"type":"invalidArguments"}';
    END IF;
  END LOOP;
END;
$$;

-- Source: sql/reducers/chat_message.sql

CREATE OR REPLACE FUNCTION chat_messages_page(
    p_user_id bigint, p_channel_id bigint, p_since_seq bigint,
    p_limit bigint, p_max_bytes bigint
) RETURNS TABLE(messages jsonb, replay_cursor bigint, has_more boolean)
SET search_path = pg_catalog, public AS $$
DECLARE
    v_actor text := NULLIF(current_setting('app.current_user_id', true), '');
    v_floor bigint;
    v_joined_at timestamptz;
    v_high_water bigint;
    v_rows refcursor;
    v_row chat_messages;
    v_item jsonb;
    v_items jsonb[] := '{}';
    v_bytes bigint := 3; -- JSON array brackets and the gateway's final newline
BEGIN
    -- Members can read one another's roster entries. Only the authenticated
    -- member's own history floor and channel head can authorize replay.
    IF p_user_id::text IS DISTINCT FROM v_actor
       AND (v_actor IS NOT NULL OR NOT public.rls_caller_is_privileged()) THEN
        RAISE EXCEPTION 'not a member of channel %', p_channel_id
            USING ERRCODE='BZ163', HINT='{"type":"forbidden"}';
    END IF;
    SELECT m.history_floor_seq, m.joined_at, c.change_seq INTO v_floor, v_joined_at, v_high_water
      FROM chat_channel_members m JOIN chat_channels c ON c.id = m.channel_id
     WHERE m.channel_id = p_channel_id AND m.user_id = p_user_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'not a member of channel %', p_channel_id
            USING ERRCODE='BZ163', HINT='{"type":"forbidden"}';
    END IF;
    -- Check the same snapshot as the page, after membership. Both NULL
    -- budgets select the legacy array-only chat_messages_since reader.
    IF (p_limit IS NOT NULL OR p_max_bytes IS NOT NULL) AND p_since_seq > v_high_water THEN
        RAISE EXCEPTION 'Cannot calculate changes'
            USING ERRCODE='BZ011', HINT='{"type":"cannotCalculateChanges"}';
    END IF;
    replay_cursor := COALESCE(p_since_seq, 0);
    has_more := false;
    -- NULL selects the latest top-level timeline window for a replacement snapshot.
    -- Separate keyset scans keep both directions on the channel/seq index.
    IF p_since_seq IS NULL THEN
        -- Exclude replies to visible parents before applying the page limit.
        -- A reply to a hidden parent is a standalone timeline entry.
        OPEN v_rows FOR SELECT m.* FROM chat_messages m
         WHERE m.channel_id = p_channel_id
           AND m.seq > COALESCE(v_floor, 0)
           AND (v_floor IS NULL OR m.created_at >= v_joined_at)
           AND (m.parent_message_id IS NULL OR NOT EXISTS (
               SELECT 1 FROM chat_messages parent
                WHERE parent.id = m.parent_message_id AND parent.channel_id = p_channel_id
                  AND parent.seq > COALESCE(v_floor, 0)
                  AND (v_floor IS NULL OR parent.created_at >= v_joined_at)))
         ORDER BY m.seq DESC LIMIT p_limit + 1;
    ELSE
        OPEN v_rows FOR SELECT m.* FROM chat_messages m
         WHERE m.channel_id = p_channel_id AND m.seq > p_since_seq
           -- GUEST_HISTORY_FLOOR: chat_messages_page
           AND m.seq > COALESCE(v_floor, 0)
           AND (v_floor IS NULL OR m.created_at >= v_joined_at)
         ORDER BY m.seq LIMIT p_limit + 1;
    END IF;
    LOOP
        FETCH NEXT FROM v_rows INTO v_row;
        EXIT WHEN NOT FOUND;
        IF cardinality(v_items) >= p_limit THEN
            has_more := true;
            EXIT;
        END IF;
        v_item := chat_message_to_json(v_row, p_user_id);
        -- Snapshot replies are already known to have no visible parent.
        IF v_row.parent_message_id IS NOT NULL AND (p_since_seq IS NULL OR NOT EXISTS (
            SELECT 1 FROM chat_messages parent
             WHERE parent.id = v_row.parent_message_id AND parent.channel_id = p_channel_id
               AND parent.seq > COALESCE(v_floor, 0)
               AND (v_floor IS NULL OR parent.created_at >= v_joined_at))) THEN
            v_item := v_item || jsonb_build_object('parentMessageId', NULL, 'parentUnavailable', true);
        END IF;
        IF p_max_bytes IS NOT NULL THEN
            -- jsonb::text separates array items with a comma and a space.
            v_bytes := v_bytes + octet_length(v_item::text) +
                       CASE WHEN cardinality(v_items) > 0 THEN 2 ELSE 0 END;
            IF v_bytes > p_max_bytes THEN
                has_more := true;
                EXIT;
            END IF;
        END IF;
        v_items := array_append(v_items, v_item);
        replay_cursor := GREATEST(replay_cursor, v_row.seq);
    END LOOP;
    CLOSE v_rows;
    IF NOT has_more AND p_since_seq IS NOT NULL THEN
        replay_cursor := v_high_water;
    END IF;
    messages := to_jsonb(v_items);
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql STABLE;

-- Source: sql/reducers/clear_captions_if_unchanged.sql

CREATE OR REPLACE FUNCTION public.clear_captions_if_unchanged(
    p_meeting_id bigint, p_room_name uuid, p_captions_since text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
    v_since timestamptz;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    IF p_captions_since IS NOT NULL THEN
        IF NOT pg_input_is_valid(p_captions_since, 'timestamptz') THEN
            RETURN false;
        END IF;
        v_since := p_captions_since::timestamptz;
        IF NOT isfinite(v_since) OR v_since >= statement_timestamp() - interval '60 seconds' THEN
            RETURN false;
        END IF;
    END IF;
    UPDATE meetings
       SET settings = jsonb_set(settings, '{captionsOn}', 'false')
     WHERE id = p_meeting_id AND room_name = p_room_name
       AND settings->'captionsOn' = 'true'::jsonb
       AND settings->>'captionsSince' IS NOT DISTINCT FROM p_captions_since;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM notify_meet_state(p_meeting_id, 'captions_state',
        jsonb_build_object('on', false, 'botIdentity', 'cc:' || p_meeting_id));
    RETURN true;
END;
$$;

-- Source: sql/reducers/drain_outbound_hot.sql

CREATE OR REPLACE FUNCTION public.drain_outbound_hot() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
BEGIN
  WITH drained AS (
    DELETE FROM public.outbound_queue_hot RETURNING *
  )
  INSERT INTO public.outbound_queue SELECT * FROM drained;
END;
$$;

-- Source: sql/reducers/drive_bound_chunk_size_matches.sql

CREATE OR REPLACE FUNCTION public.drive_bound_chunk_size_matches(
  p_user_id bigint, p_space_id bigint, p_file_node_id bigint, p_acl_epoch bigint,
  p_scope_key text, p_sha256 text, p_size_bytes bigint
) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1
      FROM public.drive_upload_authorizations ua
      JOIN public.drive_spaces s ON s.id = ua.space_id
      JOIN public.drive_acl_generations g ON g.space_id = s.id AND g.epoch = ua.acl_epoch
      JOIN public.drive_nodes n ON n.space_id = s.id AND n.id = ua.target_node_id
      JOIN public.drive_chunks ch ON ch.scope_key = ua.scope_key AND ch.sha256 = ua.sha256
     WHERE p_user_id::text = current_setting('app.current_user_id', true)
       AND ua.user_id = p_user_id AND ua.space_id = p_space_id
       AND ua.target_node_id = p_file_node_id AND ua.acl_epoch = p_acl_epoch
       AND ua.expires_at > now() AND s.acl_mode = 'acl'
       AND ua.scope_key = p_scope_key AND ua.sha256 = p_sha256
       AND ua.scope_key = CASE WHEN s.classification = 'regular' THEN 'g' ELSE 's' || s.id END
       AND n.kind = 'file' AND n.deleted_at IS NULL AND n.purged_at IS NULL
       AND NOT public.is_guest_account(p_user_id)
       AND public.drive_runtime_has_node_capability(p_user_id, n.id, 'modify_content')
       AND ch.size_bytes = p_size_bytes
  )
$$;

-- Source: sql/reducers/drive_branch_resolve.sql

CREATE OR REPLACE FUNCTION drive_branch_resolve(
  p_user_id BIGINT, p_branch_id BIGINT, p_verb TEXT, p_new_name TEXT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_space_id BIGINT;
  v_branch drive_file_branches%ROWTYPE;
  v_main_head BIGINT;
  v_holder_id BIGINT;
  v_retention_days INT; v_new_created_at TIMESTAMPTZ;
  v_scope_key TEXT; v_shas TEXT[];
  v_node_parent BIGINT; v_node_name TEXT; v_node_space BIGINT;
  v_is_admin BOOLEAN; v_has_fa BOOLEAN;
  v_head drive_file_versions%ROWTYPE;
  v_new_id BIGINT; v_new_node_id BIGINT; v_kept_node_id BIGINT;
  v_ext TEXT; v_base_name TEXT; v_stem TEXT; v_candidate TEXT; v_n INT;
BEGIN
  IF p_verb NOT IN ('ff','adopt','keep_both','discard') THEN
    RAISE EXCEPTION 'unknown resolve verb' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"verb must be ff|adopt|keep_both|discard"}';
  END IF;

  SELECT b.space_id INTO v_space_id FROM public.drive_file_branches b
   WHERE b.id = p_branch_id AND public.drive_user_has_space_access(p_user_id,b.space_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);
  SELECT * INTO v_branch FROM public.drive_file_branches
   WHERE id = p_branch_id AND space_id = v_space_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(
    p_user_id,v_branch.file_node_id,'modify_content');
  IF v_branch.status NOT IN ('open','review') THEN
    RAISE EXCEPTION 'branch is closed' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"branch is no longer open"}';
  END IF;

  -- Authorization matrix (locked, §5.2/§5.5): manager or subtree folder-admin
  -- may always resolve; the branch creator may resolve their OWN branch only
  -- when no folder admin is set anywhere on the file's ancestor chain.
  v_is_admin := public.drive_runtime_has_node_capability(
                  p_user_id,v_branch.file_node_id,'manage_acl');
  v_has_fa   := EXISTS (
    SELECT 1
      FROM drive_node_closure c
      JOIN drive_folder_admins fa
        ON fa.space_id = c.space_id AND fa.node_id = c.ancestor_id
     WHERE c.space_id = v_branch.space_id
       AND c.descendant_id = v_branch.file_node_id)
    OR EXISTS (
      SELECT 1
        FROM public.drive_node_closure c
        JOIN public.drive_acl_grants g
          ON g.space_id=c.space_id AND g.node_id=c.ancestor_id
       WHERE c.space_id=v_branch.space_id
         AND c.descendant_id=v_branch.file_node_id
         AND g.state='active' AND 'manage_acl'=ANY(g.capabilities)
         AND (g.starts_at IS NULL OR g.starts_at<=now())
         AND (g.expires_at IS NULL OR g.expires_at>now()));
  IF NOT (v_is_admin OR (v_branch.created_by = p_user_id AND NOT v_has_fa)) THEN
    RAISE EXCEPTION 'insufficient role to resolve this branch' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"manager, subtree folder-admin, or the branch creator (when no folder admin is set) may resolve"}';
  END IF;

  SELECT f.head_version_id, CASE WHEN s.classification = 'gxp' THEN s.retention_days END
    INTO v_main_head, v_retention_days
    FROM public.drive_files f
    JOIN public.drive_nodes n ON n.id = f.node_id AND n.space_id = f.space_id
    JOIN public.drive_spaces s ON s.id = f.space_id
   WHERE f.node_id = v_branch.file_node_id AND f.space_id = v_space_id FOR UPDATE OF f;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;

  -- Checkout acquisition and escalation lock the file above. Read separately
  -- under the SELECT policy because the UPDATE policy hides other holders.
  IF p_verb IN ('ff','adopt') THEN
    SELECT l.user_id INTO v_holder_id FROM public.drive_file_locks l
     WHERE l.space_id = v_space_id AND l.node_id = v_branch.file_node_id
       AND l.branch_id IS NULL AND l.mode = 'hard'
       AND l.user_id <> p_user_id AND l.expires_at > now();
    IF FOUND THEN
      RAISE EXCEPTION 'file checked out by another user' USING ERRCODE='BZ149',
        HINT=json_build_object('type','locked','detail','file is checked out',
                               'holderId', v_holder_id)::text;
    END IF;
  END IF;

  SELECT * INTO v_head FROM public.drive_file_versions
   WHERE id = v_branch.head_version_id AND space_id = v_space_id
     AND file_node_id = v_branch.file_node_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch head not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch head not found"}';
  END IF;

  CASE p_verb
  WHEN 'ff' THEN
    IF v_main_head IS DISTINCT FROM v_branch.forked_from_version_id THEN
      RAISE EXCEPTION 'main moved since fork' USING ERRCODE='BZ150',
        HINT='{"type":"branchError","detail":"fast-forward not possible: main has moved"}';
    END IF;
    UPDATE drive_files SET head_version_id = v_branch.head_version_id,
           size_bytes = v_head.size_bytes, content_type = v_head.content_type
     WHERE node_id = v_branch.file_node_id AND space_id = v_space_id;

  WHEN 'adopt' THEN
    IF NOT drive_space_quota_charge(v_branch.space_id, v_head.size_bytes) THEN
      RAISE EXCEPTION 'space quota exceeded' USING ERRCODE='BZ148',
        HINT='{"type":"overQuota","detail":"space quota exceeded"}';
    END IF;
    INSERT INTO drive_file_versions (file_node_id, space_id, parent_version_id,
        merged_from_version_id, branch_id, content_sha256, size_bytes, chunk_size,
        content_type, author_user_id, device_label, note)
    VALUES (v_branch.file_node_id, v_branch.space_id, v_main_head, v_branch.head_version_id,
        NULL, v_head.content_sha256, v_head.size_bytes, v_head.chunk_size,
        v_head.content_type, p_user_id, 'resolve', 'merge: ' || v_branch.name)
    RETURNING id, created_at INTO v_new_id, v_new_created_at;
    -- Refcount triggers lock each object. Preserve ordinals but acquire
    -- those locks in the same key order as policy upgrades across spaces.
    INSERT INTO drive_version_chunks (version_id, stream, ordinal, scope_key, chunk_sha256)
    SELECT v_new_id, stream, ordinal, scope_key, chunk_sha256
      FROM drive_version_chunks WHERE version_id = v_head.id
     ORDER BY scope_key,chunk_sha256,stream,ordinal;
    UPDATE drive_files SET head_version_id = v_new_id, size_bytes = v_head.size_bytes,
           content_type = v_head.content_type
     WHERE node_id = v_branch.file_node_id AND space_id = v_space_id;

  WHEN 'keep_both' THEN
    -- The sibling inherits the original file's current parent. Re-read that
    -- placement under the same structural lock used by move/create so a
    -- concurrent reparent cannot leave the new node outside closure.
    SELECT n.space_id, n.parent_id, n.name
      INTO v_node_space, v_node_parent, v_node_name
      FROM drive_nodes n
     WHERE n.id = v_branch.file_node_id AND n.space_id = v_space_id
     FOR UPDATE;
    IF (v_node_parent IS NULL AND NOT public.drive_runtime_has_space_root_capability(
          p_user_id,v_node_space,'create_child'))
       OR (v_node_parent IS NOT NULL AND NOT public.drive_runtime_has_node_capability(
          p_user_id,v_node_parent,'create_child')) THEN
      RAISE EXCEPTION 'keep-both destination not found' USING ERRCODE='BZ139',
        HINT='{"type":"notFound","detail":"keep-both destination not found"}';
    END IF;
    IF NOT drive_space_quota_charge(v_branch.space_id, v_head.size_bytes) THEN
      RAISE EXCEPTION 'space quota exceeded' USING ERRCODE='BZ148',
        HINT='{"type":"overQuota","detail":"space quota exceeded"}';
    END IF;
    v_ext := CASE WHEN position('.' IN v_node_name) > 0
                  THEN '.' || reverse(split_part(reverse(v_node_name), '.', 1)) ELSE '' END;
    v_base_name := CASE WHEN v_ext <> '' THEN left(v_node_name, length(v_node_name) - length(v_ext))
                        ELSE v_node_name END;
    v_stem := COALESCE(NULLIF(btrim(p_new_name), ''), v_base_name || ' — ' || v_branch.name);
    v_n := 1; v_candidate := v_stem || v_ext;
    WHILE EXISTS (SELECT 1 FROM drive_nodes n2
                   WHERE n2.space_id = v_node_space
                     AND n2.parent_id IS NOT DISTINCT FROM v_node_parent
                     AND n2.deleted_at IS NULL
                     AND lower(n2.name) = lower(v_candidate)) LOOP
      v_n := v_n + 1;
      v_candidate := v_stem || ' -' || v_n || v_ext;   -- G4, case-insensitive (LR-7), never BZ147
    END LOOP;

    INSERT INTO drive_nodes (space_id, parent_id, kind, name, created_by)
    VALUES (v_node_space, v_node_parent, 'file', v_candidate, p_user_id)
    RETURNING id INTO v_new_node_id;
    PERFORM drive_closure_insert_node(v_node_space, v_new_node_id, v_node_parent);
    INSERT INTO drive_files (node_id, space_id, size_bytes, content_type)
    VALUES (v_new_node_id, v_node_space, v_head.size_bytes, v_head.content_type);
    INSERT INTO drive_file_versions (file_node_id, space_id, parent_version_id,
        merged_from_version_id, branch_id, content_sha256, size_bytes, chunk_size,
        content_type, author_user_id, device_label, note)
    VALUES (v_new_node_id, v_node_space, NULL, v_branch.head_version_id, NULL,
        v_head.content_sha256, v_head.size_bytes, v_head.chunk_size,
        v_head.content_type, p_user_id, 'resolve', 'kept both: ' || v_branch.name)
    RETURNING id, created_at INTO v_new_id, v_new_created_at;
    INSERT INTO drive_version_chunks (version_id, stream, ordinal, scope_key, chunk_sha256)
    SELECT v_new_id, stream, ordinal, scope_key, chunk_sha256
      FROM drive_version_chunks WHERE version_id = v_head.id
     ORDER BY scope_key,chunk_sha256,stream,ordinal;
    UPDATE drive_files SET head_version_id = v_new_id
     WHERE node_id = v_new_node_id AND space_id = v_space_id;
    v_kept_node_id := v_new_node_id;
    PERFORM drive_notify_change(v_branch.space_id, v_new_node_id, 'create');

  WHEN 'discard' THEN
    NULL;   -- status flip below is everything
  END CASE;

  -- Adopt and keep_both start a new WORM window. Use the copied content's
  -- actual scope since a space can be upgraded after the branch was saved.
  IF v_new_id IS NOT NULL AND v_retention_days IS NOT NULL THEN
    FOR v_scope_key, v_shas IN
      SELECT vc.scope_key, array_agg(DISTINCT vc.chunk_sha256)
        FROM public.drive_version_chunks vc
       WHERE vc.version_id = v_new_id AND vc.stream = 'content'
       GROUP BY vc.scope_key
    LOOP
      IF v_scope_key NOT IN ('g', 's' || v_space_id) THEN
        RAISE EXCEPTION 'invalid branch chunk scope' USING ERRCODE='BZ150',
          HINT='{"type":"branchError","detail":"content chunk belongs to another space"}';
      END IF;
      PERFORM public.drive_chunks_extend_retention(
        v_scope_key, v_shas, v_new_created_at + make_interval(days => v_retention_days));
    END LOOP;
    IF NOT FOUND AND v_head.size_bytes > 0 THEN
      RAISE EXCEPTION 'missing branch content' USING ERRCODE='BZ150',
        HINT='{"type":"branchError","detail":"missing content manifest"}';
    END IF;
  END IF;

  UPDATE drive_file_branches SET status = CASE WHEN p_verb = 'discard' THEN 'discarded' ELSE 'merged' END,
         resolved_by = p_user_id, resolved_at = now() WHERE id = p_branch_id AND space_id = v_space_id;
  PERFORM drive_notify_change(v_branch.space_id, v_branch.file_node_id, 'update');
  IF p_verb = 'keep_both' THEN
    PERFORM drive_access_audit(p_user_id, v_branch.space_id, 'node.create', 'node', v_new_node_id,
      NULL, jsonb_build_object('name', v_candidate, 'kind', 'file', 'parentId', v_node_parent),
      NULL, 'keep-both');
  END IF;
  PERFORM drive_access_audit(p_user_id, v_branch.space_id,
          CASE WHEN p_verb = 'discard' THEN 'branch.discard' ELSE 'branch.merge' END,
          'branch', p_branch_id, NULL, jsonb_build_object('verb', p_verb, 'name', v_branch.name), NULL, NULL);

  RETURN jsonb_build_object('verb', p_verb,
    'headVersionId', (SELECT head_version_id FROM drive_files
                       WHERE node_id = v_branch.file_node_id AND space_id = v_space_id),
    'newNodeId', v_kept_node_id);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- Source: sql/reducers/drive_file_lock.sql

CREATE OR REPLACE FUNCTION public.drive_file_lock(
  p_user_id      bigint,
  p_node_id      bigint,
  p_mode         text    DEFAULT 'soft',
  p_branch_id    bigint  DEFAULT NULL,
  p_version_id   bigint  DEFAULT NULL,
  p_device_label text    DEFAULT NULL,
  p_ttl_minutes  int     DEFAULT 480
) RETURNS jsonb
SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_space_id bigint; v_ttl int; v_existing drive_file_locks%ROWTYPE;
  v_version_id bigint; v_fresh boolean := false; v_effective_mode text; v_ok boolean;
BEGIN
  IF p_mode NOT IN ('soft','hard') THEN
    RAISE EXCEPTION 'invalid lock mode' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"mode must be soft or hard"}';
  END IF;
  v_ttl := LEAST(GREATEST(COALESCE(p_ttl_minutes, 480), 5), 1440);

  SELECT n.space_id INTO v_space_id FROM drive_nodes n
   WHERE n.id = p_node_id AND n.kind = 'file' AND n.deleted_at IS NULL;
  IF v_space_id IS NULL THEN
    RAISE EXCEPTION 'not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(p_user_id,p_node_id,'modify_content');
  PERFORM public.drive_tree_lock(v_space_id);
  PERFORM public.drive_require_node_mutation_capability(
    p_user_id,p_node_id,'modify_content');
  PERFORM 1 FROM public.drive_files f JOIN public.drive_nodes n ON n.id = f.node_id
   WHERE f.node_id = p_node_id AND f.space_id = v_space_id AND n.space_id = v_space_id
     AND n.deleted_at IS NULL AND n.purged_at IS NULL
   FOR UPDATE OF f;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  IF p_branch_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM drive_file_branches b
       WHERE b.id = p_branch_id AND b.file_node_id = p_node_id AND b.status IN ('open','review')) THEN
    RAISE EXCEPTION 'unknown branch' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"branch not open on this file"}';
  END IF;

  -- An explicit checkout may name an older revision of this file.
  -- The file and its tree are locked above, as in drive_file_put_version.
  IF p_version_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.drive_file_versions v
     WHERE v.id = p_version_id AND v.file_node_id = p_node_id
       AND v.space_id = v_space_id
  ) THEN
    RAISE EXCEPTION 'version does not belong to this file' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"versionId must belong to this file"}';
  END IF;

  v_version_id := COALESCE(p_version_id,
    (SELECT COALESCE(b.head_version_id, f.head_version_id)
       FROM drive_files f LEFT JOIN drive_file_branches b ON b.id = p_branch_id
      WHERE f.node_id = p_node_id));
  IF v_version_id IS NULL THEN
    RAISE EXCEPTION 'file has no version to lock' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"file has no saved version yet"}';
  END IF;

  SELECT * INTO v_existing FROM drive_file_locks WHERE node_id = p_node_id;

  IF FOUND AND v_existing.user_id <> p_user_id AND v_existing.expires_at > now() THEN
    RETURN jsonb_build_object('status','held','holderId',v_existing.user_id,
      'mode',v_existing.mode,'since',v_existing.acquired_at,'expiresAt',v_existing.expires_at,
      'branchId',v_existing.branch_id);
  END IF;

  IF FOUND AND v_existing.user_id <> p_user_id THEN          -- expired: takeover
    DELETE FROM drive_file_locks WHERE node_id = p_node_id;
    v_fresh := true;
  ELSIF NOT FOUND THEN
    v_fresh := true;
  END IF;

  -- Same-holder re-acquire (AUTOPLAN batch-3 #2, supersedes batch-1 #8's
  -- literal "renew expires_at only"): ALWAYS renew + refresh branch/version/
  -- device_label; mode may only ESCALATE. soft->hard is a fresh checkout
  -- (audited like an acquire); hard + p_mode='soft' keeps 'hard' and just
  -- renews -- never a silent downgrade. The response always carries the
  -- EFFECTIVE mode.
  IF NOT v_fresh AND v_existing.mode = 'soft' AND p_mode = 'hard' THEN
    v_fresh := true;   -- escalation: audited exactly like a fresh acquire
  END IF;
  v_effective_mode := CASE
    WHEN v_fresh THEN p_mode
    WHEN v_existing.mode = 'hard' THEN 'hard'
    ELSE p_mode
  END;

  INSERT INTO drive_file_locks (node_id, space_id, user_id, branch_id, version_id,
                                device_label, mode, acquired_at, expires_at)
  VALUES (p_node_id, v_space_id, p_user_id, p_branch_id, v_version_id,
          p_device_label, v_effective_mode,
          CASE WHEN v_fresh THEN now() ELSE v_existing.acquired_at END,
          now() + make_interval(mins => v_ttl))
  ON CONFLICT (node_id) DO UPDATE SET
      mode = v_effective_mode, branch_id = EXCLUDED.branch_id,
      version_id = EXCLUDED.version_id, device_label = EXCLUDED.device_label,
      expires_at = EXCLUDED.expires_at
    WHERE drive_file_locks.user_id = p_user_id
  RETURNING true INTO v_ok;
  IF NOT v_ok THEN
    -- Defense in depth: under the FOR UPDATE serialization above this arm is
    -- unreachable, but never silently succeed if it somehow is (batch-1 #1).
    SELECT * INTO v_existing FROM drive_file_locks WHERE node_id = p_node_id;
    RETURN jsonb_build_object('status','held','holderId',v_existing.user_id,
      'mode',v_existing.mode,'since',v_existing.acquired_at,'expiresAt',v_existing.expires_at,
      'branchId',v_existing.branch_id);
  END IF;

  IF v_fresh THEN
    PERFORM drive_access_audit(p_user_id, v_space_id, 'lock.acquire', 'node', p_node_id,
      NULL, jsonb_build_object('mode', v_effective_mode, 'branchId', p_branch_id), NULL, NULL);
    PERFORM app_notify('drive', json_build_object('spaceId', v_space_id,
      'kind', 'lock', 'nodeId', p_node_id)::text);             -- presence nudge, not journaled
  END IF;
  RETURN jsonb_build_object('status', CASE WHEN v_fresh THEN 'acquired' ELSE 'renewed' END,
    'expiresAt', now() + make_interval(mins => v_ttl), 'mode', v_effective_mode);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_file_put_version.sql

CREATE OR REPLACE FUNCTION public.drive_file_put_version(
  p_user_id        BIGINT,
  p_file_node_id   BIGINT,
  p_content_sha256 TEXT,
  p_size           BIGINT,
  p_content_type   TEXT,
  p_base_version_id BIGINT,
  p_manifest       JSONB,
  p_note           TEXT,
  p_device_label   TEXT,
  p_branch_id      BIGINT DEFAULT NULL
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_space  BIGINT; v_class TEXT; v_ret INT; v_acl_mode TEXT; v_acl_epoch BIGINT;
  v_scope  TEXT;   v_policy JSONB;
  v_vid    BIGINT; v_conflict BOOLEAN := FALSE;
  v_n      INT;
  v_branch drive_file_branches%ROWTYPE;
  v_ref_head BIGINT;
  v_lock_mode TEXT; v_holder_id BIGINT;
  v_force_branch BOOLEAN := FALSE;
  v_auto_branch_id BIGINT;
  v_bname TEXT; v_candidate TEXT; v_bn INT;
  v_saved_size bigint; v_saved_at timestamptz;
  v_key record;
BEGIN
  -- A readable chunk can prove possession independently of an upload.
  -- It cannot authorize attributing a save to a different app actor.
  IF current_user = 'setjoin_app' AND (p_user_id IS NULL OR
     p_user_id::text IS DISTINCT FROM current_setting('app.current_user_id',true)) THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE='42501';
  END IF;

  -- The first lookup only identifies the tree. Re-read the file and ACL
  -- generation under that reservation before locking any ref or checkout.
  SELECT n.space_id INTO v_space FROM public.drive_nodes n
   WHERE n.id = p_file_node_id AND n.kind = 'file' AND n.deleted_at IS NULL
     AND public.drive_user_has_space_access(p_user_id,n.space_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT n.space_id,s.classification,s.retention_days,s.acl_mode,g.epoch,
         CASE WHEN s.classification = 'regular' THEN 'g' ELSE 's' || s.id END
    INTO v_space,v_class,v_ret,v_acl_mode,v_acl_epoch,v_scope
    FROM drive_nodes n JOIN drive_spaces s ON s.id=n.space_id
    JOIN drive_acl_generations g ON g.space_id=s.id
   WHERE n.id = p_file_node_id AND n.space_id = v_space
     AND n.kind = 'file' AND n.deleted_at IS NULL;
  IF v_space IS NULL THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  PERFORM public.drive_require_node_mutation_capability(
    p_user_id,p_file_node_id,'modify_content');
  IF v_acl_mode='acl' THEN
    SELECT epoch INTO v_acl_epoch FROM public.drive_acl_generations
     WHERE space_id=v_space;
  END IF;
  -- Chat A2 Task 5b (DES-009 D4, BZ175): a node already referenced by
  -- chat_message_attachments is an immutable point-in-time chat record — no
  -- new versions via the Drive app (checked before any manifest/quota work).
  -- Meet B2 Task 3 parity: a node referenced by meeting_recordings is an
  -- immutable point-in-time meeting record — same guard, same code.
  IF EXISTS (SELECT 1 FROM chat_message_attachments WHERE file_node_id = p_file_node_id)
     OR EXISTS (SELECT 1 FROM meeting_recordings WHERE file_node_id = p_file_node_id) THEN
    RAISE EXCEPTION 'immutable record via Drive' USING ERRCODE='BZ175',
      HINT='{"type":"forbidden","detail":"chat attachments and meeting recordings are immutable point-in-time records"}';
  END IF;
  IF (p_content_sha256 ~ '^[0-9a-f]{64}$') IS NOT TRUE OR p_size IS NULL OR p_size < 0 THEN
    RAISE EXCEPTION 'invalid version arguments' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"bad content_sha256 or size"}';
  END IF;

  -- (a) Serialize saves on the target ref before comparing its head.
  -- Checkouts, including soft-to-hard escalations, lock drive_files FOR UPDATE.
  IF p_branch_id IS NOT NULL THEN
    -- Match drive_branch_resolve's branch-then-file order. NO KEY UPDATE
    -- permits the checkout's foreign key check while we wait on its file.
    SELECT * INTO v_branch FROM drive_file_branches
     WHERE id = p_branch_id AND file_node_id = p_file_node_id AND space_id = v_space
     FOR NO KEY UPDATE;
    IF NOT FOUND OR v_branch.status NOT IN ('open','review') THEN
      RAISE EXCEPTION 'branch not open' USING ERRCODE='BZ150',
        HINT='{"type":"branchError","detail":"branch is not open on this file"}';
    END IF;
    v_ref_head := v_branch.head_version_id;
    -- Other branches can save concurrently. An in-flight checkout must
    -- finish before the next statement takes its snapshot of the lock.
    PERFORM 1 FROM drive_files
     WHERE node_id = p_file_node_id AND space_id = v_space FOR KEY SHARE;
  ELSE
    SELECT head_version_id INTO v_ref_head FROM drive_files
     WHERE node_id = p_file_node_id AND space_id = v_space FOR UPDATE;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;

  -- (b) The ref is locked above. Read the checkout under its SELECT policy.
  -- FOR UPDATE would restrict the read to the holder's own checkout.
  SELECT mode, user_id INTO v_lock_mode, v_holder_id FROM drive_file_locks
   WHERE space_id = v_space AND node_id = p_file_node_id
     AND user_id <> p_user_id AND expires_at > now()
     AND branch_id IS NOT DISTINCT FROM p_branch_id;
  IF FOUND THEN
    IF v_lock_mode = 'hard' THEN
      RAISE EXCEPTION 'file checked out by another user' USING ERRCODE='BZ149',
        HINT=json_build_object('type','locked','detail','file is checked out',
                               'holderId', v_holder_id)::text;
    END IF;
    v_force_branch := TRUE;   -- soft: allow-but-auto-branch, even from a current base
  END IF;

  -- A stale base may fork, but only within this file. The tree lock also
  -- serializes prune, so the base cannot disappear before the insert.
  IF p_base_version_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.drive_file_versions v
     WHERE v.id = p_base_version_id AND v.file_node_id = p_file_node_id
       AND v.space_id = v_space
  ) THEN
    RAISE EXCEPTION 'base version does not belong to this file' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"baseVersionId must belong to this file"}';
  END IF;

  -- Prefer an exact save to the requested ref. Pruning a former head
  -- clears conflict_of. The automatic branch pins its fork point, which
  -- identifies its original save even after the branch itself advances.
  SELECT v.id, v.branch_id, v.conflict_of IS NOT NULL OR b.id IS NOT NULL,
         v.size_bytes,v.created_at
    INTO v_vid, v_auto_branch_id, v_conflict,v_saved_size,v_saved_at
    FROM drive_file_versions v
    LEFT JOIN drive_file_branches b
      ON b.id = v.branch_id AND b.auto_created AND b.created_by = p_user_id
     AND b.space_id = v_space AND b.file_node_id = p_file_node_id
     AND b.forked_from_version_id = v.parent_version_id
   WHERE v.space_id = v_space AND v.file_node_id = p_file_node_id
     AND v.author_user_id = p_user_id AND v.content_sha256 = p_content_sha256
     AND ((v.branch_id IS NOT DISTINCT FROM p_branch_id
           AND v.parent_version_id IS NOT DISTINCT FROM p_base_version_id)
       OR (b.id IS NOT NULL
           AND b.conflict_source_branch_id IS NOT DISTINCT FROM p_branch_id
           -- Older rows have no source marker. Only the historical
           -- main-ref retry with an explicit parent can match them.
           AND CASE WHEN b.conflict_base_omitted IS TRUE
                    THEN p_base_version_id IS NULL
                    ELSE v.parent_version_id = p_base_version_id END))
   ORDER BY (v.branch_id IS NOT DISTINCT FROM p_branch_id) DESC, v.id
   LIMIT 1;
  IF FOUND THEN
    -- A pre-upgrade receipt can still refer to global chunks. Recover an
    -- active window from that exact version, never the retry's manifest or
    -- the current time. Do not reopen an expired, acknowledged version.
    IF v_class='gxp' AND v_saved_at+make_interval(days=>v_ret)>now() THEN
      FOR v_key IN
        SELECT vc.scope_key,array_agg(DISTINCT vc.chunk_sha256 ORDER BY vc.chunk_sha256) AS shas
          FROM public.drive_version_chunks vc
          JOIN public.drive_chunks c ON c.scope_key=vc.scope_key AND c.sha256=vc.chunk_sha256
         WHERE vc.version_id=v_vid AND vc.stream='content' AND vc.scope_key IN ('g',v_scope)
           AND (c.retain_until IS NULL OR c.retain_until<v_saved_at+make_interval(days=>v_ret))
         GROUP BY vc.scope_key ORDER BY vc.scope_key
      LOOP
        PERFORM public.drive_chunks_extend_retention(
          v_key.scope_key,v_key.shas,v_saved_at+make_interval(days=>v_ret));
      END LOOP;
    END IF;
    RETURN jsonb_build_object('versionId', v_vid,
      'conflict', v_conflict,
      'branchId', v_auto_branch_id,
      'headVersionId', (SELECT head_version_id FROM drive_files
                         WHERE node_id = p_file_node_id AND space_id = v_space),
      'replayed', true, 'wormPending', v_class='gxp' AND v_saved_size>0);
  END IF;

  -- Manifest shape (BZ141): array of {sha256,size}; Σsize = p_size; every chunk
  -- exactly 4 MiB except the last; 0-byte file = empty manifest.
  IF p_manifest IS NULL OR jsonb_typeof(p_manifest) <> 'array' THEN
    RAISE EXCEPTION 'manifest must be an array' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"manifest must be an array"}';
  END IF;
  v_n := jsonb_array_length(p_manifest);
  -- The file size fixes the count and the last chunk's length. Reject an
  -- impossible count before expanding the array, then validate before casting.
  IF v_n <> (CASE WHEN p_size = 0 THEN 0 ELSE 1 + (p_size - 1) / 4194304 END) THEN
    RAISE EXCEPTION 'manifest sizes disagree with size' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"manifest chunk sizes must sum to size"}';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_manifest) WITH ORDINALITY AS m(c, ord)
              WHERE (c->>'sha256' ~ '^[0-9a-f]{64}$') IS NOT TRUE
                 OR CASE WHEN pg_input_is_valid(c->>'size', 'bigint')
                         THEN (c->>'size')::bigint END IS DISTINCT FROM
                    CASE WHEN ord < v_n THEN 4194304 ELSE p_size - (ord - 1) * 4194304 END) THEN
    RAISE EXCEPTION 'bad manifest chunk' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"every chunk must be 4 MiB except the last"}';
  END IF;

  -- Anti-oracle proof (I-4, BZ144): claim by this user in THIS space scope, or
  -- already referenced by a version the exact download capability exposes.
  -- The non-ACL claim branch preserves legacy/bound-space compatibility;
  -- ACL mode requires the target+epoch authorization minted by chunk PUT.
  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_manifest) AS m(c)
    WHERE NOT EXISTS (
      SELECT 1 FROM drive_upload_claims uc
       WHERE v_acl_mode<>'acl' AND uc.scope_key=v_scope
         AND uc.sha256=m.c->>'sha256' AND uc.user_id=p_user_id
      UNION ALL
      SELECT 1 FROM drive_upload_authorizations ua
       WHERE v_acl_mode='acl' AND ua.scope_key=v_scope
         AND ua.sha256=m.c->>'sha256' AND ua.user_id=p_user_id
         AND ua.space_id=v_space AND ua.target_node_id=p_file_node_id
         AND ua.acl_epoch=v_acl_epoch AND ua.expires_at>now()
    )
      AND NOT EXISTS (SELECT 1 FROM drive_version_chunks vc
                       JOIN drive_file_versions fv ON fv.id = vc.version_id
                      WHERE vc.scope_key = v_scope AND vc.chunk_sha256 = m.c->>'sha256'
                        AND public.drive_runtime_has_node_capability(
                              p_user_id,fv.file_node_id,'download'))) THEN
    RAISE EXCEPTION 'manifest chunk not proven' USING ERRCODE='BZ144',
      HINT='{"type":"chunkNotProven","detail":"chunk not uploaded by you and not readable by you"}';
  END IF;

  -- Check every occurrence after proof so an unproven digest cannot be
  -- used to probe registered lengths. If RLS hides the chunk after another
  -- space consumes the claim, recheck the exact ACL upload binding. A
  -- visible mismatch is final. Leave chunk locking to the trigger.
  IF EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_manifest) AS m(c)
     WHERE COALESCE(
       (SELECT ch.size_bytes = (m.c->>'size')::bigint FROM public.drive_chunks ch
         WHERE ch.scope_key = v_scope AND ch.sha256 = m.c->>'sha256'),
       v_acl_mode = 'acl' AND public.drive_bound_chunk_size_matches(
         p_user_id, v_space, p_file_node_id, v_acl_epoch,
         v_scope, m.c->>'sha256', (m.c->>'size')::bigint)
     ) IS NOT TRUE
  ) THEN
    RAISE EXCEPTION 'manifest chunk size mismatch' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"chunk size must match the registered length"}';
  END IF;

  -- Upload-size policy + atomic quota charge (I-14; BZ148 → HTTP 413).
  v_policy := drive_policy_resolve(v_space);
  IF (v_policy->>'upload_max_bytes') IS NOT NULL AND p_size > (v_policy->>'upload_max_bytes')::bigint THEN
    RAISE EXCEPTION 'file exceeds upload limit' USING ERRCODE='BZ148',
      HINT='{"type":"overQuota","detail":"file exceeds the space upload size limit"}';
  END IF;
  IF NOT drive_space_quota_charge(v_space, p_size) THEN
    RAISE EXCEPTION 'space quota exceeded' USING ERRCODE='BZ148',
      HINT='{"type":"overQuota","detail":"space quota exceeded"}';
  END IF;

  -- (c) Conflict decision (ref-agnostic, LR-5): the locked ref
  -- read in (a) is the truth; a soft-lock holder always forces the branch
  -- path, even from a current base (§5.4).
  v_conflict := v_force_branch OR (p_base_version_id IS DISTINCT FROM v_ref_head);

  INSERT INTO drive_file_versions (file_node_id, space_id, parent_version_id, conflict_of,
                                   branch_id, content_sha256, size_bytes, content_type,
                                   author_user_id, device_label, note)
  VALUES (p_file_node_id, v_space, COALESCE(p_base_version_id, v_ref_head),
          CASE WHEN v_conflict THEN v_ref_head END,
          CASE WHEN v_conflict THEN NULL ELSE p_branch_id END,
          p_content_sha256, p_size, p_content_type, p_user_id, p_device_label, p_note)
  RETURNING id INTO v_vid;

  -- Consume global claims before the manifest trigger locks shared chunks.
  DELETE FROM public.drive_upload_claims
   WHERE user_id = p_user_id AND scope_key = v_scope
     AND sha256 IN (SELECT c->>'sha256' FROM jsonb_array_elements(p_manifest) c);
  -- App authorizations are SELECT-only under FORCE RLS. The content
  -- trigger consumes them with the authenticated version author below.
  -- Worker callbacks without an app identity use the actor checked under
  -- the tree and generation locks above, before acquiring chunk locks.
  IF current_user = 'setjoin_worker' AND v_acl_mode='acl'
     AND NULLIF(current_setting('app.current_user_id',true),'') IS NULL THEN
    DELETE FROM public.drive_upload_authorizations ua
     USING public.drive_nodes n
     WHERE ua.user_id=p_user_id AND ua.space_id=v_space AND ua.target_node_id=p_file_node_id
       AND ua.scope_key=v_scope AND ua.acl_epoch=v_acl_epoch AND ua.expires_at>now()
       AND ua.sha256 IN (SELECT c->>'sha256' FROM jsonb_array_elements(p_manifest) c)
       AND n.id=ua.target_node_id AND n.space_id=ua.space_id
       AND n.kind='file' AND n.deleted_at IS NULL AND n.purged_at IS NULL
       AND NOT public.is_guest_account(ua.user_id)
       AND public.drive_runtime_has_node_capability(ua.user_id,n.id,'modify_content');
  END IF;

  INSERT INTO public.drive_version_chunks (version_id, ordinal, scope_key, chunk_sha256)
  SELECT v_vid, (m.ord - 1)::int, v_scope, m.c->>'sha256'
    FROM jsonb_array_elements(p_manifest) WITH ORDINALITY AS m(c, ord)
   ORDER BY m.c->>'sha256',m.ord;

  IF v_conflict THEN
    -- Auto-branch (P4, §5.2/§5.4): the saver's work is NEVER lost. Forked at
    -- the caller's stated base (or the ref head if base omitted). The
    -- version->branch link is a set-once-from-NULL UPDATE (the WORM carve in
    -- V115 exempts exactly this transition — AUTOPLAN batch-1 #2/batch-3
    -- #2) because the branch row needs v_vid (just minted) as its head
    -- while the version needs the branch's id — the two rows are mutually
    -- dependent and can't be created in one INSERT.
    v_bname := COALESCE(NULLIF(btrim(p_device_label), ''), 'web') || ' ' || to_char(now(), 'YYYY-MM-DD');
    v_candidate := v_bname; v_bn := 1;
    WHILE EXISTS (SELECT 1 FROM drive_file_branches b
                  WHERE b.file_node_id = p_file_node_id AND lower(b.name) = lower(v_candidate)) LOOP
      v_bn := v_bn + 1; v_candidate := v_bname || ' -' || v_bn;      -- G4, case-insensitive (LR-7)
    END LOOP;
    INSERT INTO drive_file_branches (file_node_id, space_id, name, head_version_id,
        forked_from_version_id, auto_created, created_by,
        conflict_source_branch_id, conflict_base_omitted)
    VALUES (p_file_node_id, v_space, v_candidate, v_vid,
            COALESCE(p_base_version_id, v_ref_head), true, p_user_id,
            p_branch_id, p_base_version_id IS NULL)
    RETURNING id INTO v_auto_branch_id;
    UPDATE drive_file_versions SET branch_id = v_auto_branch_id WHERE id = v_vid;
    -- Fan-out (Task 8): best-effort, never unwinds the save.
    BEGIN
      PERFORM drive_notify_event('branch.conflict', p_user_id, v_space, p_file_node_id, v_auto_branch_id);
    EXCEPTION WHEN OTHERS THEN NULL;
    END;
  ELSIF p_branch_id IS NOT NULL THEN
    UPDATE drive_file_branches SET head_version_id = v_vid WHERE id = p_branch_id;
  ELSE
    UPDATE drive_files SET head_version_id = v_vid, size_bytes = p_size,
           content_type = COALESCE(p_content_type, content_type)
     WHERE node_id = p_file_node_id;
  END IF;

  IF v_class = 'gxp' THEN
    PERFORM drive_chunks_extend_retention(v_scope,
      ARRAY(SELECT c->>'sha256' FROM jsonb_array_elements(p_manifest) c),
      now() + make_interval(days => v_ret));
  END IF;

  PERFORM drive_notify_change(v_space, p_file_node_id,
    CASE WHEN p_branch_id IS NULL AND v_ref_head IS NULL THEN 'create' ELSE 'update' END);
  IF v_conflict THEN
    PERFORM drive_access_audit(p_user_id, v_space, 'branch.create', 'branch', v_auto_branch_id,
      NULL, jsonb_build_object('name', v_candidate, 'fileNodeId', p_file_node_id, 'auto', true),
      NULL, 'auto');
  END IF;
  PERFORM drive_access_audit(p_user_id, v_space, 'version.create', 'version', v_vid, NULL,
    jsonb_build_object('fileNodeId', p_file_node_id, 'sha256', p_content_sha256,
                       'size', p_size, 'conflict', v_conflict,
                       'branchId', CASE WHEN v_conflict THEN v_auto_branch_id ELSE p_branch_id END),
    NULL, NULL);

  RETURN jsonb_build_object('versionId', v_vid, 'conflict', v_conflict,
    'branchId', CASE WHEN v_conflict THEN v_auto_branch_id ELSE p_branch_id END,
    'headVersionId', (SELECT head_version_id FROM drive_files WHERE node_id = p_file_node_id),
    'replayed', false, 'wormPending', v_class='gxp' AND v_n>0);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/drive_file_restore_source.sql

CREATE OR REPLACE FUNCTION public.drive_file_restore_source(
  p_user_id bigint, p_file_node_id bigint, p_source_version_id bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_space bigint;
  v_source record;
  v_manifest jsonb;
  v_count bigint;
  v_valid boolean;
BEGIN
  IF p_user_id IS NULL OR (NOT public.rls_caller_is_privileged()
     AND p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'source version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"source version not found"}';
  END IF;
  SELECT v.space_id INTO v_space FROM public.drive_file_versions v
   WHERE v.id = p_source_version_id AND v.file_node_id = p_file_node_id
     AND public.drive_runtime_has_node_capability(p_user_id,v.file_node_id,'download');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'source version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"source version not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  PERFORM public.drive_require_node_mutation_capability(
    p_user_id,p_file_node_id,'modify_content');
  SELECT v.content_sha256, v.size_bytes, v.content_type, n.deleted_at,
         s.classification, s.acl_mode, g.epoch,
         CASE WHEN s.classification='regular' THEN 'g' ELSE 's'||s.id END AS scope_key
    INTO v_source
    FROM public.drive_file_versions v
    JOIN public.drive_nodes n ON n.id=v.file_node_id AND n.space_id=v.space_id
    JOIN public.drive_spaces s ON s.id=n.space_id
    JOIN public.drive_acl_generations g ON g.space_id=s.id
   WHERE v.id=p_source_version_id AND v.file_node_id=p_file_node_id
     AND v.space_id=v_space AND n.kind='file' AND n.purged_at IS NULL
     AND public.drive_runtime_has_node_capability(p_user_id,n.id,'download')
     AND public.drive_runtime_has_node_capability(p_user_id,n.id,'modify_content');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'source version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"source version not found"}';
  END IF;

  -- A hidden/missing chunk, sparse ordinal, out-of-space key or mismatched
  -- length must never turn into a shorter manifest or a lookup by hash alone.
  v_count := CASE WHEN v_source.size_bytes=0 THEN 0
                  ELSE 1+(v_source.size_bytes-1)/4194304 END;
  SELECT coalesce(jsonb_agg(jsonb_build_object(
           'scope',vc.scope_key,'sha256',vc.chunk_sha256,'size',c.size_bytes)
           ORDER BY vc.ordinal),'[]'::jsonb),
         count(*)=v_count AND coalesce(bool_and(
           vc.ordinal >= 0 AND vc.ordinal < v_count
           AND vc.scope_key IN ('g',v_source.scope_key)
           AND c.storage_ref IS NOT DISTINCT FROM 'drive/'||vc.scope_key||'/'||vc.chunk_sha256
           AND c.size_bytes IS NOT DISTINCT FROM
             CASE WHEN vc.ordinal::bigint+1 < v_count THEN 4194304
                  ELSE v_source.size_bytes - vc.ordinal::bigint*4194304 END
         ),true)
    INTO v_manifest,v_valid
    FROM public.drive_version_chunks vc
    LEFT JOIN public.drive_chunks c
      ON c.scope_key=vc.scope_key AND c.sha256=vc.chunk_sha256
   WHERE vc.version_id=p_source_version_id AND vc.stream='content'
     AND public.drive_runtime_has_node_capability(p_user_id,p_file_node_id,'download');
  IF v_valid IS NOT TRUE THEN
    RAISE EXCEPTION 'invalid source manifest' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"invalid source manifest"}';
  END IF;
  RETURN jsonb_build_object(
    'spaceId',v_space,'nodeId',p_file_node_id,'sourceVersionId',p_source_version_id,
    'classification',v_source.classification,'aclMode',v_source.acl_mode,
    'epoch',v_source.epoch,'scope',v_source.scope_key,
    'trashed',v_source.deleted_at IS NOT NULL,'sha256',v_source.content_sha256,
    'size',v_source.size_bytes,'contentType',v_source.content_type,'manifest',v_manifest);
END;
$$;

-- Source: sql/reducers/drive_file_restore_version.sql

CREATE OR REPLACE FUNCTION drive_file_restore_version(
  p_user_id          BIGINT,
  p_file_node_id     BIGINT,
  p_source_version_id BIGINT,
  p_base_version_id  BIGINT DEFAULT NULL,
  p_note             TEXT DEFAULT NULL,
  p_device_label     TEXT DEFAULT NULL,
  p_branch_id        BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_source jsonb;
  v_base bigint := p_base_version_id;
  v_space bigint;
BEGIN
  v_source := public.drive_file_restore_source(p_user_id,p_file_node_id,p_source_version_id);
  v_space := (v_source->>'spaceId')::bigint;

  -- Time-point restore may target a tier-1 trashed file.  Reuse the canonical
  -- collision, delete/create-child capability, audit, and journal authority.
  IF (v_source->>'trashed')::boolean THEN
    PERFORM drive_node_restore(p_user_id, p_file_node_id);
  END IF;

  -- A time-point restore intentionally means "make this the latest content".
  -- Snapshot the current ref head when the caller did not supply one; the
  -- downstream reducer locks and compares it, preserving its conflict rules
  -- if another writer advances the ref before this transaction reaches it.
  IF v_base IS NULL THEN
    IF p_branch_id IS NULL THEN
      SELECT head_version_id INTO v_base
        FROM drive_files WHERE node_id = p_file_node_id AND space_id = v_space;
    ELSE
      SELECT head_version_id INTO v_base
        FROM drive_file_branches
       WHERE id = p_branch_id AND file_node_id = p_file_node_id AND space_id = v_space;
    END IF;
  END IF;

  -- Scope is source provenance only. The save always derives its own scope
  -- and requires upload or readable-chunk proof there, even on direct calls.
  RETURN drive_file_put_version(
    p_user_id, p_file_node_id, v_source->>'sha256', (v_source->>'size')::bigint,
    v_source->>'contentType', v_base, v_source->'manifest', p_note, p_device_label, p_branch_id);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

CREATE OR REPLACE FUNCTION drive_file_restore_version_with_manifest(
  p_actor   BIGINT,
  p_node_id BIGINT,
  p_body    JSONB
) RETURNS JSONB LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
  v_result   JSONB;
  v_manifest JSONB;
BEGIN
  IF p_actor IS NULL OR p_actor IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE = '42501';
  END IF;
  v_result := drive_file_restore_version(
    p_actor,
    p_node_id,
    (p_body->>'sourceVersionId')::bigint,
    (p_body->>'baseVersionId')::bigint,
    p_body->>'note',
    p_body->>'deviceLabel',
    (p_body->>'branchId')::bigint
  );
  SELECT coalesce(jsonb_agg(jsonb_build_object('sha256', vc.chunk_sha256, 'size', c.size_bytes)
      ORDER BY vc.ordinal), '[]'::jsonb) INTO v_manifest
    FROM drive_version_chunks vc
    JOIN drive_file_versions v ON v.id=vc.version_id AND v.file_node_id=p_node_id
    JOIN drive_chunks c
      ON c.scope_key = vc.scope_key AND c.sha256 = vc.chunk_sha256
   WHERE vc.version_id = (p_body->>'sourceVersionId')::bigint
     AND vc.stream = 'content'
     AND public.drive_runtime_has_node_capability(p_actor,v.file_node_id,'download')
     AND p_actor = NULLIF(current_setting('app.current_user_id', true), '')::bigint;
  RETURN jsonb_build_object('_result', v_result, '_manifest', v_manifest);
END;
$$;

-- Source: sql/reducers/drive_file_restore_prepare.sql

CREATE OR REPLACE FUNCTION public.drive_file_restore_prepare(
  p_actor bigint, p_node_id bigint, p_body jsonb
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_source jsonb;
  v_sha text;
  v_saved jsonb;
  v_copy boolean := false;
BEGIN
  IF p_actor IS NULL OR p_actor IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE='42501';
  END IF;
  v_source := public.drive_file_restore_source(
    p_actor,p_node_id,(p_body->>'sourceVersionId')::bigint);
  -- Bind promotion and GC on the destination only. Pin the entire set in
  -- digest order before the manifest triggers can lock any chunk rows.
  FOR v_sha IN SELECT DISTINCT m->>'sha256' FROM jsonb_array_elements(v_source->'manifest') m
                WHERE m->>'scope' <> v_source->>'scope' ORDER BY 1
  LOOP
    v_copy := true;
    PERFORM pg_advisory_xact_lock(hashtextextended(
      'drive-chunk:'||(v_source->>'scope')||':'||v_sha,0));
  END LOOP;
  BEGIN
    -- The canonical save owns checkout, ref and replay decisions. Its proof
    -- check can fail after a scope upgrade. Only that failure is recoverable.
    v_saved := public.drive_file_restore_version_with_manifest(p_actor,p_node_id,p_body);
  EXCEPTION WHEN SQLSTATE 'BZ144' THEN
    IF NOT v_copy THEN RAISE; END IF;
  END;
  IF NOT v_copy OR (v_saved->'_result'->>'replayed')::boolean THEN
    RETURN jsonb_build_object('saved',v_saved);
  END IF;
  RETURN jsonb_build_object('saved',v_saved,'source',v_source);
END;
$$;

-- Source: sql/reducers/drive_member_grant.sql

CREATE OR REPLACE FUNCTION drive_member_grant(
  p_user_id BIGINT, p_space_id BIGINT, p_grantee BIGINT, p_role TEXT
) RETURNS JSONB AS $$
DECLARE
  v_role     TEXT;
  v_space    drive_spaces%ROWTYPE;
  v_match    record;
  v_resolved record;
  v_req_id   bigint;
  v_bump     record;
BEGIN
  IF NOT public.rls_caller_is_privileged()
     AND p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  IF NOT public.drive_user_has_space_access(p_user_id,p_space_id) THEN
    RAISE EXCEPTION 'space not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"space not found"}';
  END IF;
  IF NOT public.drive_runtime_has_space_root_capability(
       p_user_id,p_space_id,'manage_acl') THEN
    RAISE EXCEPTION 'manager role required' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"manager role required"}';
  END IF;
  IF p_role NOT IN ('manager','editor','viewer') THEN
    RAISE EXCEPTION 'invalid role' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"role must be manager|editor|viewer"}';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.users WHERE id = p_grantee) THEN
    RAISE EXCEPTION 'grantee not found' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"grantee does not exist"}';
  END IF;

  -- Guest door (guest-accounts G0, codex C-3): no explicit Drive grant may
  -- name a guest. Guest Drive reach is derived live from chat/meeting scope;
  -- G4 added preview/download tiers without opening ad-hoc grants. Fires before the
  -- approval routing; drive_share_approval_decide therefore never sees a
  -- guest grantee (and BZ221 forbids member->guest conversion in flight, so
  -- a pending request cannot MUTATE into one — the decide-time belt is
  -- deliberately omitted).
  IF public.is_guest_account(p_grantee) THEN
    RAISE EXCEPTION 'guest accounts cannot be granted drive space membership'
      USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"guest accounts cannot receive direct Drive grants"}';
  END IF;

  PERFORM public.drive_tree_lock(p_space_id);
  PERFORM public.drive_require_space_root_mutation_capability(
    p_user_id,p_space_id,'manage_acl');
  SELECT * INTO v_space FROM public.drive_spaces WHERE id = p_space_id;

  -- BZ175 belt (DES-009 D2, meeting-space parity Meet B2): chat-bound and
  -- meeting-bound spaces derive membership from chat_channel_members /
  -- meeting_participants; ad-hoc drive_space_members grants are blocked at
  -- RLS (drive_space_members_write WITH CHECK, V120/V129) — this
  -- reducer-level check is defense in depth for any caller on a connection
  -- RLS doesn't constrain (e.g. a BYPASSRLS worker-pool connection).
  IF v_space.chat_channel_id IS NOT NULL OR v_space.meeting_id IS NOT NULL THEN
    RAISE EXCEPTION 'bound space rejects ad-hoc member grants' USING ERRCODE='BZ175',
      HINT='{"type":"forbidden","detail":"space membership is derived (chat channel / meeting attendance)"}';
  END IF;

  -- G1: share blocked while the space has WORM locks pending.
  IF public.drive_space_worm_pending(v_space.id) THEN
    RAISE EXCEPTION 'space WORM locks pending' USING ERRCODE='BZ145',
      HINT='{"type":"immutable","detail":"share blocked until the retention lock is applied"}';
  END IF;

  IF public.drive_policy_resolve(p_space_id)->>'share' = 'approval' THEN
    SELECT * INTO v_match FROM public.approval_match_policies('drive.share',
      jsonb_build_object('classification', v_space.classification, 'space_id', v_space.id));
    IF v_match.required THEN
      SELECT * INTO v_resolved FROM public.approval_resolve_approver(p_user_id, v_match.approver_spec);
    ELSE
      -- Fail-closed: no policy (or only skip policies) may NEVER share directly.
      SELECT * INTO v_resolved FROM public.approval_resolve_approver(p_user_id, '{"kind":"manager"}'::jsonb);
    END IF;
    IF v_resolved.skip THEN
      SELECT * INTO v_resolved FROM public.approval_resolve_approver(p_user_id, '{"kind":"manager"}'::jsonb);
    END IF;

    v_req_id := public.approval_request_create(
      'drive.share', p_user_id,
      format('Drive share: space %s -> user %s (%s)', p_space_id, p_grantee, p_role),
      jsonb_build_object('space_id', p_space_id, 'grantee', p_grantee, 'role', p_role),
      v_match.winner_policy_id, v_resolved.kind, v_resolved.ref,
      coalesce((SELECT (value)::int FROM public.system_config WHERE key = 'approval.request_ttl_minutes'), 2880));

  ELSE
    INSERT INTO public.drive_space_members (space_id, user_id, role, granted_by)
    VALUES (p_space_id, p_grantee, p_role, p_user_id)
    ON CONFLICT (space_id, user_id) DO UPDATE SET role = EXCLUDED.role, granted_by = EXCLUDED.granted_by;

    IF v_space.acl_mode='acl' THEN
      SELECT * INTO v_bump FROM public.drive_acl_bump(
        p_space_id,'user',p_grantee,NULL,'member_grant');
    END IF;
    PERFORM public.drive_notify_change(p_space_id, 0, 'member');
    PERFORM public.drive_access_audit(p_user_id, p_space_id, 'member.grant', 'member', p_grantee, NULL,
      jsonb_build_object('userId', p_grantee, 'role', p_role), NULL, NULL);
    RETURN jsonb_build_object('status', 'granted');
  END IF;

  PERFORM public.drive_access_audit(p_user_id, p_space_id, 'share.requested', 'member', p_grantee, NULL,
    jsonb_build_object('userId', p_grantee, 'role', p_role, 'requestId', v_req_id), NULL, NULL);
  RETURN jsonb_build_object('status', 'pending', 'requestId', v_req_id);
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public;

-- Source: sql/reducers/drive_share_approval_decide.sql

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
  IF NOT public.rls_caller_is_privileged()
     AND (p_actor IS NULL OR NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_actor) THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  -- approval_decide takes the global audit lock. Reserve the reviewed
  -- space first, then verify that the locked decision still names it.
  SELECT (r.payload->>'space_id')::bigint INTO v_space_id
    FROM public.approval_requests r
   WHERE r.id=p_request_id AND r.consumer_type='drive.share' AND r.status='pending'
     AND ((r.approver_kind='user' AND r.approver_ref=p_actor)
       OR (r.approver_kind='role_group' AND EXISTS (
         SELECT 1 FROM public.admin_role_assignments a
          WHERE a.user_id=p_actor AND a.role_group_id=r.approver_ref)));
  IF FOUND THEN PERFORM public.drive_tree_lock(v_space_id); END IF;
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

  SELECT requester_user_id, payload INTO v_req
    FROM public.approval_requests
   WHERE id = p_request_id AND consumer_type = 'drive.share'
     AND (payload->>'space_id')::bigint = v_space_id
     AND status = v_status AND decided_by_user_id = p_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request does not match drive.share' USING ERRCODE = 'BZ108';
  END IF;

  IF v_status = 'approved' THEN
    -- A new version or a stronger policy may have committed since request.
    -- Raising also rolls the approval decision back, leaving it retryable.
    IF public.drive_space_worm_pending(v_space_id) THEN
      RAISE EXCEPTION 'space WORM locks pending' USING ERRCODE='BZ145',
        HINT='{"type":"immutable","detail":"share blocked until the retention lock is applied"}';
    END IF;
    IF (v_req.payload->>'role') NOT IN ('manager','editor','viewer') THEN
      RAISE EXCEPTION 'invalid role in payload' USING ERRCODE = 'BZ141',
        HINT = '{"type":"invalidArguments","detail":"role must be manager|editor|viewer"}';
    END IF;
    v_grantee:=(v_req.payload->>'grantee')::bigint;
    SELECT acl_mode INTO v_acl_mode FROM public.drive_spaces WHERE id=v_space_id;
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
    PERFORM drive_notify_change(v_space_id, 0, 'member');
    PERFORM drive_access_audit(p_actor, v_space_id, 'share.approved',
                               'user', v_grantee,
                               NULL, jsonb_build_object('role', v_req.payload->>'role',
                                                        'request_id', p_request_id),
                               NULL, p_comment);
    RETURN 'applied';
  END IF;

  PERFORM drive_access_audit(p_actor, (v_req.payload->>'space_id')::bigint, 'share.denied',
                             'user', (v_req.payload->>'grantee')::bigint,
                             NULL, jsonb_build_object('request_id', p_request_id), NULL, p_comment);
  RETURN v_status;
END;
$$;

-- Source: sql/reducers/drive_acl_projection.sql

CREATE OR REPLACE FUNCTION public.drive_space_members_list(
  p_user_id bigint, p_space_id bigint
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_invoker_role name := COALESCE(NULLIF(current_setting('role', true), 'none'), session_user);
BEGIN
  IF p_user_id IS NULL OR
     p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'drive actor mismatch' USING ERRCODE = '42501';
  END IF;

  -- Keep table grant revocation effective even though the worker resolves user labels.
  IF pg_catalog.has_table_privilege(v_invoker_role, 'public.drive_space_members', 'SELECT') IS NOT TRUE
     OR pg_catalog.has_table_privilege(v_invoker_role, 'public.users', 'SELECT') IS NOT TRUE THEN
    RAISE EXCEPTION 'drive member read denied' USING ERRCODE = '42501';
  END IF;

  RETURN (
    SELECT coalesce(jsonb_agg(jsonb_build_object(
      'userId', m.user_id, 'role', m.role, 'email', u.email, 'displayName', u.display_name,
      'grantedAt', to_char(m.granted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    ) ORDER BY m.role, u.display_name), '[]'::jsonb)
      FROM public.drive_space_members m
      JOIN public.users u ON u.id = m.user_id
     WHERE m.space_id = p_space_id
       AND public.drive_runtime_has_space_root_capability(p_user_id, p_space_id, 'manage_acl')
  );
END;
$$;

-- Source: sql/reducers/drive_space_worm_pending.sql

CREATE OR REPLACE FUNCTION public.drive_space_worm_pending(p_space_id bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.drive_spaces s
     WHERE s.id=p_space_id AND s.classification='gxp' AND (
       EXISTS (SELECT 1 FROM public.drive_chunks c
                WHERE c.scope_key='s'||s.id AND c.worm_pending)
       OR EXISTS (
         SELECT 1 FROM public.drive_file_versions v
         JOIN public.drive_version_chunks vc ON vc.version_id=v.id AND vc.stream='content'
         JOIN public.drive_chunks c ON c.scope_key=vc.scope_key AND c.sha256=vc.chunk_sha256
         WHERE v.space_id=s.id AND vc.scope_key='g' AND c.worm_pending
       )
     )
  )
$$;

-- Source: sql/reducers/drive_worm_pending.sql

CREATE OR REPLACE FUNCTION drive_worm_pending(p_user_id bigint) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_out jsonb;
BEGIN
  IF p_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
     p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint)
     OR public.drive_has_admin_perm(p_user_id, 'drive.view') IS NOT TRUE THEN
    RAISE EXCEPTION 'drive.view required' USING ERRCODE = 'BZ140',
      HINT = '{"type":"forbidden","detail":"drive.view required"}';
  END IF;

  -- Count an object once per affected space, including when a branch, a
  -- sibling or repeated ordinals point to the same global digest.
  WITH objects AS (
    SELECT s.id AS space_id,c.scope_key,c.sha256,c.created_at
      FROM public.drive_spaces s
      JOIN public.drive_chunks c ON c.scope_key='s'||s.id
     WHERE c.worm_pending
    UNION
    SELECT s.id,c.scope_key,c.sha256,c.created_at
      FROM public.drive_chunks c
      JOIN public.drive_version_chunks vc
        ON vc.scope_key=c.scope_key AND vc.chunk_sha256=c.sha256 AND vc.stream='content'
      JOIN public.drive_file_versions v ON v.id=vc.version_id
      JOIN public.drive_spaces s ON s.id=v.space_id AND s.classification='gxp'
     WHERE c.scope_key='g' AND c.worm_pending
  )
  SELECT coalesce(jsonb_agg(jsonb_build_object(
           'spaceId', t.space_id, 'pending', t.pending, 'oldest', t.oldest)
           ORDER BY t.space_id), '[]'::jsonb)
    INTO v_out
    FROM (SELECT space_id,count(*) AS pending,min(created_at) AS oldest
            FROM objects GROUP BY space_id) t;
  RETURN v_out;
END;
$$;

-- Source: sql/reducers/drive_worm_policy.sql

CREATE OR REPLACE FUNCTION public.drive_worm_policy(p_scope_key text,p_sha256 text)
RETURNS TABLE(mode text,deadline timestamptz)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
  WITH refs AS (
    SELECT v.id AS version_id,v.file_node_id,s.classification,s.worm_mode,
           CASE WHEN s.classification='gxp'
                THEN v.created_at+make_interval(days=>s.retention_days) END AS until_at
      FROM public.drive_version_chunks vc
      JOIN public.drive_file_versions v ON v.id=vc.version_id
      JOIN public.drive_spaces s ON s.id=v.space_id
     WHERE vc.scope_key=p_scope_key AND vc.chunk_sha256=p_sha256
       AND vc.stream='content' AND p_scope_key IN ('g','s'||s.id)
  ), required AS (
    SELECT max(until_at) AS until_at,
           bool_or(worm_mode='compliance') FILTER (WHERE classification='gxp') AS strict
      FROM refs
  )
  SELECT CASE WHEN r.strict OR EXISTS (
           -- A historical attachment can live in a regular, unbound space.
           -- Only its exact content revision and channel can strengthen the
           -- policy. The independent GXP Drive reference below grants authority.
           SELECT 1 FROM refs f
           JOIN public.chat_message_attachments a
             ON a.version_id=f.version_id AND a.file_node_id=f.file_node_id
           JOIN public.chat_messages m ON m.id=a.message_id AND m.channel_id=a.channel_id
           JOIN public.chat_channels ch ON ch.id=m.channel_id
           WHERE p_scope_key='g' AND ch.classification='gxp' AND ch.worm_mode='compliance'
         ) THEN 'compliance'
         WHEN p_scope_key='g' THEN 'governance'
         ELSE coalesce(s.worm_mode,'governance') END,
         greatest(c.retain_until,r.until_at,
                  CASE WHEN isfinite(c.worm_applied_until) THEN c.worm_applied_until END)
    FROM public.drive_chunks c
    CROSS JOIN required r
    LEFT JOIN public.drive_spaces s ON s.id=CASE
      WHEN p_scope_key ~ '^s[1-9][0-9]{0,18}$'
       AND pg_input_is_valid(substr(p_scope_key,2),'bigint')
      THEN substr(p_scope_key,2)::bigint END
   WHERE c.scope_key=p_scope_key AND c.sha256=p_sha256
     AND ((p_scope_key='g' AND r.until_at IS NOT NULL) OR s.id IS NOT NULL)
$$;

-- Source: sql/reducers/erp_m4_w4_ops_cn_governance.sql

CREATE OR REPLACE FUNCTION public.erp_bank_statement_import(
  p_tenant_id bigint, p_company_id bigint, p_external_ref text, p_statement_date date,
  p_amount_minor bigint, p_currency_code text, p_format_kind text, p_reconciled_invoice_id bigint DEFAULT NULL
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id);
  v_id bigint;
  v_exact_retry boolean;
BEGIN
  IF p_reconciled_invoice_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.erp_invoices
      WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND invoice_id=p_reconciled_invoice_id
        AND currency_code=p_currency_code AND total_minor=abs(p_amount_minor::numeric)
  ) THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  -- A matching retry can race on both the reference and V036's full-invoice
  -- index. Let either index stop the insert, then read the winning reference
  -- in a fresh statement. Never replay by invoice alone.
  INSERT INTO public.erp_bank_statements
    (tenant_id,company_id,external_ref,statement_date,amount_minor,currency_code,format_kind,reconciled_invoice_id)
    VALUES (v_member.tenant_id,v_member.company_id,p_external_ref,p_statement_date,p_amount_minor,
            p_currency_code,p_format_kind,p_reconciled_invoice_id)
    ON CONFLICT DO NOTHING
    RETURNING statement_id INTO v_id;
  IF NOT FOUND THEN
    SELECT statement_id,
           (statement_date,amount_minor,currency_code,format_kind,reconciled_invoice_id)
             IS NOT DISTINCT FROM
           (p_statement_date,p_amount_minor,p_currency_code,p_format_kind,p_reconciled_invoice_id)
      INTO v_id,v_exact_retry
      FROM public.erp_bank_statements
      WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND external_ref=p_external_ref;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Conflicting bank allocation' USING ERRCODE='23505';
    END IF;
    IF NOT v_exact_retry THEN
      RAISE EXCEPTION 'Conflicting bank reference' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
    END IF;
    RETURN v_id;
  END IF;
  PERFORM public.erp_accounting_event(v_member,'bank_statement.import','erp_bank_statement',v_id,
    jsonb_build_object('amount_minor',p_amount_minor,'currency_code',p_currency_code,'invoice_id',p_reconciled_invoice_id));
  RETURN v_id;
END;
$$;

-- Source: sql/reducers/erp_phase2_migration_consolidation.sql

CREATE OR REPLACE FUNCTION public.erp_migration_batch_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  IF (OLD.state='staging' AND NEW.state IN ('frozen','rolled_back'))
     OR (OLD.state='frozen' AND NEW.state IN ('cutover','rolled_back'))
     OR (OLD.state='cutover' AND NEW.state='rolled_back') THEN
    IF NEW.state='rolled_back' THEN
      RETURN NEW;
    END IF;
    -- BEFORE UPDATE holds the batch row against the mapping guard's SHARE lock.
    -- Recheck on both transitions, including batches frozen before party validation.
    IF EXISTS (
      SELECT 1 FROM public.erp_migration_mappings m
      WHERE m.tenant_id=OLD.tenant_id AND m.company_id=OLD.company_id AND m.batch_id=OLD.batch_id
    ) AND NOT EXISTS (
      SELECT 1 FROM public.erp_migration_mappings m
      WHERE m.tenant_id=OLD.tenant_id AND m.company_id=OLD.company_id AND m.batch_id=OLD.batch_id
        AND m.entity_kind='party' AND NOT EXISTS (
          SELECT 1 FROM public.erp_parties p
          WHERE p.tenant_id=m.tenant_id AND p.company_id=m.company_id AND p.party_id=m.target_id
        )
    ) THEN
      RETURN NEW;
    END IF;
  END IF;
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_migration_mapping_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  -- SHARE conflicts with the state change. A foreign-key key-share lock would not.
  PERFORM 1 FROM public.erp_migration_batches
    WHERE tenant_id=NEW.tenant_id AND company_id=NEW.company_id AND batch_id=NEW.batch_id
      AND NOT write_fenced FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  -- Keep the column constraints' errors for null and nonpositive target IDs.
  IF NEW.entity_kind='party' AND NEW.target_id>0 AND NOT EXISTS (
    SELECT 1 FROM public.erp_parties p
    WHERE p.tenant_id=NEW.tenant_id AND p.company_id=NEW.company_id AND p.party_id=NEW.target_id
  ) THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_intercompany_elimination_post(
  p_tenant_id bigint, p_company_id bigint, p_group_id bigint, p_counterparty_company_id bigint,
  p_reference_key text, p_debit_minor bigint, p_credit_minor bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'accountant');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_intercompany_eliminations
    (tenant_id,company_id,group_id,counterparty_company_id,reference_key,debit_minor,credit_minor,created_by)
    SELECT g.tenant_id,g.company_id,g.group_id,c.company_id,btrim(p_reference_key),
           p_debit_minor,p_credit_minor,v_member.user_id
    FROM public.erp_consolidation_groups g
    JOIN public.erp_companies c ON c.tenant_id=g.tenant_id AND c.company_id=p_counterparty_company_id
    JOIN public.erp_consolidation_groups peer ON peer.tenant_id=c.tenant_id AND peer.company_id=c.company_id
      AND peer.group_code=g.group_code AND peer.currency_code=g.currency_code
    WHERE g.tenant_id=v_member.tenant_id AND g.company_id=v_member.company_id AND g.group_id=p_group_id
      AND c.company_id <> g.company_id AND c.is_active FOR SHARE OF c
    RETURNING elimination_id INTO v_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'intercompany_elimination.post','erp_intercompany_elimination',v_id,
    jsonb_build_object('group_id',p_group_id,'counterparty_company_id',p_counterparty_company_id,
                       'debit_minor',p_debit_minor,'credit_minor',p_credit_minor));
  RETURN v_id;
END;
$$;

-- Source: sql/reducers/ex13_09_11_ics_eas.sql

CREATE OR REPLACE FUNCTION public.ex13_lock_mailbox(
  p_mailbox_id bigint, p_device_id bigint, p_admin boolean, p_ack_wipe boolean DEFAULT false
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
  v_selected bigint := nullif(current_setting('app.current_mailbox_id',true),'')::bigint;
  v_owner bigint;
  v_assignments bigint[];
  v_restricted boolean;
  v_authorized boolean;
BEGIN
  IF v_actor IS NULL OR v_tenant IS NULL OR v_selected IS NULL OR p_admin IS NULL
     OR p_ack_wipe IS NULL OR (p_ack_wipe AND (p_admin OR p_device_id IS NULL))
     OR p_mailbox_id IS DISTINCT FROM v_selected THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  SELECT s.user_id INTO v_owner FROM public.account_scope(p_mailbox_id) s
    WHERE s.mailbox_id = v_selected AND s.domain_id = v_tenant;
  IF v_owner IS NULL OR (NOT p_admin AND v_actor <> v_owner) THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;

  -- Match remote_wipe_ledger::Admin. Even an owner needs an unrestricted
  -- mam.write grant. Restrict the target and the actor to the bound tenant.
  IF p_admin THEN
    -- Row locks alone cannot prevent insertion of a new domain restriction.
    PERFORM public.admin_authority_fence();
    SELECT array_agg(locked.id) FILTER (WHERE locked.can_wipe), bool_or(locked.restricted)
      INTO v_assignments, v_restricted FROM (
      SELECT a.id, 'mam.write' = ANY(g.permissions) AND a.scope_type IS NULL AS can_wipe,
             coalesce(a.domain_override, g.domain_scope) IS NOT NULL AS restricted
        FROM public.admin_role_groups g
        JOIN public.admin_role_assignments a ON a.role_group_id = g.id
        WHERE a.user_id = v_actor
          AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
          AND public.admin_assignment_active(a.eligible,
            CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END)
        ORDER BY g.id, a.id FOR SHARE OF g, a
    ) locked;
    IF v_assignments IS NULL OR v_restricted THEN
      RAISE EXCEPTION 'Wipe authority required' USING ERRCODE='42501';
    END IF;
  ELSIF p_device_id IS NOT NULL AND p_device_id IS DISTINCT FROM
        nullif(current_setting('app.current_device_id',true),'')::bigint THEN
    RAISE EXCEPTION 'Device access denied' USING ERRCODE='42501';
  END IF;

  PERFORM 1 FROM public.users u WHERE u.id IN (v_actor, v_owner)
    ORDER BY u.id FOR NO KEY UPDATE;
  PERFORM 1 FROM public.mailboxes m
    JOIN public.users u ON u.id = m.user_id AND (p_admin OR u.enabled) AND u.domain_id = m.domain_id
    JOIN public.users actor ON actor.id = v_actor AND actor.enabled AND actor.domain_id = m.domain_id
    WHERE m.id = p_mailbox_id AND (p_admin OR m.enabled) AND m.user_id = v_owner AND m.domain_id = v_tenant
    FOR UPDATE OF m;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  -- Suspension preserves the owner binding needed for an administrative wipe.
  PERFORM 1 FROM public.mailbox_lifecycle l WHERE l.mailbox_id = p_mailbox_id
    AND (NOT p_admin OR (l.binding_state = 'bound' AND l.bound_user_id = v_owner)) FOR SHARE;
  IF (p_admin AND NOT FOUND)
     OR (NOT p_admin AND public.mailbox_lifecycle_access_allowed(p_mailbox_id) IS DISTINCT FROM true) THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  IF p_device_id IS NOT NULL THEN
    PERFORM 1 FROM public.devices d WHERE d.id = p_device_id AND d.user_id = v_owner
      AND (p_admin OR p_ack_wipe OR (d.revoked_at IS NULL AND d.enroll_state IN ('enrolled','approved')
                                     AND NOT d.wipe_requested))
      FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Device access denied' USING ERRCODE='42501';
    END IF;
    PERFORM 1 FROM public.eas_device_partnerships e
      WHERE e.tenant_id = v_tenant AND e.user_id = v_owner AND e.mailbox_id = p_mailbox_id
        AND e.device_id = p_device_id FOR UPDATE;
  END IF;
  IF p_admin THEN
    -- A locked grant can expire while waiting. Check the entire active set
    -- again so a newly active restriction also vetoes the original grant.
    SELECT bool_or(a.id = ANY(v_assignments) AND 'mam.write' = ANY(g.permissions) AND a.scope_type IS NULL),
           bool_or(coalesce(a.domain_override, g.domain_scope) IS NOT NULL)
      INTO v_authorized, v_restricted
      FROM public.admin_role_assignments a JOIN public.admin_role_groups g ON g.id = a.role_group_id
      WHERE a.user_id = v_actor
        AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
        AND public.admin_assignment_active(a.eligible,
          CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END);
    IF v_authorized IS DISTINCT FROM true OR v_restricted THEN
      RAISE EXCEPTION 'Wipe authority required' USING ERRCODE='42501';
    END IF;
  END IF;
  RETURN v_owner;
END;
$$;

CREATE OR REPLACE FUNCTION public.eas_wipe_transition_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.wipe_state IN ('acknowledged','executed') OR NEW.wipe_delivered_at IS NOT NULL THEN
      RAISE EXCEPTION 'Wipe requires prior transition' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
  END IF;
  -- A policy-only update must pass these checks even when no wipe field
  -- changes. In particular, a V035 row has no recoverable wire binding.
  IF (NEW.tenant_id,NEW.mailbox_id,NEW.user_id,NEW.device_id,NEW.company_id,
      NEW.wire_device_id,NEW.enrollment_generation,NEW.revocation_generation) IS DISTINCT FROM
     (OLD.tenant_id,OLD.mailbox_id,OLD.user_id,OLD.device_id,OLD.company_id,
      OLD.wire_device_id,OLD.enrollment_generation,OLD.revocation_generation) THEN
    RAISE EXCEPTION 'Immutable EAS binding' USING ERRCODE='23514';
  END IF;
  IF NEW.grant_generation < OLD.grant_generation OR NEW.policy_key < OLD.policy_key
     OR (OLD.has_been_active AND NOT NEW.has_been_active)
     OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
    RAISE EXCEPTION 'Stale EAS grant' USING ERRCODE='23514';
  END IF;
  IF NEW.policy_version IS DISTINCT FROM OLD.policy_version THEN
    IF OLD.policy_version IS NULL OR NEW.policy_version IS NULL OR NEW.policy_version <= OLD.policy_version
       OR NEW.policy_status <> 'unprovisioned' OR OLD.revoked_at IS NOT NULL
       OR NEW.policy_key <> OLD.policy_key OR NEW.has_been_active <> OLD.has_been_active
       OR NEW.grant_generation - OLD.grant_generation <> 1 THEN
      RAISE EXCEPTION 'Invalid EAS policy replacement' USING ERRCODE='23514';
    END IF;
    -- Recheck the administrative fence and the original owner after all
    -- waits. Ordinary wipe authority deliberately allows disabled targets.
    IF nullif(current_setting('app.current_device_id',true),'') IS NOT NULL
       OR nullif(current_setting('app.current_impersonator_id',true),'') IS NOT NULL
       OR nullif(current_setting('app.current_agent_grant_id',true),'') IS NOT NULL
       OR public.ex13_lock_mailbox(OLD.mailbox_id,OLD.device_id,true) IS DISTINCT FROM OLD.user_id
       OR NOT EXISTS (
         SELECT 1 FROM public.mailboxes m
         JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.domain_id AND u.enabled
         JOIN public.mailbox_lifecycle l ON l.mailbox_id=m.id AND l.binding_state='bound'
           AND l.bound_user_id=u.id AND l.access_state='active'
         JOIN public.devices d ON d.user_id=u.id AND d.id=OLD.device_id
         WHERE m.id=OLD.mailbox_id AND m.domain_id=OLD.tenant_id AND m.user_id=OLD.user_id
           AND m.enabled AND d.revoked_at IS NULL AND NOT d.wipe_requested
           AND d.enroll_state IN ('approved','enrolled')
       ) THEN
      RAISE EXCEPTION 'Policy replacement denied' USING ERRCODE='42501';
    END IF;
  ELSIF NEW.policy_status IS DISTINCT FROM OLD.policy_status AND NEW.policy_status <> 'revoked' THEN
    IF OLD.revoked_at IS NOT NULL OR NEW.grant_generation - OLD.grant_generation <> 1
       OR NOT (
         (OLD.policy_status = 'offered' AND NEW.policy_status = 'blocked'
           AND NEW.policy_key = OLD.policy_key AND NEW.has_been_active = OLD.has_been_active)
         OR (OLD.policy_status = 'offered' AND NEW.policy_status = 'active'
           AND NEW.policy_key = OLD.policy_key + 1 AND NEW.has_been_active)
         OR (OLD.policy_status IN ('active','unprovisioned') AND NEW.policy_status = 'offered'
           AND NEW.policy_key = OLD.policy_key + 1 + OLD.policy_key % 2
           AND NEW.has_been_active = OLD.has_been_active)
       ) THEN
      RAISE EXCEPTION 'Invalid EAS policy transition' USING ERRCODE='23514';
    END IF;
  ELSIF NEW.policy_key <> OLD.policy_key OR NEW.has_been_active <> OLD.has_been_active THEN
    RAISE EXCEPTION 'Immutable EAS issuance history' USING ERRCODE='23514';
  END IF;
  IF (NEW.wipe_state,NEW.wipe_requested_by,NEW.wipe_requested_at,NEW.wipe_delivered_at,
      NEW.wipe_delivery_generation,NEW.wipe_acked_at,NEW.wipe_executed_at) IS NOT DISTINCT FROM
     (OLD.wipe_state,OLD.wipe_requested_by,OLD.wipe_requested_at,OLD.wipe_delivered_at,
      OLD.wipe_delivery_generation,OLD.wipe_acked_at,OLD.wipe_executed_at) THEN
    RETURN NEW;
  END IF;
  IF NEW.grant_generation - OLD.grant_generation IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'Invalid wipe generation' USING ERRCODE='23514';
  END IF;
  IF OLD.wipe_state = 'none' AND NEW.wipe_state = 'pending' AND NEW.wipe_delivered_at IS NULL THEN
    RETURN NEW;
  END IF;
  IF (NEW.wipe_requested_by,NEW.wipe_requested_at) IS DISTINCT FROM
     (OLD.wipe_requested_by,OLD.wipe_requested_at) THEN
    RAISE EXCEPTION 'Immutable wipe request' USING ERRCODE='23514';
  END IF;
  IF OLD.wipe_state = 'pending' THEN
    IF OLD.tenant_id IS DISTINCT FROM nullif(current_setting('app.current_tenant_id',true),'')::bigint
       OR OLD.mailbox_id IS DISTINCT FROM nullif(current_setting('app.current_mailbox_id',true),'')::bigint
       OR OLD.user_id IS DISTINCT FROM nullif(current_setting('app.current_user_id',true),'')::bigint
       OR OLD.device_id IS DISTINCT FROM nullif(current_setting('app.current_device_id',true),'')::bigint THEN
      RAISE EXCEPTION 'Device access denied' USING ERRCODE='42501';
    END IF;
    IF NEW.wipe_state = 'pending' AND NEW.wipe_delivery_generation = NEW.grant_generation
       AND NEW.wipe_delivered_at >= greatest(OLD.wipe_requested_at,OLD.wipe_delivered_at) THEN
      RETURN NEW;
    END IF;
  END IF;
  IF (NEW.wipe_delivered_at,NEW.wipe_delivery_generation) IS DISTINCT FROM
     (OLD.wipe_delivered_at,OLD.wipe_delivery_generation) THEN
    RAISE EXCEPTION 'Invalid wipe delivery' USING ERRCODE='23514';
  END IF;
  IF OLD.wipe_state = 'pending' AND NEW.wipe_state = 'acknowledged'
     AND OLD.wipe_delivered_at IS NOT NULL AND OLD.wipe_delivery_generation = OLD.grant_generation THEN
    -- A visible prior version is committed unless this transaction wrote it.
    -- Include subtransaction XIDs, whose locks survive savepoint release.
    IF OLD.xmin IS NULL OR EXISTS (
      SELECT 1 FROM pg_catalog.pg_locks
        WHERE locktype = 'transactionid' AND transactionid = OLD.xmin
          AND pid = pg_backend_pid() AND mode = 'ExclusiveLock' AND granted
    ) THEN
      RAISE EXCEPTION 'Wipe delivery must be committed' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.wipe_state = 'acknowledged' AND NEW.wipe_state = 'executed'
     AND NEW.wipe_acked_at = OLD.wipe_acked_at THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Invalid wipe transition' USING ERRCODE='23514';
END;
$$;

CREATE OR REPLACE FUNCTION public.eas_partnership_transition(
  p_mailbox_id bigint, p_device_id bigint, p_operation text, p_grant_generation bigint,
  p_policy_key bigint, p_company_id bigint, p_wire_device_id text,
  p_enrollment_generation numeric, p_revocation_generation numeric, p_policy_version numeric
) RETURNS public.eas_device_partnerships LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
  v_owner bigint;
  v_row public.eas_device_partnerships%ROWTYPE;
  v_bound boolean := p_company_id IS NOT NULL;
  v_now timestamptz;
BEGIN
  IF p_device_id IS NULL OR p_operation IS NULL OR p_operation NOT IN
     ('offer','ack_policy','sync','block_policy','replace_policy',
      'request_wipe','deliver_wipe','ack_wipe','execute_wipe') THEN
    RAISE EXCEPTION 'Invalid EAS operation' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  IF nullif(current_setting('app.current_impersonator_id',true),'') IS NOT NULL
     OR nullif(current_setting('app.current_agent_grant_id',true),'') IS NOT NULL
     OR (p_operation IN ('block_policy','replace_policy') AND NOT v_bound)
     OR (p_operation = 'replace_policy' AND nullif(current_setting('app.current_device_id',true),'') IS NOT NULL) THEN
    RAISE EXCEPTION 'Exchange access denied' USING ERRCODE='42501';
  END IF;
  v_owner := public.ex13_lock_mailbox(p_mailbox_id,p_device_id,
                                      p_operation IN ('request_wipe','execute_wipe','replace_policy'),
                                      p_operation IN ('deliver_wipe','ack_wipe'));
  SELECT e.* INTO v_row FROM public.eas_device_partnerships e
    WHERE e.tenant_id = v_tenant AND e.mailbox_id = p_mailbox_id
      AND e.user_id = v_owner AND e.device_id = p_device_id FOR UPDATE;
  v_now := clock_timestamp();
  IF v_row.device_id IS NULL THEN
    IF p_operation <> 'offer' OR p_grant_generation IS DISTINCT FROM 0
       OR p_policy_key IS DISTINCT FROM 0 THEN
      RAISE EXCEPTION 'Invalid initial EAS grant' USING ERRCODE='42501';
    END IF;
    INSERT INTO public.eas_device_partnerships (tenant_id,mailbox_id,user_id,device_id,
      company_id,wire_device_id,enrollment_generation,revocation_generation,policy_version)
      VALUES (v_tenant,p_mailbox_id,v_owner,p_device_id,
        p_company_id,p_wire_device_id,p_enrollment_generation,p_revocation_generation,p_policy_version)
      RETURNING * INTO v_row;
  ELSE
    IF v_row.grant_generation IS DISTINCT FROM p_grant_generation THEN
      RAISE EXCEPTION 'Stale EAS grant' USING ERRCODE='42501';
    END IF;
    -- Privileged wipe request and confirmation may still use the V035
    -- entry point. A device cannot drop or reconstruct a missing binding.
    IF (v_bound OR p_operation NOT IN ('request_wipe','execute_wipe')) AND (
       (v_row.company_id,v_row.wire_device_id,v_row.enrollment_generation,v_row.revocation_generation)
         IS DISTINCT FROM (p_company_id,p_wire_device_id COLLATE "C",p_enrollment_generation,p_revocation_generation)
       OR (p_operation <> 'replace_policy' AND v_row.policy_version IS DISTINCT FROM p_policy_version)
    ) THEN
      RAISE EXCEPTION 'Stale EAS binding' USING ERRCODE='42501';
    END IF;
    IF p_operation <> 'sync' AND v_row.grant_generation = 9223372036854775807 THEN
      RAISE EXCEPTION 'EAS grant exhausted' USING ERRCODE='42501';
    END IF;
    IF p_operation IN ('offer','ack_policy','sync','block_policy','replace_policy') THEN
      IF v_row.wipe_state <> 'none' OR v_row.revoked_at IS NOT NULL
         OR (v_row.policy_status = 'blocked' AND p_operation <> 'replace_policy') THEN
        RAISE EXCEPTION 'Device blocked' USING ERRCODE='42501';
      END IF;
      IF v_row.policy_key IS DISTINCT FROM p_policy_key THEN
        RAISE EXCEPTION 'Invalid PolicyKey' USING ERRCODE='42501';
      END IF;
      IF p_operation = 'sync' AND v_row.policy_status = 'active' THEN
        v_row.last_sync_at := v_now;
      ELSIF p_operation = 'offer' AND v_row.policy_status = 'offered' THEN
        RETURN v_row;
      ELSIF p_operation = 'replace_policy' AND p_policy_version > v_row.policy_version THEN
        v_row.policy_version := p_policy_version;
        v_row.policy_status := 'unprovisioned';
      ELSIF p_operation = 'block_policy' AND v_row.policy_status = 'offered' THEN
        v_row.policy_status := 'blocked';
      ELSIF p_operation = 'offer' AND v_row.policy_status IN ('active','unprovisioned')
            AND v_row.grant_generation <= 9223372036854775805
            AND v_row.policy_key + v_row.policy_key % 2 <= 4294967293 THEN
        -- Never reuse the unused even partner of a superseded odd offer.
        -- Admit a new offer only when both it and its final key will fit.
        v_row.policy_key := v_row.policy_key + 1 + v_row.policy_key % 2;
        v_row.policy_status := 'offered';
      ELSIF p_operation = 'ack_policy' AND v_row.policy_status = 'offered'
            AND v_row.policy_key < 4294967295 THEN
        v_row.policy_key := v_row.policy_key + 1;
        v_row.policy_status := 'active';
        v_row.has_been_active := true;
      ELSE
        RAISE EXCEPTION 'Invalid policy transition' USING ERRCODE='42501';
      END IF;
    ELSIF p_policy_key IS NOT NULL THEN
      RAISE EXCEPTION 'Unexpected PolicyKey' USING ERRCODE='42501';
    ELSIF p_operation = 'request_wipe' AND v_row.wipe_state = 'none' THEN
      v_row.wipe_state := 'pending';
      v_row.policy_status := 'revoked';
      v_row.revoked_at := coalesce(v_row.revoked_at, v_now);
      v_row.wipe_requested_at := greatest(v_now, v_row.revoked_at);
      v_row.wipe_requested_by := v_actor;
    ELSIF p_operation = 'deliver_wipe' AND v_row.wipe_state = 'pending' THEN
      v_row.wipe_delivered_at := greatest(v_now, v_row.wipe_requested_at, v_row.wipe_delivered_at);
      v_row.wipe_delivery_generation := v_row.grant_generation + 1;
    ELSIF p_operation = 'ack_wipe' AND v_row.wipe_state = 'pending'
          AND v_row.wipe_delivered_at IS NOT NULL AND v_row.wipe_delivery_generation = p_grant_generation THEN
      v_row.wipe_state := 'acknowledged';
      v_row.wipe_acked_at := greatest(v_now, v_row.wipe_delivered_at);
    ELSIF p_operation = 'execute_wipe' AND v_row.wipe_state = 'acknowledged' THEN
      v_row.wipe_state := 'executed';
      v_row.wipe_executed_at := greatest(v_now, v_row.wipe_acked_at);
    ELSE
      RAISE EXCEPTION 'Invalid wipe transition' USING ERRCODE='42501';
    END IF;

    UPDATE public.eas_device_partnerships e SET
      policy_key = v_row.policy_key, policy_key_generation = v_row.policy_key,
      policy_status = v_row.policy_status, policy_version = v_row.policy_version,
      has_been_active = v_row.has_been_active, wipe_state = v_row.wipe_state,
      wipe_requested_at = v_row.wipe_requested_at, wipe_requested_by = v_row.wipe_requested_by,
      wipe_delivered_at = v_row.wipe_delivered_at, wipe_delivery_generation = v_row.wipe_delivery_generation,
      wipe_acked_at = v_row.wipe_acked_at, wipe_executed_at = v_row.wipe_executed_at,
      revoked_at = v_row.revoked_at, last_sync_at = v_row.last_sync_at, updated_at = v_now,
      grant_generation = e.grant_generation + CASE WHEN p_operation = 'sync' THEN 0 ELSE 1 END
      WHERE e.tenant_id = v_tenant AND e.mailbox_id = p_mailbox_id
        AND e.user_id = v_owner AND e.device_id = p_device_id AND e.grant_generation = p_grant_generation
      RETURNING e.* INTO STRICT v_row;
  END IF;
  INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
    VALUES (p_mailbox_id, v_actor, 'eas_' || p_operation,
      jsonb_build_object('device',p_device_id,'generation',v_row.grant_generation,'wipe',v_row.wipe_state,
                         'policyStatus',v_row.policy_status,'policyVersion',v_row.policy_version));
  PERFORM public.app_notify('eas:' || p_mailbox_id, '{"event":"partnership_changed"}');
  RETURN v_row;
END;
$$;

CREATE OR REPLACE FUNCTION public.eas_partnership_apply(
  p_mailbox_id bigint, p_device_id bigint, p_operation text,
  p_grant_generation bigint, p_policy_key bigint DEFAULT NULL
) RETURNS public.eas_device_partnerships LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  RETURN public.eas_partnership_transition(p_mailbox_id,p_device_id,p_operation,
    p_grant_generation,p_policy_key,NULL,NULL,NULL,NULL,NULL);
END;
$$;

CREATE OR REPLACE FUNCTION public.eas_partnership_apply_bound(
  p_mailbox_id bigint, p_device_id bigint, p_operation text, p_grant_generation bigint,
  p_policy_key bigint, p_company_id bigint, p_wire_device_id text,
  p_enrollment_generation numeric, p_revocation_generation numeric, p_policy_version numeric
) RETURNS public.eas_device_partnerships LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  IF (p_company_id > 0 AND octet_length(p_wire_device_id) BETWEEN 1 AND 32
      AND p_wire_device_id COLLATE "C" ~ '^[A-Za-z0-9]+$'
      AND p_enrollment_generation BETWEEN 1 AND 18446744073709551615
      AND p_enrollment_generation = trunc(p_enrollment_generation)
      AND p_revocation_generation BETWEEN 1 AND 18446744073709551615
      AND p_revocation_generation = trunc(p_revocation_generation)
      AND p_policy_version BETWEEN 1 AND 18446744073709551615
      AND p_policy_version = trunc(p_policy_version)) IS NOT TRUE THEN
    RAISE EXCEPTION 'Invalid EAS binding' USING ERRCODE='42501';
  END IF;
  RETURN public.eas_partnership_transition(p_mailbox_id,p_device_id,p_operation,
    p_grant_generation,p_policy_key,p_company_id,p_wire_device_id,
    trunc(p_enrollment_generation),trunc(p_revocation_generation),trunc(p_policy_version));
END;
$$;

-- Source: sql/reducers/finish_meeting_if_stale.sql

CREATE OR REPLACE FUNCTION public.finish_meeting_if_stale(
    p_meeting_id bigint, p_room_name uuid, p_stale_window_secs integer
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
    v_cutoff timestamptz;
BEGIN
    IF p_stale_window_secs IS NULL OR p_stale_window_secs < 600 THEN
        RETURN false;
    END IF;
    PERFORM public.meeting_activity_lock(p_meeting_id);
    v_cutoff := statement_timestamp() - make_interval(secs => p_stale_window_secs);
    PERFORM 1 FROM meetings
     WHERE id = p_meeting_id AND room_name = p_room_name AND state = 'live'
       AND created_at < v_cutoff
       FOR UPDATE;
    IF NOT FOUND OR EXISTS (
        SELECT 1 FROM meeting_participants
         WHERE meeting_id = p_meeting_id
           AND (left_at IS NULL OR joined_at >= v_cutoff OR left_at >= v_cutoff)
    ) THEN
        RETURN false;
    END IF;

    -- A device can heartbeat after its participant disconnects. Lock every
    -- live lease before deciding whether any renewed deadline still protects it.
    PERFORM 1 FROM meeting_local_capture_leases
     WHERE meeting_id = p_meeting_id AND lease_state = 'live' ORDER BY id FOR UPDATE;
    IF EXISTS (
        SELECT 1 FROM meeting_local_capture_leases
         WHERE meeting_id = p_meeting_id AND lease_state = 'live'
           AND expires_at > statement_timestamp()
    ) THEN
        RETURN false;
    END IF;

    RETURN public.meeting_end_transition(p_meeting_id, NULL, statement_timestamp()) IS NOT NULL;
END;
$$;

-- Source: sql/reducers/group_moderation_approval_decide.sql

CREATE OR REPLACE FUNCTION group_moderation_approval_decide(
  p_request_id bigint,
  p_actor      bigint,
  p_decision   text,
  p_comment    text
) RETURNS text SET app.smtp_moderation_replay = 'true' AS $$
DECLARE
  v_status text;
  v_p      jsonb;
  v_group  bigint;
  v_envelope jsonb;
  v_result jsonb;
BEGIN
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

  -- Consume the hold exactly once. A missing or duplicate hold cannot be
  -- reported as a successful release. Delivery failure restores the hold.
  DELETE FROM public.held_inbound_messages h
   WHERE h.approval_request_id = p_request_id
     AND EXISTS (SELECT 1 FROM public.approval_requests r
                  WHERE r.id = h.approval_request_id AND r.consumer_type = 'mail.group_moderation'
                    AND r.status = v_status AND r.decided_by_user_id = p_actor)
  RETURNING h.deliver_params, h.group_id, h.envelope INTO v_p, v_group, v_envelope;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'held group message not found' USING ERRCODE = 'BZ108';
  END IF;
  IF v_status = 'approved' THEN
    -- Replay only the recorded envelope, never From or Sender. An older
    -- hold without an envelope still releases without a vacation response.
    IF v_group IS NOT NULL THEN
      v_result := public.deliver_internal_v3(v_p,
        COALESCE(v_envelope->>'rcpt_to',v_p->>'p_rcpt_addr'),v_group,v_envelope->>'mail_from');
    END IF;
    IF v_result->>'outcome' IS DISTINCT FROM 'expanded' OR NOT EXISTS (
      SELECT 1 FROM jsonb_array_elements(v_result->'leaves') leaf
       WHERE leaf->>'outcome'='delivered' AND leaf->>'message_id' IS NOT NULL
    ) THEN
      RAISE EXCEPTION 'no group member received the held message'
        USING ERRCODE = 'BZ333', HINT = '{"type":"group_delivery_failed"}';
    END IF;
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

-- Source: sql/reducers/guest_account.sql

CREATE OR REPLACE FUNCTION guest_active_preview(
    p_user_id bigint, p_channel_id bigint, p_email text
) RETURNS TABLE(user_id bigint, display_name text, history_from_join boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_role text;
    v_kind text;
    v_host_domain_id bigint;
BEGIN
    IF NOT public.rls_caller_is_privileged()
       AND (p_user_id IS NULL OR NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_user_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
    IF is_guest_account(p_user_id) THEN
        RAISE EXCEPTION 'not available to guest accounts'
            USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
    END IF;
    SELECT m.role, c.kind, u.domain_id
      INTO v_role, v_kind, v_host_domain_id
      FROM public.chat_channels c
      JOIN public.chat_channel_members m
        ON m.channel_id = c.id AND m.user_id = p_user_id
      JOIN public.users u ON u.id = p_user_id
     WHERE c.id = p_channel_id;
    IF v_role IS NULL OR v_role NOT IN ('owner','admin') THEN
        RAISE EXCEPTION 'owner/admin required'
            USING ERRCODE='BZ161', HINT='{"type":"forbidden"}';
    END IF;
    IF v_kind IN ('dm','group_dm') THEN
        RAISE EXCEPTION 'cannot add members to a dm/group_dm'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments"}';
    END IF;

    RETURN QUERY
    SELECT u.id, u.display_name, COALESCE(gp.history_from_join, true)
      FROM public.guest_accounts g
      JOIN public.users u ON u.id = g.user_id
      LEFT JOIN public.guest_profiles gp ON gp.id = g.profile_id
     WHERE lower(g.invited_email) = lower(btrim(COALESCE(p_email, '')))
       AND g.host_domain_id = v_host_domain_id
       AND g.status = 'active'
       AND (g.expires_at IS NULL OR g.expires_at > now())
     LIMIT 1;
END;
$$;

CREATE OR REPLACE FUNCTION guest_set_status(
    p_admin_user_id bigint, p_guest_user_id bigint, p_action text,
    p_new_expires_at timestamptz DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_status         text;
    v_expires        timestamptz;
    v_new_status     text;
    v_channel_id     bigint;
    v_meeting_id     bigint;
    v_bound_space    bigint;
    v_prior_channels bigint[] := ARRAY[]::bigint[];
    v_prior_spaces   bigint[] := ARRAY[]::bigint[];
    v_revoke_reason  text;
    v_system_expire  boolean := p_admin_user_id IS NULL AND p_action = 'expire'
                                AND public.rls_caller_is_privileged();
    v_transition_id  uuid;
    v_eviction_count integer := 0;
    v_revocation_id  bigint;
    v_invite_id      bigint;
    v_federated_identity boolean;
BEGIN
    IF NOT public.rls_caller_is_privileged()
       AND (p_admin_user_id IS NULL OR NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_admin_user_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
    -- Universal authority lock order: advisory fence before guest/user rows.
    -- The users.enabled trigger takes the same fence reentrantly.
    PERFORM admin_authority_fence();

    IF p_action NOT IN ('disable','enable','expire','extend','reinvite') THEN
        RAISE EXCEPTION 'guest_set_status: invalid action %', p_action
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"action must be disable|enable|expire|extend|reinvite"}';
    END IF;

    -- G5 system expiry is the one actor-less entrance. It is narrowed again
    -- after the target row lock to active+already-due; NULL can never perform
    -- disable/enable/extend or an early expiry.
    IF p_admin_user_id IS NULL AND NOT v_system_expire THEN
        RAISE EXCEPTION 'guests.manage required' USING ERRCODE='BZ002',
            HINT='{"type":"forbidden","detail":"guests.manage required"}';
    END IF;
    IF NOT v_system_expire
       AND NOT guest_admin_has_live_permission(p_admin_user_id, 'guests.manage') THEN
        RAISE EXCEPTION 'guests.manage required' USING ERRCODE='BZ002',
            HINT='{"type":"forbidden","detail":"guests.manage required"}';
    END IF;

    SELECT g.status, g.expires_at,
           (u.sync_source = 'sso'
            OR u.oidc_subject IS NOT NULL OR u.oidc_issuer IS NOT NULL
            OR u.saml_name_id IS NOT NULL OR u.saml_idp_entity_id IS NOT NULL)
      INTO v_status, v_expires, v_federated_identity
     FROM guest_accounts g
     JOIN users u ON u.id = g.user_id
     WHERE g.user_id = p_guest_user_id
       AND (v_system_expire OR guest_admin_can_reach_with_permission(
           p_admin_user_id, g.user_id, 'guests.manage'))
     FOR UPDATE OF g, u;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'guest account % not found', p_guest_user_id
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;
    IF v_system_expire AND (
        v_status <> 'active' OR v_expires IS NULL OR v_expires > clock_timestamp()
    ) THEN
        RAISE EXCEPTION 'guest_set_status: system expiry requires an active due guest'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"system expiry requires an active guest whose expiry is due"}';
    END IF;

    CASE p_action
    WHEN 'disable' THEN
        -- Guest and user rows are locked first. Admissions take a shared
        -- guest lock before the meeting lock. Cover pending knocks too.
        FOR v_meeting_id IN
            SELECT meeting_id FROM meeting_participants WHERE user_id = p_guest_user_id
            UNION
            SELECT meeting_id FROM meeting_join_requests
             WHERE user_id = p_guest_user_id AND state IN ('pending', 'admitted')
            ORDER BY meeting_id
        LOOP
            PERFORM public.meeting_activity_lock(v_meeting_id);
        END LOOP;
        v_new_status := 'disabled';
        -- A disabled invited principal must not retain a usable credential.
        -- Stamp already-elapsed links truthfully at their effective expiry,
        -- then revoke the one remaining live invite under the guest/user lock.
        UPDATE guest_invites
           SET used_at = expires_at,
               terminal_reason = 'expired'
         WHERE guest_user_id = p_guest_user_id
           AND used_at IS NULL
           AND expires_at <= clock_timestamp()
           AND guest_admin_can_reach_with_permission(
               p_admin_user_id, p_guest_user_id, 'guests.manage');

        UPDATE guest_invites
           SET used_at = now(),
               terminal_reason = 'revoked'
         WHERE guest_user_id = p_guest_user_id
           AND used_at IS NULL
           AND expires_at > clock_timestamp()
           AND guest_admin_can_reach_with_permission(
               p_admin_user_id, p_guest_user_id, 'guests.manage')
         RETURNING id INTO v_invite_id;
        IF v_invite_id IS NOT NULL THEN
            PERFORM audit_write(
                p_admin_user_id, 'guest.invite_revoke', 'guest_invite',
                v_invite_id, NULL,
                jsonb_build_object(
                    'terminalReason', 'revoked',
                    'guestUserId', p_guest_user_id::text,
                    'reason', 'guest.disable'
                ), NULL, 'pending guest invite revoked by lifecycle disable', 'core'
            );
        END IF;
        -- P9 DISABLE = clean slate, via the EXISTING removal shape — per
        -- affected channel: delete row + (compliance audit when the toggle is
        -- ON) + notify_chat_state('member_removed'), copied from
        -- chat_member_remove (chat_channel.sql:388–400). Open-coded rather
        -- than calling chat_member_remove because that reducer refuses
        -- dm/group_dm kinds (BZ162) and a guest CAN hold DM memberships (P8).
        -- No separate change_seq bump: the existing member-remove path bumps
        -- none either (notify carries seq NULL for membership events).
        -- Drive derivation arm 2 dies with the channel membership it derives
        -- from. Authenticated Meet admissions and participants are separate
        -- future-grant rails (meeting_guest_join_allowed + Drive arm 3), so
        -- disable invalidates their authority while retaining the rows as
        -- history. G5 still owes live SFU eviction: this transaction prevents
        -- every future DB grant but cannot eject an already-connected client.
        -- ponytail: no owner-succession copy — a guest cannot create channels
        -- (BZ215), so it can only own one via an explicit role promotion; if
        -- G1 opens that path it owes the succession arm here.
        -- Snapshot ALL channels and Drive spaces (direct, chat-bound, meeting-
        -- bound, and ACL-granted) BEFORE mutations so disable emits revocations
        -- for every scope whose access is being terminated.
        SELECT COALESCE(array_agg(DISTINCT cm.channel_id ORDER BY cm.channel_id), ARRAY[]::bigint[])
          INTO v_prior_channels
          FROM chat_channel_members cm
         WHERE cm.user_id = p_guest_user_id;

        SELECT COALESCE(array_agg(DISTINCT s_id ORDER BY s_id), ARRAY[]::bigint[])
          INTO v_prior_spaces
          FROM (
            SELECT dsm.space_id AS s_id
              FROM drive_space_members dsm
             WHERE dsm.user_id = p_guest_user_id
            UNION
            SELECT s.id AS s_id
              FROM drive_spaces s
             WHERE s.owner_user_id = p_guest_user_id
            UNION
            SELECT s.id AS s_id
              FROM drive_spaces s
              JOIN chat_channel_members cm ON cm.channel_id = s.chat_channel_id
             WHERE cm.user_id = p_guest_user_id
            UNION
            SELECT s.id AS s_id
              FROM drive_spaces s
              JOIN meeting_participants mp ON mp.meeting_id = s.meeting_id
             WHERE mp.user_id = p_guest_user_id
            UNION
            SELECT g.space_id AS s_id
              FROM drive_acl_grants g
             WHERE g.subject_kind = 'user'
               AND g.subject_user_id = p_guest_user_id
               AND g.revoked_at IS NULL
          ) all_spaces;

        FOR v_channel_id IN
            SELECT channel_id FROM chat_channel_members
             WHERE user_id = p_guest_user_id
             ORDER BY channel_id
        LOOP
            DELETE FROM chat_channel_members
             WHERE channel_id = v_channel_id AND user_id = p_guest_user_id;
            IF FOUND THEN
                IF COALESCE((SELECT enabled FROM feature_toggles
                             WHERE key = 'feature.chat_compliance'), FALSE) THEN
                    PERFORM chat_access_audit(p_admin_user_id, v_channel_id, 'member.remove',
                        'member', p_guest_user_id, NULL,
                        jsonb_build_object('userId', p_guest_user_id, 'reason', 'guest.disable'),
                        NULL, NULL);
                END IF;
                PERFORM notify_chat_state(v_channel_id, 'member_removed', NULL, NULL);
            END IF;
        END LOOP;

    WHEN 'expire' THEN
        IF v_status <> 'active' THEN
            RAISE EXCEPTION 'guest_set_status: expire requires active status'
                USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"expire is only valid for an active guest"}';
        END IF;
        -- Snapshot ALL channels and Drive spaces before freezing so expire
        -- emits durable scope_revocations for every active guest scope.
        SELECT COALESCE(array_agg(DISTINCT cm.channel_id ORDER BY cm.channel_id), ARRAY[]::bigint[])
          INTO v_prior_channels
          FROM chat_channel_members cm
         WHERE cm.user_id = p_guest_user_id;

        SELECT COALESCE(array_agg(DISTINCT s_id ORDER BY s_id), ARRAY[]::bigint[])
          INTO v_prior_spaces
          FROM (
            SELECT dsm.space_id AS s_id
              FROM drive_space_members dsm
             WHERE dsm.user_id = p_guest_user_id
            UNION
            SELECT s.id AS s_id
              FROM drive_spaces s
             WHERE s.owner_user_id = p_guest_user_id
            UNION
            SELECT s.id AS s_id
              FROM drive_spaces s
              JOIN chat_channel_members cm ON cm.channel_id = s.chat_channel_id
             WHERE cm.user_id = p_guest_user_id
            UNION
            SELECT s.id AS s_id
              FROM drive_spaces s
              JOIN meeting_participants mp ON mp.meeting_id = s.meeting_id
             WHERE mp.user_id = p_guest_user_id
            UNION
            SELECT g.space_id AS s_id
              FROM drive_acl_grants g
             WHERE g.subject_kind = 'user'
               AND g.subject_user_id = p_guest_user_id
               AND g.revoked_at IS NULL
          ) all_spaces;
        v_new_status := 'expired';  -- P9 EXPIRY = freeze: grant rows kept
    WHEN 'enable' THEN
        IF v_status <> 'disabled' THEN
            RAISE EXCEPTION 'guest_set_status: enable requires disabled status'
                USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"enable is only valid for a disabled guest; invited guests must accept their invitation and expired guests must be extended"}';
        END IF;
        IF v_expires IS NOT NULL AND v_expires <= clock_timestamp() THEN
            RAISE EXCEPTION 'guest_set_status: enable requires a future expiry'
                USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"extend the guest to a future expiry before enabling"}';
        END IF;
        v_new_status := 'active';
    WHEN 'extend' THEN
        IF v_status NOT IN ('active','disabled','expired') THEN
            RAISE EXCEPTION 'guest_set_status: extend requires active, disabled, or expired status'
                USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"extend is valid for active, disabled, or expired guests; invited guests must accept their invitation"}';
        END IF;
        IF p_new_expires_at IS NULL OR p_new_expires_at <= clock_timestamp() THEN
            RAISE EXCEPTION 'guest_set_status: extend requires a future p_new_expires_at'
                USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"extend requires a future expiry"}';
        END IF;
        v_new_status := 'active';
    WHEN 'reinvite' THEN
        -- Recovery preserves the identity and whatever grants the prior
        -- lifecycle state intentionally retained. A disabled guest therefore
        -- stays clean-slate; an expired/active guest's grants stay frozen while
        -- status=invited. A due expiry must be replaced atomically so invite
        -- acceptance cannot produce an active-but-still-expired account.
        IF v_federated_identity THEN
            RAISE EXCEPTION 'guest_set_status: federated guest recovery requires identity policy'
                USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"federated guest recovery cannot mint a local password fallback"}';
        END IF;
        IF p_new_expires_at IS NOT NULL AND p_new_expires_at <= clock_timestamp() THEN
            RAISE EXCEPTION 'guest_set_status: re-invite expiry must be in the future'
                USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"re-invite expiry must be in the future"}';
        END IF;
        IF v_expires IS NOT NULL AND v_expires <= clock_timestamp()
           AND p_new_expires_at IS NULL THEN
            RAISE EXCEPTION 'guest_set_status: expired recovery requires a future expiry'
                USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"expired guest recovery requires a future expiry"}';
        END IF;
        v_new_status := 'invited';
    END CASE;

    UPDATE guest_accounts g
       SET status     = v_new_status,
           expires_at = CASE
               WHEN p_action = 'extend' THEN p_new_expires_at
               WHEN p_action = 'reinvite' AND p_new_expires_at IS NOT NULL THEN p_new_expires_at
               ELSE expires_at
           END,
           updated_at = now()
     WHERE g.user_id = p_guest_user_id
       AND (v_system_expire OR guest_admin_can_reach_with_permission(
           p_admin_user_id, g.user_id, 'guests.manage'));
    IF NOT FOUND THEN
        RAISE EXCEPTION 'guest account % not found', p_guest_user_id
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;

    -- C-7 atomicity: users.enabled + refresh-family death in the SAME txn.
    -- 47edc4ff made RefreshTokens honor users.enabled, but the guest story
    -- deliberately does not lean on that alone — the revocation is explicit.
    UPDATE users SET enabled = (v_new_status = 'active'), updated_at = now()
     WHERE id = p_guest_user_id
       AND (v_system_expire OR guest_admin_can_reach_with_permission(
               p_admin_user_id, p_guest_user_id, 'guests.manage'));
    IF NOT FOUND THEN
        RAISE EXCEPTION 'guest account % not found', p_guest_user_id
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;
    IF p_action IN ('disable','expire','reinvite') THEN
        UPDATE oauth_tokens SET revoked_at = now()
         WHERE user_id = p_guest_user_id AND revoked_at IS NULL
           AND (v_system_expire OR guest_admin_can_reach_with_permission(
                   p_admin_user_id, p_guest_user_id, 'guests.manage'));

        -- G5 live-containment evidence. Snapshot EVERY room belonging to each
        -- non-ended meeting the guest has participated in, not only the room
        -- whose participant row is currently open. A recently-left client can
        -- reconnect with its still-valid token, and a participant moved across
        -- breakouts can retain a token for an earlier room. LiveKit auto-create
        -- is OFF, so ended meetings need no retry; ongoing parent + all child
        -- rooms are the complete stale-token set. Disable closes participant
        -- rows only after this snapshot. Expiry keeps grants frozen but still
        -- ejects the peripheral sessions.
        v_transition_id := gen_random_uuid();
        INSERT INTO guest_live_eviction_intents
            (transition_id, guest_user_id, action, room_name, identity)
        SELECT v_transition_id, p_guest_user_id, p_action, targets.room_name, targets.identity
          FROM (
            SELECT m.id AS meeting_id, m.room_name, p.identity
              FROM meeting_participants p
              JOIN meetings m ON m.id = p.meeting_id
             WHERE p.user_id = p_guest_user_id AND m.state <> 'ended'
            UNION
            SELECT m.id AS meeting_id, b.room_name, p.identity
              FROM meeting_participants p
              JOIN meetings m ON m.id = p.meeting_id
              JOIN meeting_breakouts b ON b.meeting_id = m.id
             WHERE p.user_id = p_guest_user_id AND m.state <> 'ended'
          ) targets
         ORDER BY targets.meeting_id, targets.room_name, targets.identity
        ON CONFLICT (transition_id, room_name, identity) DO NOTHING;
        GET DIAGNOSTICS v_eviction_count = ROW_COUNT;

        -- Existing durable denylist + app_notify rail closes WebSocket and
        -- EventSource sessions and blocks subsequent HTTP use. NULL creator is
        -- the explicit system-expiry actor; both audit tables accept it.
        v_revocation_id := public.revoke_user_sessions_internal(
            p_guest_user_id, 'all', 'guest.' || p_action,
            p_admin_user_id, NULL, NULL);

        IF p_action = 'disable' THEN
            UPDATE meeting_join_requests
               SET state = 'expired',
                   decided_at = COALESCE(decided_at, now())
             WHERE user_id = p_guest_user_id
               AND state IN ('pending', 'admitted');

            UPDATE meeting_participants
               SET left_at = COALESCE(left_at, now()),
                   banned_at = COALESCE(banned_at, now())
             WHERE user_id = p_guest_user_id;
        END IF;

        -- Wave 2.5 (#552): now that guest_accounts.status and users.enabled are
        -- committed in this tx (and participant rows are closed on disable),
        -- emit durable scope_revocations for EVERY prior channel and Drive
        -- space (direct, chat-bound, meeting-bound, and ACL-granted).
        IF p_action IN ('disable', 'expire') THEN
            v_revoke_reason := CASE WHEN p_action = 'disable' THEN 'guest_disabled' ELSE 'guest_expired' END;
            FOREACH v_channel_id IN ARRAY v_prior_channels
            LOOP
                PERFORM public.emit_scope_revoked(
                    p_guest_user_id, 'channel', v_channel_id, v_revoke_reason, NULL
                );
            END LOOP;
            FOREACH v_bound_space IN ARRAY v_prior_spaces
            LOOP
                IF NOT public.drive_user_has_space_access(p_guest_user_id, v_bound_space) THEN
                    PERFORM public.emit_scope_revoked(
                        p_guest_user_id, 'space', v_bound_space, v_revoke_reason, NULL
                    );
                END IF;
            END LOOP;
        END IF;
    END IF;

    PERFORM audit_write(p_admin_user_id, 'guest.' || p_action, 'user', p_guest_user_id,
        jsonb_build_object('status', v_status, 'expiresAt', v_expires),
        jsonb_build_object('status', v_new_status,
                           'expiresAt', CASE
                               WHEN p_action = 'extend' THEN p_new_expires_at
                               WHEN p_action = 'reinvite' AND p_new_expires_at IS NOT NULL THEN p_new_expires_at
                               ELSE v_expires
                           END,
                           'liveEvictionTargets', v_eviction_count,
                           'sessionRevocationId', v_revocation_id,
                           'system', v_system_expire),
        NULL, NULL, 'core');
END;
$$;

CREATE OR REPLACE FUNCTION guest_transfer(
    p_actor_user_id bigint, p_guest_user_id bigint, p_sponsor_user_id bigint
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_old_sponsor bigint;
    v_host_domain bigint;
    v_channel_id bigint;
    v_channels bigint[];
    v_channel_count integer := 0;
    v_space_count integer := 0;
BEGIN
    IF NOT public.rls_caller_is_privileged()
       AND (p_actor_user_id IS NULL OR NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_actor_user_id) THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
    IF p_actor_user_id IS NULL OR p_guest_user_id IS NULL OR p_sponsor_user_id IS NULL
       OR p_guest_user_id = p_sponsor_user_id THEN
        RAISE EXCEPTION 'guest_transfer: distinct positive ids are required'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments"}';
    END IF;

    -- Both identities can participate in concurrent membership operations.
    -- Reserve their L1 keys in ID order, then all owned channels before
    -- acquiring the guest satellite. Recheck the set under the row locks.
    IF NOT guest_admin_can_transfer_to(p_actor_user_id, p_guest_user_id, p_sponsor_user_id) THEN
        RAISE EXCEPTION 'guest or replacement sponsor not found'
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || least(p_guest_user_id,p_sponsor_user_id)::text));
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || greatest(p_guest_user_id,p_sponsor_user_id)::text));
    v_channels := ARRAY(SELECT channel_id FROM chat_channel_members
                         WHERE user_id = p_guest_user_id AND role = 'owner'
                         ORDER BY channel_id);
    FOREACH v_channel_id IN ARRAY v_channels LOOP
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_channel_id::text));
    END LOOP;

    -- Global lifecycle order is guest_accounts → users. guest_set_status and
    -- guest_expire_due take the same order, so transfer-vs-disable cannot form
    -- an ABBA deadlock. User rows remain id-ordered for inverse transfers.
    SELECT g.sponsor_user_id, g.host_domain_id
      INTO v_old_sponsor, v_host_domain
      FROM guest_accounts g
     WHERE g.user_id = p_guest_user_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'guest or replacement sponsor not found'
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;

    PERFORM 1 FROM users
     WHERE id IN (p_guest_user_id, p_sponsor_user_id)
     ORDER BY id FOR NO KEY UPDATE;

    IF NOT EXISTS (
        SELECT 1 FROM users sponsor
         WHERE sponsor.id = p_sponsor_user_id
           AND sponsor.enabled
           AND sponsor.domain_id = v_host_domain
           AND NOT is_guest_account(sponsor.id)
           AND guest_admin_can_transfer_to(
                   p_actor_user_id, p_guest_user_id, p_sponsor_user_id)
    ) THEN
        RAISE EXCEPTION 'guest or replacement sponsor not found'
            USING ERRCODE='BZ170', HINT='{"type":"notFound"}';
    END IF;
    IF v_old_sponsor = p_sponsor_user_id THEN
        RAISE EXCEPTION 'guest_transfer: replacement sponsor is unchanged'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"replacement sponsor is unchanged"}';
    END IF;

    -- A personal space is a per-user identity object and should be impossible
    -- for a mailbox-less guest. Refuse rather than silently re-home one and
    -- collide with the sponsor's own personal-space unique index.
    IF EXISTS (SELECT 1 FROM drive_spaces
                WHERE owner_user_id = p_guest_user_id AND is_personal) THEN
        RAISE EXCEPTION 'guest_transfer: guest unexpectedly owns a personal Drive space'
            USING ERRCODE='BZ221', HINT='{"type":"conflict"}';
    END IF;

    FOR v_channel_id IN
        SELECT channel_id FROM chat_channel_members
         WHERE user_id = p_guest_user_id AND role = 'owner'
         ORDER BY channel_id FOR UPDATE
    LOOP
        IF NOT (v_channel_id = ANY(v_channels)) THEN
            RAISE EXCEPTION 'guest channel ownership changed' USING ERRCODE='40001';
        END IF;
        INSERT INTO chat_channel_members (channel_id, user_id, role)
        VALUES (v_channel_id, p_sponsor_user_id, 'owner')
        ON CONFLICT (channel_id, user_id) DO UPDATE SET role = 'owner';
        UPDATE chat_channel_members SET role = 'member'
         WHERE channel_id = v_channel_id AND user_id = p_guest_user_id;
        v_channel_count := v_channel_count + 1;
    END LOOP;

    PERFORM 1 FROM drive_spaces
     WHERE owner_user_id = p_guest_user_id
     ORDER BY id FOR UPDATE;
    UPDATE drive_spaces
       SET owner_user_id = p_sponsor_user_id
     WHERE owner_user_id = p_guest_user_id AND NOT is_personal;
    GET DIAGNOSTICS v_space_count = ROW_COUNT;

    UPDATE guest_accounts
       SET sponsor_user_id = p_sponsor_user_id, updated_at = now()
     WHERE user_id = p_guest_user_id;

    PERFORM audit_write(
        p_actor_user_id, 'guest.transfer', 'user', p_guest_user_id,
        jsonb_build_object('sponsorUserId', v_old_sponsor),
        jsonb_build_object('sponsorUserId', p_sponsor_user_id,
                           'channelOwnersTransferred', v_channel_count,
                           'driveSpacesTransferred', v_space_count),
        NULL, NULL, 'core');

    RETURN jsonb_build_object(
        'guestUserId', p_guest_user_id,
        'sponsorUserId', p_sponsor_user_id,
        'channelOwnersTransferred', v_channel_count,
        'driveSpacesTransferred', v_space_count);
END;
$$;

-- Source: sql/reducers/identity_source_batch_begin.sql

CREATE OR REPLACE FUNCTION identity_source_batch_begin(
    p_source_id BIGINT,
    p_expected_generation BIGINT,
    p_batch_id UUID,
    p_remote_cursor JSONB,
    p_entries JSONB,
    p_process_instance_id UUID DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_generation BIGINT;
    v_state TEXT;
    v_kind TEXT;
    v_cursor_digest BYTEA;
    v_count INTEGER;
    v_entry JSONB;
    v_batch identity_source_batches%ROWTYPE;
    v_replayed BOOLEAN;
BEGIN
    IF p_source_id IS NULL OR p_expected_generation IS NULL
       OR p_batch_id IS NULL OR p_remote_cursor IS NULL
       OR p_entries IS NULL OR jsonb_typeof(p_entries) <> 'array' THEN
        RAISE EXCEPTION 'invalid identity source batch'
            USING ERRCODE = 'BZ228',
                  HINT = '{"type":"identity_source_invalid","field":"batch"}';
    END IF;
    -- The cursor is directory-derived input persisted up to ~502 times per
    -- page (batch row, one inbox row per entry, pending/committed source
    -- columns), so it carries the same bounds discipline as every other
    -- connector field. Mirrors MaxCursorBytes in identitysource/pipeline.go
    -- and the V236 CHECK constraints.
    IF octet_length(p_remote_cursor::text) > 4096 THEN
        RAISE EXCEPTION 'identity source cursor exceeds 4096 bytes'
            USING ERRCODE = 'BZ228',
                  HINT = '{"type":"identity_source_invalid","field":"cursor","limit":4096}';
    END IF;

    v_count := jsonb_array_length(p_entries);
    IF v_count > 500 THEN
        RAISE EXCEPTION 'identity source batch exceeds 500 entries'
            USING ERRCODE = 'BZ228',
                  HINT = '{"type":"identity_source_invalid","field":"entries","limit":500}';
    END IF;
    v_cursor_digest := digest(p_remote_cursor::text, 'sha256');

    SELECT generation, state, kind INTO v_generation, v_state, v_kind
    FROM identity_sources
    WHERE id = p_source_id
    FOR UPDATE;
    IF NOT FOUND OR v_generation <> p_expected_generation THEN
        RAISE EXCEPTION 'identity source generation is stale'
            USING ERRCODE = 'BZ229',
                  HINT = '{"type":"identity_generation_stale"}';
    END IF;
    IF v_state <> 'active' THEN
        RAISE EXCEPTION 'identity source is not active'
            USING ERRCODE = 'BZ228',
                  HINT = jsonb_build_object(
                      'type','identity_source_invalid','state',v_state,
                      'remediation','activate the source before discovery'
                  )::text;
    END IF;
    IF v_kind IN ('ad','ldap') AND NOT EXISTS (
        SELECT 1
          FROM identity_source_leases l
         WHERE l.source_id = p_source_id
           AND l.source_generation = p_expected_generation
           AND l.process_instance_id = p_process_instance_id
           AND l.lease_until > statement_timestamp()
    ) THEN
        RAISE EXCEPTION 'identity source discovery lease was lost'
            USING ERRCODE = 'BZ229',
                  HINT = '{"type":"identity_lease_lost","remediation":"discard the fetched page, reacquire the source lease, and rediscover"}';
    END IF;

    IF EXISTS (
        SELECT 1 FROM identity_source_batches
        WHERE source_id = p_source_id
          AND state <> 'completed'
          AND batch_id <> p_batch_id
    ) THEN
        RAISE EXCEPTION 'identity source already has an unfinished batch'
            USING ERRCODE = 'BZ240',
                  HINT = '{"type":"identity_idempotency_conflict","remediation":"drain or resolve the existing batch before discovering another page"}';
    END IF;

    INSERT INTO identity_source_batches (
        source_id, batch_id, source_generation, remote_cursor,
        remote_cursor_digest, entry_count
    ) VALUES (
        p_source_id, p_batch_id, p_expected_generation, p_remote_cursor,
        v_cursor_digest, v_count
    )
    ON CONFLICT (source_id, batch_id) DO NOTHING
    RETURNING * INTO v_batch;
    v_replayed := NOT FOUND;

    IF v_replayed THEN
        SELECT * INTO v_batch
        FROM identity_source_batches
        WHERE source_id = p_source_id AND batch_id = p_batch_id;
        IF NOT FOUND OR v_batch.source_generation <> p_expected_generation
           OR v_batch.remote_cursor_digest <> v_cursor_digest
           OR v_batch.entry_count <> v_count THEN
            RAISE EXCEPTION 'identity source batch id was reused with different input'
                USING ERRCODE = 'BZ240',
                      HINT = '{"type":"identity_idempotency_conflict","field":"batchId"}';
        END IF;
    END IF;

    FOR v_entry IN SELECT value FROM jsonb_array_elements(p_entries)
    LOOP
        IF jsonb_typeof(v_entry) <> 'object'
           OR NULLIF(btrim(v_entry->>'objectKey'), '') IS NULL
           OR NULLIF(btrim(v_entry->>'immutableSubject'), '') IS NULL
           OR jsonb_typeof(v_entry->'payload') IS DISTINCT FROM 'object' THEN
            RAISE EXCEPTION 'invalid identity source entry'
                USING ERRCODE = 'BZ228',
                      HINT = '{"type":"identity_source_invalid","field":"entries"}';
        END IF;

        -- An accepted page has fixed membership, even while it drains.
        IF v_replayed THEN
            PERFORM 1 FROM identity_source_inbox
            WHERE source_id = p_source_id
              AND batch_id = p_batch_id
              AND object_key = v_entry->>'objectKey'
              AND source_generation = p_expected_generation
              AND remote_cursor_digest = v_cursor_digest
              AND immutable_subject = v_entry->>'immutableSubject'
              AND sanitized_payload = v_entry->'payload'
              AND (v_batch.state <> 'completed' OR state IN ('applied','quarantined'));
        ELSE
            INSERT INTO identity_source_inbox (
                source_id, batch_id, object_key, source_generation,
                remote_cursor, remote_cursor_digest, immutable_subject,
                sanitized_payload
            ) VALUES (
                p_source_id, p_batch_id, v_entry->>'objectKey',
                p_expected_generation, p_remote_cursor, v_cursor_digest,
                v_entry->>'immutableSubject', v_entry->'payload'
            )
            ON CONFLICT (source_id, batch_id, object_key) DO NOTHING;
        END IF;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'identity source entry key was reused with different input'
                USING ERRCODE = 'BZ240',
                      HINT = '{"type":"identity_idempotency_conflict","field":"objectKey"}';
        END IF;
    END LOOP;

    -- Even a new UUID can have orphan inbox rows. A retry must also name
    -- each stored key exactly once, in any order.
    IF (SELECT count(*) FROM identity_source_inbox
        WHERE source_id = p_source_id AND batch_id = p_batch_id) <> v_count
       OR (v_replayed AND (SELECT count(DISTINCT value->>'objectKey')
                             FROM jsonb_array_elements(p_entries)) <> v_count) THEN
        RAISE EXCEPTION 'identity source entry key was reused with different input'
            USING ERRCODE = 'BZ240',
                  HINT = '{"type":"identity_idempotency_conflict","field":"objectKey"}';
    END IF;

    IF NOT v_replayed THEN
        UPDATE identity_sources
           SET pending_cursor = p_remote_cursor,
               pending_cursor_digest = v_cursor_digest,
               updated_at = statement_timestamp()
         WHERE id = p_source_id AND generation = p_expected_generation;
    END IF;

    RETURN jsonb_build_object(
        'sourceId',p_source_id::text,
        'batchId',p_batch_id,
        'generation',p_expected_generation::text,
        'entries',v_count,
        'replayed',v_replayed
    );
END;
$$;

-- Source: sql/reducers/imap_batch_copy.sql

CREATE OR REPLACE FUNCTION public.imap_batch_copy(
    p_mailbox_id bigint, p_source_tag_id bigint, p_destination_tag_id bigint,
    p_message_ids bigint[], p_received_ats timestamptz[], p_source_uids bigint[]
) RETURNS TABLE (
    ordinal bigint, source_id bigint, source_received_at timestamptz, source_uid bigint,
    destination_id bigint, destination_received_at timestamptz,
    destination_uid bigint, destination_uidvalidity bigint
) LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
    v_scope record;
    v_count integer := cardinality(p_message_ids);
    v_keys bigint[];
    v_key bigint;
    v_locked bigint;
    v_bytes numeric;
    v_hold boolean;
    v_membership boolean;
    v_destination jsonb;
    v_floor bigint;
    v_uid bigint;
    v_message public.messages%ROWTYPE;
    v_attachment_counts bigint[];
BEGIN
    -- V035 binds positive app.current_user_id, app.current_mailbox_id and
    -- app.current_tenant_id to enabled principals and an active binding.
    -- can_upload requires ownership or full_access, including shared boxes.
    SELECT s.* INTO v_scope FROM public.ex13_ics_authority(p_mailbox_id) s
     WHERE s.can_upload;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'IMAP COPY access denied' USING ERRCODE = '42501';
    END IF;

    IF v_count IS NULL OR cardinality(p_received_ats) IS DISTINCT FROM v_count
       OR cardinality(p_source_uids) IS DISTINCT FROM v_count
       OR array_ndims(p_message_ids) > 1 OR array_ndims(p_received_ats) > 1
       OR array_ndims(p_source_uids) > 1 THEN
        RAISE EXCEPTION 'IMAP COPY requires aligned arrays'
            USING ERRCODE = 'BZ285', HINT = '{"type":"invalidArguments"}';
    END IF;
    IF v_count = 0 THEN RETURN; END IF;
    -- Bound the batch before sorting, taking locks or allocating any UIDs.
    IF v_count > 4096 THEN
        RAISE EXCEPTION 'IMAP COPY batch too large'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
    END IF;
    IF p_source_tag_id IS NULL OR p_destination_tag_id IS NULL OR EXISTS (
        SELECT 1 FROM unnest(p_message_ids, p_received_ats, p_source_uids) i(id, at_time, uid)
        HAVING count(DISTINCT i.id) <> v_count OR count(DISTINCT i.uid) <> v_count
            OR NOT bool_and(coalesce(i.id > 0 AND isfinite(i.at_time)
                                     AND i.uid BETWEEN 1 AND 4294967295, false))
    ) THEN
        RAISE EXCEPTION 'Invalid IMAP COPY selection'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
    END IF;

    -- Discover immutable references before row locks. Never acquire a new
    -- publication lock after waiting for the mailbox or its dependents.
    SELECT array_agg(DISTINCT k.key ORDER BY k.key) INTO v_keys
      FROM unnest(p_message_ids, p_received_ats) i(id, at_time)
      JOIN public.messages m ON (m.id, m.received_at) = (i.id, i.at_time)
      LEFT JOIN public.message_attachments a ON (a.message_id, a.received_at) = (m.id, m.received_at)
      CROSS JOIN LATERAL (VALUES (public.blob_gc_lock_key(m.raw_ref)),
                                 (public.blob_gc_lock_key(a.blob_sha256))) k(key)
     WHERE m.mailbox_id = p_mailbox_id AND k.key IS NOT NULL;
    FOREACH v_key IN ARRAY coalesce(v_keys, '{}'::bigint[]) LOOP
        PERFORM pg_advisory_xact_lock_shared(v_key);
    END LOOP;

    -- Lock users in ID order, mailbox FOR UPDATE, lifecycle and the exact
    -- grant. Reject a detach/rebind or grant replacement during discovery.
    PERFORM 1 FROM public.ex13_lock_ics_mailbox(p_mailbox_id, true) s
     WHERE s.tenant_id = v_scope.tenant_id AND s.actor_user_id = v_scope.actor_user_id
       AND s.binding_generation = v_scope.binding_generation
       AND s.authority_generation = v_scope.authority_generation
       AND s.grant_instance IS NOT DISTINCT FROM v_scope.grant_instance;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'IMAP COPY access denied' USING ERRCODE = '42501';
    END IF;

    -- Lock all parents before memberships and tags. SUM(bigint) is numeric,
    -- so even a rejected batch cannot overflow the mailbox counter.
    SELECT count(*), sum(locked.size_bytes) INTO v_locked, v_bytes FROM (
        SELECT m.size_bytes FROM unnest(p_message_ids, p_received_ats) i(id, at_time)
        JOIN public.messages m ON (m.id, m.received_at) = (i.id, i.at_time)
        WHERE m.mailbox_id = p_mailbox_id AND NOT m.is_deleted AND m.deleted_at IS NULL
          AND m.size_bytes >= 0 AND public.blob_gc_lock_key(m.raw_ref) = ANY(v_keys)
          AND NOT EXISTS (SELECT 1 FROM public.blob_gc_state g
                          WHERE g.blob_sha256 = m.raw_ref AND g.gc_state = 'purging')
        ORDER BY m.id, m.received_at FOR UPDATE OF m
    ) locked;
    IF v_locked <> v_count THEN
        RAISE EXCEPTION 'IMAP COPY source unavailable'
            USING ERRCODE = 'BZ021', HINT = '{"type":"message_not_found"}';
    END IF;

    PERFORM 1 FROM unnest(p_message_ids, p_received_ats) i(id, at_time)
      JOIN public.message_tags mt ON (mt.message_id, mt.received_at) = (i.id, i.at_time)
      JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
     WHERE mt.tag_id = p_source_tag_id AND mt.is_primary
     ORDER BY mt.message_id, mt.received_at FOR UPDATE OF mt;
    GET DIAGNOSTICS v_locked = ROW_COUNT;
    IF v_locked <> v_count THEN
        RAISE EXCEPTION 'IMAP COPY membership unavailable'
            USING ERRCODE = 'BZ021', HINT = '{"type":"message_not_found"}';
    END IF;
    PERFORM 1 FROM public.tags t WHERE t.mailbox_id = p_mailbox_id AND t.imap_expose
       AND t.id IN (p_source_tag_id, p_destination_tag_id) ORDER BY t.id FOR UPDATE;
    GET DIAGNOSTICS v_locked = ROW_COUNT;
    IF v_locked <> (CASE WHEN p_source_tag_id = p_destination_tag_id THEN 1 ELSE 2 END) THEN
        RAISE EXCEPTION 'IMAP tag not found' USING ERRCODE = 'BZ268', HINT = '{"type":"notFound"}';
    END IF;
    v_membership := (public.imap_membership_uid_readiness(p_source_tag_id)->>'ready')::boolean;
    SELECT count(*) INTO v_locked
      FROM unnest(p_message_ids, p_received_ats, p_source_uids) i(id, at_time, uid)
      JOIN public.messages m ON (m.id, m.received_at) = (i.id, i.at_time)
      JOIN public.message_tags mt ON (mt.message_id, mt.received_at) = (m.id, m.received_at)
     WHERE m.mailbox_id = p_mailbox_id AND mt.tag_id = p_source_tag_id AND mt.is_primary
       AND i.uid = CASE WHEN v_membership THEN mt.imap_uid ELSE m.imap_uid END;
    IF v_locked <> v_count THEN
        RAISE EXCEPTION 'Stale IMAP COPY source UID'
            USING ERRCODE = 'BZ021', HINT = '{"type":"message_not_found"}';
    END IF;

    SELECT t.imap_uid_validity, public.imap_membership_uid_readiness(t.id)
      INTO STRICT destination_uidvalidity, v_destination
      FROM public.tags t WHERE t.mailbox_id = p_mailbox_id AND t.id = p_destination_tag_id;
    IF destination_uidvalidity NOT BETWEEN 1 AND 4294967295 THEN
        RAISE EXCEPTION 'Invalid destination UIDVALIDITY'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
    END IF;

    -- Reserve room for the entire batch *and* a representable UIDNEXT.
    -- Include retired ledger entries and, in legacy mode, visible message UIDs.
    SELECT greatest(coalesce(max(l.imap_uid), 0), (v_destination->>'maxUid')::bigint,
                    greatest((v_destination->>'uidNext')::bigint, 1) - 1)
      INTO v_floor FROM public.tags t
      LEFT JOIN public.imap_membership_uid_ledger l ON l.tag_id = t.id
     WHERE t.mailbox_id = p_mailbox_id AND t.id = p_destination_tag_id;
    IF (v_destination->>'ready')::boolean IS NOT TRUE THEN
        SELECT greatest(coalesce(max(m.imap_uid), 0), v_floor)
          INTO v_floor FROM public.messages m JOIN public.message_tags mt
            ON (mt.message_id, mt.received_at) = (m.id, m.received_at)
         WHERE m.mailbox_id = p_mailbox_id AND mt.tag_id = p_destination_tag_id AND mt.is_primary;
    END IF;
    IF v_floor > 4294967294 - v_count THEN
        RAISE EXCEPTION 'IMAP COPY UID exhausted'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
    END IF;

    -- V035 serializes attachment edits on the locked parents. Validate every
    -- source before advancing UIDNEXT or charging quota. SMTP delivery and
    -- submission may keep all parts in the original MIME object. FETCH checks
    -- its bytes and digest. A wire key never excuses a broken detached row.
    SELECT array_agg(parts.total ORDER BY i.ord) INTO v_attachment_counts
      FROM unnest(p_message_ids, p_received_ats) WITH ORDINALITY i(id, at_time, ord)
      JOIN public.messages m ON (m.id, m.received_at) = (i.id, i.at_time)
      CROSS JOIN LATERAL (
          SELECT count(*) AS total, count(b.sha256) AS live
            FROM public.message_attachments a
            LEFT JOIN public.blobs b ON b.sha256 = a.blob_sha256 AND b.size_bytes = a.size_bytes
              AND public.blob_gc_lock_key(a.blob_sha256) = ANY(v_keys)
              AND NOT EXISTS (SELECT 1 FROM public.blob_gc_state g
                              WHERE g.blob_sha256 = a.blob_sha256 AND g.gc_state = 'purging')
           WHERE (a.message_id, a.received_at) = (m.id, m.received_at)
      ) parts
     WHERE m.mailbox_id = p_mailbox_id AND parts.total = parts.live
       AND (NOT m.has_attachments OR parts.total > 0
            OR (m.size_bytes > 0 AND m.raw_ref COLLATE "C" ~ '^(inbound|blobs)/[0-9a-f]{64}$'));
    IF cardinality(v_attachment_counts) IS DISTINCT FROM v_count THEN
        RAISE EXCEPTION 'IMAP COPY attachment unavailable'
            USING ERRCODE = 'BZ021', HINT = '{"type":"message_not_found"}';
    END IF;

    UPDATE public.tags SET imap_uid_next = v_floor + 1
     WHERE mailbox_id = p_mailbox_id AND id = p_destination_tag_id AND imap_uid_next <= v_floor;

    -- Charge once. The V029 ex13_quota_charge trigger on this same UPDATE
    -- enforces effective ProhibitSendReceive and emits threshold warnings.
    UPDATE public.mailboxes mb SET used_bytes = mb.used_bytes + v_bytes
     WHERE mb.id = p_mailbox_id AND mb.domain_id = v_scope.tenant_id AND mb.enabled
       AND mb.user_id IS NOT DISTINCT FROM v_scope.owner_user_id
       AND mb.used_bytes + v_bytes <= mb.quota_bytes
     RETURNING mb.litigation_hold INTO v_hold;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'IMAP COPY exceeds mailbox quota'
            USING ERRCODE = 'BZ001', HINT = '{"type":"over_quota"}';
    END IF;

    FOR source_id, source_received_at, source_uid, ordinal IN
        SELECT i.id, i.at_time, i.uid, i.ord
          FROM unnest(p_message_ids, p_received_ats, p_source_uids) WITH ORDINALITY i(id, at_time, uid, ord)
         ORDER BY i.ord
    LOOP
        SELECT m.* INTO STRICT v_message FROM public.messages m
         WHERE m.mailbox_id = p_mailbox_id AND m.id = source_id AND m.received_at = source_received_at;
        v_uid := public.imap_membership_uid_allocate(p_destination_tag_id);
        IF v_uid NOT BETWEEN 1 AND 4294967294 THEN
            RAISE EXCEPTION 'IMAP COPY UID exhausted'
                USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
        END IF;

        -- Defaults clear deletion, scheduling, reminders and reply authority.
        -- Explicit false prevents legacy undo lookup by the shared RFC ID.
        INSERT INTO public.messages (
            mailbox_id, folder_id, imap_uid, received_at, message_id, subject,
            from_addr, from_name, sender_addr, to_addrs, cc_addrs, bcc_addrs,
            reply_to, in_reply_to, references_hdr, body_text, body_html, size_bytes,
            has_attachments, is_read, is_flagged, is_answered, is_draft, categories,
            thread_id, spam_score, spam_headers, spf_result, dkim_result, dmarc_result,
            raw_ref, held, sent_at, dkim_selector, dkim_domain, crypto_type, priority,
            sensitivity, read_receipt_requested, delivery_receipt_requested, vote_options, vote_response,
            is_external, sender_display_name, is_name_spoof, is_first_time,
            list_unsubscribe, list_id, smime_status, smime_signer_email, smime_signer_cn,
            smime_issuer_cn, submission_handed_off, imap_append_message_id
        ) VALUES (
            p_mailbox_id, p_destination_tag_id, v_uid, source_received_at, v_message.message_id,
            v_message.subject, v_message.from_addr, v_message.from_name, v_message.sender_addr,
            v_message.to_addrs, v_message.cc_addrs, v_message.bcc_addrs, v_message.reply_to,
            v_message.in_reply_to, v_message.references_hdr, v_message.body_text, v_message.body_html,
            v_message.size_bytes, v_message.has_attachments, v_message.is_read, v_message.is_flagged,
            v_message.is_answered, v_message.is_draft, v_message.categories, v_message.thread_id,
            v_message.spam_score, v_message.spam_headers, v_message.spf_result, v_message.dkim_result,
            v_message.dmarc_result, v_message.raw_ref, v_message.held OR v_hold, v_message.sent_at,
            v_message.dkim_selector, v_message.dkim_domain, v_message.crypto_type, v_message.priority,
            v_message.sensitivity, v_message.read_receipt_requested, v_message.delivery_receipt_requested,
            v_message.vote_options, v_message.vote_response, v_message.is_external, v_message.sender_display_name,
            v_message.is_name_spoof, v_message.is_first_time, v_message.list_unsubscribe,
            v_message.list_id, v_message.smime_status, v_message.smime_signer_email,
            v_message.smime_signer_cn, v_message.smime_issuer_cn, false, v_message.imap_append_message_id
        ) RETURNING id, received_at INTO STRICT destination_id, destination_received_at;

        INSERT INTO public.message_tags (message_id, received_at, tag_id, added_by, is_primary, imap_uid)
        VALUES (destination_id, destination_received_at, p_destination_tag_id, 'imap', true, v_uid)
        RETURNING imap_uid INTO STRICT destination_uid;
        IF destination_uid IS DISTINCT FROM v_uid THEN
            RAISE EXCEPTION 'IMAP COPY allocation changed' USING ERRCODE = '40001';
        END IF;

        -- Apply the current policy and keep stronger source protection. An
        -- explicit hold wins even with an expired timestamp. NULL is forever.
        PERFORM public.tag_retention(destination_id, destination_received_at, p_mailbox_id);
        INSERT INTO public.message_retention_tags (message_id, received_at, policy_id, expires_at)
        SELECT destination_id, destination_received_at, r.policy_id, r.expires_at
          FROM public.messages m JOIN public.message_retention_tags r
            ON (r.message_id, r.received_at) = (m.id, m.received_at)
          JOIN public.retention_policies p ON p.id = r.policy_id
         WHERE m.mailbox_id = p_mailbox_id AND m.id = source_id AND m.received_at = source_received_at
         FOR SHARE OF r, p
        ON CONFLICT (message_id, received_at) DO UPDATE
           SET policy_id = excluded.policy_id, expires_at = excluded.expires_at
         WHERE EXISTS (
            SELECT 1 FROM public.messages copy
              JOIN public.retention_policies src ON src.id = excluded.policy_id
              JOIN public.retention_policies dst ON dst.id = message_retention_tags.policy_id
             WHERE copy.mailbox_id = p_mailbox_id
               AND (copy.id, copy.received_at) = (message_retention_tags.message_id, message_retention_tags.received_at)
               AND (src.action = 'hold', coalesce(excluded.expires_at, 'infinity'::timestamptz))
                 > (dst.action = 'hold', coalesce(message_retention_tags.expires_at, 'infinity'::timestamptz))
         );

        -- Recheck publication at insert and keep the normal V035 recoverable
        -- preimages for historical held messages.
        INSERT INTO public.message_attachments (
            message_id, received_at, blob_sha256, filename, content_id, content_type, disposition, size_bytes
        )
        SELECT destination_id, destination_received_at, a.blob_sha256, a.filename, a.content_id,
               a.content_type, a.disposition, a.size_bytes
          FROM public.message_attachments a
          JOIN public.messages m ON (m.id, m.received_at) = (a.message_id, a.received_at)
          JOIN public.blobs b ON b.sha256 = a.blob_sha256 AND b.size_bytes = a.size_bytes
         WHERE m.mailbox_id = p_mailbox_id AND m.id = source_id AND m.received_at = source_received_at
           AND public.blob_gc_lock_key(a.blob_sha256) = ANY(v_keys)
           AND NOT EXISTS (SELECT 1 FROM public.blob_gc_state g
                           WHERE g.blob_sha256 = a.blob_sha256 AND g.gc_state = 'purging')
         ORDER BY a.id;
        GET DIAGNOSTICS v_locked = ROW_COUNT;
        IF v_locked IS DISTINCT FROM v_attachment_counts[ordinal] THEN
            RAISE EXCEPTION 'IMAP COPY attachment unavailable'
                USING ERRCODE = 'BZ021', HINT = '{"type":"message_not_found"}';
        END IF;
        PERFORM public.notify_state_change(p_mailbox_id, p_destination_tag_id, destination_id, 'created');
        RETURN NEXT;
    END LOOP;
    INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, details)
    VALUES (p_mailbox_id, v_scope.actor_user_id, 'imap_copy',
            jsonb_build_object('source_tag_id', p_source_tag_id, 'destination_tag_id', p_destination_tag_id,
                               'count', v_count, 'bytes', v_bytes));
END;
$$;

-- Source: sql/reducers/imap_modseq.sql

CREATE OR REPLACE FUNCTION imap_vanished_uids_since(
  p_mailbox_id         BIGINT,
  p_tag_id             BIGINT,
  p_since_modseq       BIGINT,
  p_use_membership_uid BOOLEAN  DEFAULT FALSE,
  p_known_uids         BIGINT[] DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_scoped_mb       BIGINT;
  v_current         BIGINT;
  v_recovery_source BOOLEAN;
  v_highest         BIGINT;
  v_since_modseq    BIGINT := GREATEST(COALESCE(p_since_modseq, 0), 0);
  v_since_state     BIGINT := GREATEST(GREATEST(COALESCE(p_since_modseq, 0), 0) - 1, 0);
  v_oldest          BIGINT;
  v_tombstone_floor TIMESTAMPTZ;
  v_cursor_at       TIMESTAMPTZ;
  v_resync          BOOLEAN  := FALSE;
  v_vanished        BIGINT[] := '{}'::BIGINT[];
BEGIN
  -- Fail-closed GUC scope check: only superuser / BYPASSRLS roles may query
  -- across mailboxes; setjoin_app MUST match app.current_mailbox_id = p_mailbox_id.
  IF NOT EXISTS (
    SELECT 1
      FROM pg_catalog.pg_roles r
     WHERE r.rolname = current_user
       AND (r.rolsuper OR r.rolbypassrls)
  ) THEN
    v_scoped_mb := CASE
      WHEN pg_catalog.current_setting('app.current_mailbox_id', TRUE) ~ '^[0-9]+$'
      THEN pg_catalog.current_setting('app.current_mailbox_id', TRUE)::BIGINT
      ELSE NULL
    END;
    IF v_scoped_mb IS DISTINCT FROM p_mailbox_id THEN
      RAISE EXCEPTION 'IMAP tag not found'
        USING ERRCODE = 'BZ268',
              HINT = jsonb_build_object('type', 'tag_not_found', 'tag_id', p_tag_id)::TEXT;
    END IF;
  END IF;

  -- R1: verify ownership of p_tag_id within p_mailbox_id.
  SELECT COALESCE(m.jmap_email_state, 0),
         t.exclusive_group = 'location' AND t.name <> 'Inbox'
    INTO v_current, v_recovery_source
    FROM public.mailboxes m
    JOIN public.tags t ON t.mailbox_id = m.id
   WHERE m.id = p_mailbox_id
     AND t.id = p_tag_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMAP tag not found'
      USING ERRCODE = 'BZ268',
            HINT = jsonb_build_object('type', 'tag_not_found', 'tag_id', p_tag_id)::TEXT;
  END IF;

  v_highest := v_current + 1;

  -- Future modseq → caller's cached state is ahead of server truth.
  IF v_since_modseq > v_highest THEN
    v_resync := TRUE;
  ELSIF v_current = 0 THEN
    -- Fresh mailbox with zero mutations yet (v_since_modseq <= 1 == HIGHESTMODSEQ 1).
    RETURN jsonb_build_object(
      'highestModseq',  v_highest,
      'vanished',       '[]'::JSONB,
      'resyncRequired', FALSE
    );
  ELSE
    -- Pruned cursor check (handles v_since_state = 0 too: only non-pruned when v_oldest <= 1).
    SELECT MIN(state_seq)
      INTO v_oldest
      FROM public.jmap_changes_journal
     WHERE mailbox_id = p_mailbox_id
       AND datatype = 'email';  -- R1

    IF v_oldest IS NULL OR v_since_state < v_oldest - 1 THEN
      v_resync := TRUE;
    END IF;

    -- Resync sentinel anywhere in (v_since_state, v_current] → coarse fallback.
    IF NOT v_resync AND EXISTS (
      SELECT 1
        FROM public.jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id
         AND datatype = 'email'
         AND state_seq > v_since_state
         AND op = 'resync'  -- R1
    ) THEN
      v_resync := TRUE;
    END IF;

    -- Wave 2.6 (#553) tombstone floor check: if scope revocations were pruned
    -- past the client's cursor timestamp (or cursor predates any state_seq),
    -- require a resync.
    v_tombstone_floor := public.sync_tombstone_floor_at();
    IF NOT v_resync AND v_tombstone_floor > '-infinity'::timestamptz THEN
      IF v_since_state = 0 THEN
        v_resync := TRUE;
      ELSE
        SELECT MAX(created_at)
          INTO v_cursor_at
          FROM public.jmap_changes_journal
         WHERE mailbox_id = p_mailbox_id
           AND datatype = 'email'
           AND state_seq <= v_since_state;  -- R1
        IF v_cursor_at IS NULL OR v_cursor_at < v_tombstone_floor THEN
          v_resync := TRUE;
        END IF;
      END IF;
    END IF;
  END IF;

  IF v_resync THEN
    -- Even when journal history is unavailable, a client-supplied known UID set
    -- lets us compute exact vanished UIDs without guessing. Unexpunged \Deleted
    -- messages still present in message_tags are NOT vanished.
    IF p_known_uids IS NOT NULL THEN
      SELECT COALESCE(array_agg(DISTINCT u ORDER BY u), '{}'::BIGINT[])
        INTO v_vanished
        FROM unnest(p_known_uids) AS u
       WHERE u > 0
         AND NOT EXISTS (
           SELECT 1
             FROM public.messages m
             JOIN public.message_tags mt
               ON mt.message_id = m.id
              AND mt.received_at = m.received_at
            WHERE m.mailbox_id = p_mailbox_id
              AND mt.tag_id = p_tag_id
              AND mt.is_primary = TRUE
              AND (CASE WHEN p_use_membership_uid THEN mt.imap_uid ELSE m.imap_uid END) = u
         );
    END IF;

    RETURN jsonb_build_object(
      'highestModseq',  v_highest,
      'vanished',       COALESCE(to_jsonb(v_vanished), '[]'::JSONB),
      'resyncRequired', TRUE
    );
  END IF;

  -- Up to date (no new journal rows > v_since_state).
  IF v_since_state >= v_current THEN
    RETURN jsonb_build_object(
      'highestModseq',  v_highest,
      'vanished',       '[]'::JSONB,
      'resyncRequired', FALSE
    );
  END IF;

  -- An Email/recover 'created' row can also retire a location. Match the
  -- selected tag and entity at that exact MODSEQ. A later flag change or
  -- move must never lend its legacy UID to an earlier retirement. Old
  -- recovery rows recorded the destination Inbox instead of the source.
  WITH candidates AS (
    SELECT CASE
             WHEN p_use_membership_uid THEN l.imap_uid
             WHEN j.op = 'created' THEN j.imap_uid
             ELSE COALESCE(j.imap_uid, (
               SELECT m.imap_uid FROM public.messages m
                WHERE m.id = j.entity_id AND m.mailbox_id = p_mailbox_id
                LIMIT 1
             ))
           END AS uid
      FROM public.jmap_changes_journal j
      LEFT JOIN public.imap_membership_uid_ledger l
        ON l.tag_id = p_tag_id
       AND l.message_id = j.entity_id
       AND l.active = FALSE
       AND l.retired_modseq > v_since_modseq
       AND l.retired_modseq = j.state_seq + 1
     WHERE j.mailbox_id = p_mailbox_id
       AND j.datatype = 'email'
       AND j.state_seq > v_since_state AND j.state_seq <= v_current
       AND (
         (j.op = 'created' AND v_recovery_source AND l.imap_uid IS NOT NULL
          AND j.collection_id IN (p_tag_id, public.get_tag_id('Inbox', p_mailbox_id)))
         OR (
           j.op IN ('destroyed', 'updated')
           AND (
             l.imap_uid IS NOT NULL
             -- Preserve direct legacy locators, including pre-ledger
             -- destroys without a recorded collection. A creation alone
             -- is never evidence of a removal.
             OR (p_use_membership_uid IS NOT TRUE AND (
               j.collection_id = p_tag_id
               OR (j.op = 'destroyed' AND j.collection_id IS NULL)
             ))
           )
         )
       )
  )
  SELECT COALESCE(array_agg(DISTINCT cand.uid ORDER BY cand.uid), '{}'::BIGINT[])
    INTO v_vanished
    FROM candidates cand
   WHERE cand.uid > 0
     AND (p_known_uids IS NULL OR cand.uid = ANY(p_known_uids))
     AND NOT EXISTS (
       SELECT 1
         FROM public.messages m
         JOIN public.message_tags mt
           ON mt.message_id = m.id
          AND mt.received_at = m.received_at
        WHERE m.mailbox_id = p_mailbox_id
          AND mt.tag_id = p_tag_id
          AND mt.is_primary = TRUE
          AND (CASE WHEN p_use_membership_uid THEN mt.imap_uid ELSE m.imap_uid END) = cand.uid
     );

  RETURN jsonb_build_object(
    'highestModseq',  v_highest,
    'vanished',       COALESCE(to_jsonb(v_vanished), '[]'::JSONB),
    'resyncRequired', FALSE
  );
END;
$$;

-- Source: sql/reducers/imap_store_deleted.sql

CREATE OR REPLACE FUNCTION public.imap_store_deleted(
    p_mailbox_id  BIGINT,
    p_tag_id      BIGINT,
    p_message_ids BIGINT[],
    p_deleted     BOOLEAN
) RETURNS TABLE (changed_count BIGINT, charged_bytes BIGINT, used_after BIGINT)
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_actor        BIGINT := NULLIF(current_setting('app.current_user_id', true), '')::bigint;
    v_owner        BIGINT;
    v_count        BIGINT;
    v_distinct     BIGINT;
    v_ids          BIGINT[];
    v_id           BIGINT;
BEGIN
    IF p_deleted IS NULL OR COALESCE(cardinality(p_message_ids), 0) NOT BETWEEN 1 AND 10000
       OR array_ndims(p_message_ids) <> 1 THEN
        RAISE EXCEPTION 'Invalid IMAP STORE batch'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
    END IF;

    -- #481: mailbox, then messages by ID, then their selected memberships.
    SELECT mb.user_id, mb.used_bytes INTO v_owner, used_after
      FROM public.mailboxes mb
     WHERE mb.id = p_mailbox_id AND mb.enabled
       AND current_setting('app.current_mailbox_id', true) = p_mailbox_id::text
       FOR UPDATE OF mb;
    -- Grant and revoke take this mailbox lock. Re-read live permissions
    -- afterwards, including when the caller already selected the mailbox.
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1 FROM public.tags t
        JOIN public.users u ON u.id = v_actor AND u.enabled
        WHERE t.id = p_tag_id AND t.mailbox_id = p_mailbox_id AND t.imap_expose
          AND public.mailbox_lifecycle_access_allowed(p_mailbox_id)
          AND (v_owner = v_actor OR public.rls_mailbox_delegate_for_current_user(
              p_mailbox_id, ARRAY['full_access']))
    ) THEN
        RAISE EXCEPTION 'IMAP tag not found'
            USING ERRCODE = 'BZ268',
                  HINT = jsonb_build_object('type','notFound','tag_id',p_tag_id)::text;
    END IF;

    PERFORM 1 FROM public.messages m
     WHERE m.mailbox_id = p_mailbox_id AND m.id = ANY(p_message_ids)
     ORDER BY m.id, m.received_at FOR UPDATE;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    IF v_count <> cardinality(p_message_ids) THEN
        RAISE EXCEPTION 'IMAP STORE target unavailable'
            USING ERRCODE = 'BZ020', HINT = '{"type":"message_not_found"}';
    END IF;

    -- A missing, foreign, duplicate or ambiguous partition key rejects the
    -- whole batch. Replaying an already applied flag has no side effects.
    WITH targets AS (
        SELECT m.id, m.is_deleted, requested.ordinal
          FROM unnest(p_message_ids) WITH ORDINALITY AS requested(id, ordinal)
          JOIN public.messages m ON m.id = requested.id AND m.mailbox_id = p_mailbox_id
          JOIN public.message_tags mt
            ON mt.message_id = m.id AND mt.received_at = m.received_at
         WHERE mt.tag_id = p_tag_id AND mt.is_primary
         ORDER BY m.id, m.received_at FOR UPDATE OF mt
    )
    SELECT count(*), count(DISTINCT id),
           COALESCE(array_agg(id ORDER BY ordinal) FILTER (WHERE is_deleted <> p_deleted), '{}')
      INTO v_count, v_distinct, v_ids FROM targets;
    IF v_count <> cardinality(p_message_ids) OR v_count <> v_distinct THEN
        RAISE EXCEPTION 'IMAP STORE target unavailable'
            USING ERRCODE = 'BZ020', HINT = '{"type":"message_not_found"}';
    END IF;

    -- An IMAP \Deleted mark is still an addressable membership until
    -- EXPUNGE/CLOSE. Only JMAP soft deletion starts the worker's expiry
    -- clock. Otherwise a sweep could retire a UID with no VANISHED journal.
    WITH changed AS (
        UPDATE public.messages m
           SET is_deleted = p_deleted, deleted_at = NULL
         WHERE m.mailbox_id = p_mailbox_id AND m.id = ANY(v_ids)
           AND m.is_deleted <> p_deleted AND m.size_bytes >= 0
        RETURNING m.size_bytes, m.is_deleted, m.deleted_at
    )
    SELECT count(*), COALESCE(sum(size_bytes), 0)
      INTO changed_count, charged_bytes FROM changed
     WHERE is_deleted = p_deleted AND deleted_at IS NULL;
    IF changed_count <> cardinality(v_ids) THEN
        RAISE EXCEPTION 'IMAP STORE target changed'
            USING ERRCODE = 'BZ020', HINT = '{"type":"message_not_found"}';
    END IF;

    -- JMAP recovery and startup_recovery charge every live message exactly
    -- once. Hold history protects the original independently of live quota.
    -- The membership counter triggers own the IMAP tags until EXPUNGE.
    IF charged_bytes > 0 THEN
        UPDATE public.mailboxes mb
           SET used_bytes = CASE WHEN p_deleted THEN GREATEST(0, mb.used_bytes - charged_bytes)
                                 ELSE mb.used_bytes + charged_bytes END
         WHERE mb.id = p_mailbox_id
           AND (p_deleted OR mb.used_bytes + charged_bytes <= mb.quota_bytes)
        RETURNING mb.used_bytes INTO used_after;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'IMAP restore exceeds quota'
                USING ERRCODE = 'BZ001', HINT = '{"type":"over_quota"}';
        END IF;
    END IF;

    -- Preserve STORE's per-message journal and MODSEQ order.
    FOREACH v_id IN ARRAY v_ids LOOP
        PERFORM public.notify_state_change(p_mailbox_id, NULL, v_id,
            CASE WHEN p_deleted THEN 'destroyed' ELSE 'created' END);
    END LOOP;
    RETURN NEXT;
END;
$$;

-- Source: sql/reducers/jmap_calendar.sql

CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_create_with_replace(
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
  v_component       TEXT;
  v_rdate           TIMESTAMPTZ[];
  v_created         JSONB := '{}'::JSONB;
  v_notCreated      JSONB := '{}'::JSONB;
  v_old_state       BIGINT;
  v_new_state       BIGINT;
  v_attendee        JSONB;
  v_delegated_from  TEXT;
  v_target          public.mailboxes%ROWTYPE;
  v_invited         BOOLEAN;
  v_organizer       TEXT;
  v_organizer_name  TEXT;
  v_organizers      TEXT[];
  v_actor_mbox      BIGINT;
  v_grants          UUID[];
  v_calendar_ids    BIGINT[];
  v_default_id      BIGINT;
  v_delegates       JSONB;
  v_delegate        JSONB;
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

    PERFORM 1 FROM public.mailboxes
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

    PERFORM 1 FROM public.calendars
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

  IF NOT public.rls_caller_is_privileged() AND
     (p_actor_id IS NULL OR p_actor_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint
      OR public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE) THEN
    RAISE EXCEPTION 'Invalid calendar actor' USING ERRCODE = '42501';
  END IF;
  SELECT array_agg(DISTINCT e.obj->>'delegatedFrom') INTO v_organizers
    FROM jsonb_each(p_creates) e(k, obj)
   WHERE NULLIF(e.obj->>'delegatedFrom', '') IS NOT NULL;
  IF v_organizers IS NOT NULL AND p_actor_id IS NOT NULL THEN
    SELECT g.actor_mailbox_id, g.grant_instances INTO STRICT v_actor_mbox, v_grants
      FROM public.calendar_lock_delegate_grants(p_mailbox_id, p_actor_id, v_organizers) g;
    SELECT m.* INTO v_target FROM public.mailboxes m
     WHERE m.id = p_mailbox_id AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id);
  ELSE
    SELECT m.* INTO v_target FROM public.mailboxes m
     WHERE m.id = p_mailbox_id AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
     FOR KEY SHARE;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar mailbox unavailable' USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;
  -- Freeze the default and the complete set of owned calendars. A newly
  -- visible calendar must not introduce another lock inside the item loop.
  SELECT array_agg(id), min(id) FILTER (WHERE is_default)
    INTO v_calendar_ids, v_default_id
    FROM (
      SELECT c.id, c.is_default FROM public.calendars c
       WHERE c.mailbox_id = p_mailbox_id AND (
         c.id = v_replace_cal_id OR c.id IN (
           SELECT CASE WHEN (e.obj->>'calendarId') ~ '^[0-9]{1,18}$'
             THEN (e.obj->>'calendarId')::BIGINT END
           FROM jsonb_each(p_creates) e(k, obj)
         ) OR (c.is_default AND EXISTS (
           SELECT 1 FROM jsonb_each(p_creates) e(k, obj)
           WHERE NULLIF(e.obj->>'calendarId', '') IS NULL
         )))
       ORDER BY c.id FOR NO KEY UPDATE
    ) locked;

  -- Finish all ACL locks before the first replacement DELETE or event INSERT.
  IF cardinality(v_grants) > 0 THEN
    SELECT jsonb_object_agg(e.k, to_jsonb(d)) INTO v_delegates
      FROM (
        SELECT k, obj, CASE WHEN obj->>'calendarId' IS NULL THEN v_default_id
                            WHEN obj->>'calendarId' ~ '^[0-9]{1,18}$' THEN (obj->>'calendarId')::bigint
                       END AS calendar_id
          FROM jsonb_each(p_creates) items(k, obj)
         WHERE NULLIF(obj->>'delegatedFrom', '') IS NOT NULL
         ORDER BY calendar_id
      ) e
      CROSS JOIN LATERAL public.calendar_delegate_invitation(
        p_mailbox_id, e.calendar_id, p_actor_id, e.obj->>'delegatedFrom',
        e.obj->>'delegateMode', v_actor_mbox, v_grants) d
     WHERE e.calendar_id = ANY(v_calendar_ids);
  END IF;
  v_old_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    v_in_delete_phase := FALSE;
    v_did_replace := FALSE;
    BEGIN
      v_calendar_id := COALESCE((v_obj->>'calendarId')::BIGINT, v_default_id);

      IF v_calendar_id IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'No default calendar'));
        CONTINUE;
      END IF;

      IF (v_calendar_id = ANY(v_calendar_ids)) IS NOT TRUE THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Calendar not found'));
        CONTINUE;
      END IF;

      v_component := CASE WHEN v_obj ? 'componentType' THEN v_obj->>'componentType' ELSE 'VEVENT' END;
      -- Match the availability limit, retaining one extra entry to reject overflow.
      v_rdate := ARRAY(
        SELECT d::TIMESTAMPTZ
        FROM jsonb_array_elements_text(NULLIF(v_obj->'rdate', 'null'::JSONB)) d
        LIMIT 4097
      );
      IF v_component IS NULL OR v_component NOT IN ('VEVENT', 'VTODO')
         OR cardinality(v_rdate) > 4096
         OR EXISTS (SELECT 1 FROM unnest(v_rdate) d WHERE isfinite(d) IS NOT TRUE)
         OR jsonb_typeof(v_obj->'attendees') NOT IN ('array', 'null') THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar component, dates or attendees'));
        CONTINUE;
      END IF;

      -- Resolve the organizer independently for each invitation in a batch.
      v_invited := CASE WHEN jsonb_typeof(v_obj->'attendees') = 'array'
        THEN jsonb_array_length(v_obj->'attendees') > 0 ELSE false END;
      v_delegated_from := NULLIF(v_obj->>'delegatedFrom', '');
      v_organizer := NULLIF(v_obj#>>'{organizer,email}', '');
      v_organizer_name := NULLIF(v_obj#>>'{organizer,name}', '');
      IF v_delegated_from IS NOT NULL THEN
        v_delegate := v_delegates->v_key;
        IF v_delegate IS NULL OR v_obj->>'privacy' IN ('private','secret') THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'forbidden', 'description', 'Calendar delegation unavailable'));
          CONTINUE;
        END IF;
        v_organizer := v_delegated_from;
        v_organizer_name := v_delegate->>'organizer_name';
      ELSIF v_target.user_id IS DISTINCT FROM p_actor_id OR v_obj->>'delegateMode' IS NOT NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key, jsonb_build_object('type','forbidden'));
        CONTINUE;
      ELSIF v_invited THEN
        SELECT m.email, COALESCE(u.display_name,m.display_name) INTO v_organizer, v_organizer_name
          FROM public.mailboxes m JOIN public.users u ON u.id = m.user_id AND u.enabled
         WHERE m.id = p_mailbox_id AND m.user_id = p_actor_id AND m.enabled
           AND EXISTS (SELECT 1 FROM public.resolve_identity(m.email) ri
                        WHERE ri.user_id = p_actor_id AND ri.primary_mailbox = m.id);
        IF NOT FOUND THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key, jsonb_build_object('type','forbidden'));
          CONTINUE;
        END IF;
      END IF;

      -- Reject unsupported RRULE frequencies / sub-day / Easter parts at create time.
      v_rrule_err := public.validate_rrule(v_obj->>'recurrenceRule');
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
        DELETE FROM public.calendar_events ce
        USING public.calendars c
        WHERE ce.calendar_id = c.id
          AND c.id = v_replace_cal_id
          AND c.mailbox_id = p_mailbox_id
          AND ce.uid = v_uid
          AND ce.id = ANY(v_orig_ids);
        v_in_delete_phase := FALSE;
        v_did_replace := TRUE;
      END IF;

      INSERT INTO public.calendar_events (
        calendar_id, uid, component_type, title, description, location, color,
        due_at, completed_at, percent_complete, priority,
        start_at, end_at, all_day, timezone, status, transp, classification,
        valarm, rrule, rdate, is_meeting, organizer_email, organizer_name, sequence, etag, jmap_state
      ) VALUES (
        v_calendar_id,
        v_uid,
        v_component,
        COALESCE(v_obj->>'title', 'Untitled'),
        v_obj->>'description',
        v_obj->>'location',
        v_obj->>'color',
        CASE WHEN v_component = 'VTODO' THEN (v_obj->>'dueAt')::TIMESTAMPTZ END,
        CASE WHEN v_component = 'VTODO' THEN (v_obj->>'completedAt')::TIMESTAMPTZ END,
        CASE WHEN v_component = 'VTODO' THEN (v_obj->>'percentComplete')::INT END,
        CASE WHEN v_component = 'VTODO' THEN (v_obj->>'priority')::INT END,
        -- Tasks may have only a due date, or no dates at all.
        COALESCE((v_obj->>'start')::TIMESTAMPTZ, CASE WHEN v_component = 'VEVENT' THEN now() END),
        COALESCE((v_obj->>'end')::TIMESTAMPTZ, CASE WHEN v_component = 'VEVENT' THEN now() + interval '1 hour' END),
        COALESCE((v_obj->>'isAllDay')::BOOL, FALSE),
        COALESCE(NULLIF(v_obj->>'timeZone', ''), 'UTC'),
        COALESCE(v_obj->>'status', CASE WHEN v_component = 'VTODO' THEN 'needs-action' ELSE 'confirmed' END),
        -- freeBusyStatus: 'free' → TRANSPARENT; anything else (incl. absent) → OPAQUE/busy.
        CASE WHEN v_obj->>'freeBusyStatus' = 'free' THEN 'TRANSPARENT' ELSE 'OPAQUE' END,
        -- privacy (RFC 8984) → iCal CLASS: private→PRIVATE, secret→CONFIDENTIAL, else PUBLIC.
        CASE v_obj->>'privacy' WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END,
        -- valarm (RFC 8984 alerts): the client sends an array of {trigger:<ISO>, action}
        -- with ABSOLUTE trigger instants; scan_due_reminders() enqueues each element whose
        -- trigger has passed. Stored verbatim as jsonb (NULL when absent).
        v_obj->'valarm',
        v_obj->>'recurrenceRule',
        NULLIF(v_rdate, '{}'::TIMESTAMPTZ[]),
        v_invited, v_organizer, v_organizer_name,
        COALESCE((v_obj->>'sequence')::INT, 0),
        public.generate_etag(),
        -- Per-row jmap_state must be monotonic within the mailbox: a literal 1 does
        -- not advance MAX(calendar_events.jmap_state) once the mailbox holds events
        -- past state 1 (event_query/itip read that MAX), so a state-polling reader
        -- would miss the create. Stamp MAX+1 (mirrors the jmap_task create fix).
        (SELECT COALESCE(MAX(ce2.jmap_state), 0) + 1
           FROM public.calendar_events ce2
           JOIN public.calendars c2 ON c2.id = ce2.calendar_id
          WHERE c2.mailbox_id = p_mailbox_id)
      )
      RETURNING id INTO v_event_id;

      IF v_delegated_from IS NOT NULL THEN
        INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
        VALUES (p_mailbox_id, p_actor_id, 'calendar_delegated_create', jsonb_build_object(
          'calendarId', v_calendar_id, 'eventId', v_event_id, 'organizerEmail', v_organizer,
          'mode', v_delegate->>'permission', 'grantInstance', v_delegate->>'grant_instance',
          'sentBy', v_delegate->>'sent_by'));
      END IF;

      -- Insert attendees if provided
      IF jsonb_typeof(v_obj->'attendees') = 'array' THEN
        FOR v_attendee IN SELECT * FROM jsonb_array_elements(v_obj->'attendees')
        LOOP
          INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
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
      PERFORM public.notify_calendar_state(p_mailbox_id, v_event_id, v_calendar_id, 'event_created');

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

  v_new_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.jmap_calendar_event_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_result    JSONB := '[]'::JSONB;
  v_row       RECORD;
  v_attendees JSONB;
  v_free_busy_status TEXT;
  v_state     BIGINT;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  v_state := entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_row IN
    SELECT ce.*, c.mailbox_id
    FROM calendar_events ce
    JOIN calendars c ON c.id = ce.calendar_id
    WHERE c.mailbox_id = p_mailbox_id
      AND ce.id = ANY(p_ids)
    ORDER BY ce.start_at
  LOOP
    SELECT jsonb_agg(jsonb_build_object(
      'name', ea.name,
      'email', ea.email,
      'role', ea.role,
      'participationStatus', ea.status,
      'expectReply', ea.rsvp
    )) INTO v_attendees
    FROM event_attendees ea
    WHERE ea.event_id = v_row.id;

    -- Compare the same Show As values that a direct read of each row returns.
    v_free_busy_status := CASE
      WHEN v_row.status = 'tentative' THEN 'tentative'
      WHEN v_row.transp = 'TRANSPARENT' THEN 'free'
      ELSE 'busy'
    END;

    v_result := v_result || jsonb_build_object(
      'id', v_row.id::TEXT,
      'calendarId', v_row.calendar_id::TEXT,
      'uid', v_row.uid,
      'title', v_row.title,
      'description', v_row.description,
      'location', v_row.location,
      'color', v_row.color,
      'start', v_row.start_at,
      'end', v_row.end_at,
      'isAllDay', v_row.all_day,
      'timeZone', v_row.timezone,
      'status', v_row.status,
      'freeBusyStatus', v_free_busy_status,
      -- privacy (RFC 8984 JSCalendar) ← iCal CLASS: PRIVATE→private, CONFIDENTIAL→secret, else public.
      'privacy', CASE v_row.classification
        WHEN 'PRIVATE' THEN 'private' WHEN 'CONFIDENTIAL' THEN 'secret' ELSE 'public' END,
      'recurrenceRule', v_row.rrule,
      -- valarm (alerts): the stored absolute-trigger reminder array; the client reads it
      -- back to prefill the "Remind me" control when editing.
      'valarm', v_row.valarm,
      -- recurrenceId (RFC 8984): this row IS a detached occurrence of another series —
      -- carried on the OVERRIDE row, not the master.
      'recurrenceId', CASE WHEN v_row.recurrence_override IS NOT NULL
        THEN to_char(v_row.recurrence_override AT TIME ZONE COALESCE(v_row.timezone, 'UTC'),
                     'YYYY-MM-DD"T"HH24:MI:SS') END,
      -- recurrenceOverrides (RFC 8984): carried on the MASTER only — one entry per
      -- detached occurrence (the override row's patch vs. the master, keyed by the
      -- occurrence's LocalDateTime) plus one {"excluded":true} entry per pure EXDATE
      -- that has no backing override row (deleted, not edited).
      'recurrenceOverrides', CASE
        WHEN v_row.rrule IS NOT NULL AND v_row.recurrence_override IS NULL THEN
          COALESCE((
            SELECT jsonb_object_agg(
              to_char(o.recurrence_override AT TIME ZONE COALESCE(v_row.timezone, 'UTC'),
                      'YYYY-MM-DD"T"HH24:MI:SS'),
              jsonb_strip_nulls(jsonb_build_object(
                'title',       NULLIF(o.title, v_row.title),
                'start',       o.start_at,
                'end',         o.end_at,
                'location',    NULLIF(o.location, v_row.location),
                'description', NULLIF(o.description, v_row.description),
                'status',      NULLIF(o.status, v_row.status),
                'freeBusyStatus', NULLIF(CASE
                  WHEN o.status = 'tentative' THEN 'tentative'
                  WHEN o.transp = 'TRANSPARENT' THEN 'free'
                  ELSE 'busy'
                END, v_free_busy_status))))
            FROM calendar_events o
            WHERE o.calendar_id = v_row.calendar_id AND o.uid = v_row.uid   -- R1: same owner-scoped calendar
              AND o.recurrence_override IS NOT NULL
          ), '{}'::jsonb)
          ||
          COALESCE((
            SELECT jsonb_object_agg(
              to_char(x AT TIME ZONE COALESCE(v_row.timezone, 'UTC'), 'YYYY-MM-DD"T"HH24:MI:SS'),
              '{"excluded": true}'::jsonb)
            FROM unnest(v_row.exdate) x
            WHERE NOT EXISTS (SELECT 1 FROM calendar_events o2
              WHERE o2.calendar_id = v_row.calendar_id AND o2.uid = v_row.uid
                AND o2.recurrence_override = x)   -- exdate backing an override != excluded
          ), '{}'::jsonb)
        END,
      'attendees', COALESCE(v_attendees, '[]'::JSONB),
      'organizer', CASE WHEN v_row.organizer_email IS NOT NULL
        THEN jsonb_build_object('name', v_row.organizer_name, 'email', v_row.organizer_email) END,
      -- Meet B1 Task 16 calendar hook (spec §3.2): meeting_create.sql
      -- stamps both columns on the event's row when a setjoin Meet is
      -- attached; jmap_calendar_event_set_update's isMeeting:false patch
      -- (below) is the only client-reachable way to clear them (no delete
      -- route on the meeting itself — the meeting row survives).
      'isMeeting', v_row.is_meeting,
      'meetingUrl', v_row.meeting_url
    );
    v_found := v_found || v_row.id::TEXT;
  END LOOP;

  RETURN build_jmap_get_response(
    p_mailbox_id, v_state, v_result, v_found,
    CASE WHEN p_ids IS NOT NULL
      THEN ARRAY(SELECT x::TEXT FROM unnest(p_ids) AS x) END
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.jmap_calendar_event_query(
  p_mailbox_id  BIGINT,
  p_filter      JSONB DEFAULT NULL,
  p_sort        JSONB DEFAULT NULL,
  p_position    INT   DEFAULT 0,
  p_limit       INT   DEFAULT 50
) RETURNS JSONB SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_state       BIGINT;
  v_ids         TEXT[];  -- JMAP Id[] is strings; numeric ids 400 in CalendarEvent/get ([]string)
  v_total       INT;
  v_calendar_id BIGINT := (p_filter->>'inCalendar')::BIGINT;
  v_after       TIMESTAMPTZ := (p_filter->>'after')::TIMESTAMPTZ;
  v_before      TIMESTAMPTZ := (p_filter->>'before')::TIMESTAMPTZ;
  v_pattern     TEXT := '%' || (p_filter->>'text') || '%';
  v_order       TEXT := 'ce.start_at DESC';
BEGIN
  -- Parse sort (simplified: only property + isAscending)
  IF p_sort IS NOT NULL AND jsonb_array_length(p_sort) > 0 THEN
    v_order := CASE p_sort->0->>'property'
      WHEN 'startAt'  THEN 'ce.start_at ' || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      WHEN 'endAt'    THEN 'ce.end_at '   || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      WHEN 'title'    THEN 'ce.title '    || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      WHEN 'created'  THEN 'ce.created_at ' || CASE WHEN COALESCE((p_sort->0->>'isAscending')::BOOL, true) THEN 'ASC' ELSE 'DESC' END
      ELSE 'ce.start_at DESC'
    END;
  END IF;

  -- Only the fixed sort expressions above enter the SQL. Count and page the
  -- same set of masters, even when the requested page is empty.
  EXECUTE format($query$
    WITH scoped AS MATERIALIZED (
      SELECT c.id FROM public.calendars c
       WHERE c.mailbox_id = $1 AND ($2 IS NULL OR c.id = $2)
         -- Calendar RLS also permits shared reads. This is the personal query.
         AND (public.rls_caller_is_privileged() OR public.rls_mailbox_in_scope($1))
    ), hits AS (
      -- A detached instance may have its own UID. Resolve its series only
      -- within this calendar, after applying moves, cancellations and EXDATE.
      SELECT DISTINCT c.id AS calendar_id, coalesce(e.parent_event_uid, e.uid) AS uid
        FROM scoped c
        CROSS JOIN LATERAL public.calendar_event_occurrences(c.id, $3, $4) o
        JOIN public.calendar_events e ON e.calendar_id = c.id AND e.id = o.event_id
       WHERE $3 < $4
    ), matches AS MATERIALIZED (
      SELECT ce.id, ce.start_at, ce.end_at, ce.title, ce.created_at
        FROM scoped c
        JOIN public.calendar_events ce ON ce.calendar_id = c.id
        LEFT JOIN hits h ON h.calendar_id = c.id AND h.uid = ce.uid
       WHERE CASE WHEN $3 IS NOT NULL AND $4 IS NOT NULL THEN
                    h.calendar_id IS NOT NULL AND ce.recurrence_override IS NULL
                    AND ce.component_type = 'VEVENT' AND ce.status <> 'cancelled'
                  -- Open-ended queries retain the stored master/override rows.
                  ELSE ($3 IS NULL OR ce.end_at > $3) AND ($4 IS NULL OR ce.start_at < $4)
             END
         AND ($5 IS NULL OR ce.title ILIKE $5 OR ce.description ILIKE $5)
    )
    SELECT public.entity_state($1, 'CalendarEvent'), count(*),
           ARRAY(SELECT ce.id::TEXT FROM matches ce ORDER BY %s, ce.id LIMIT $6 OFFSET $7)
      FROM matches
  $query$, v_order) INTO v_state, v_total, v_ids
    USING p_mailbox_id, v_calendar_id, v_after, v_before, v_pattern, p_limit, p_position;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', v_state::TEXT,
    'canCalculateChanges', false,
    'position', p_position,
    'total', v_total,
    'ids', COALESCE(to_jsonb(v_ids), '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_old_state   BIGINT;
  v_new_state   BIGINT;
  v_event_cal_id BIGINT;
  v_calendar_ids BIGINT[];
  v_recurrence_override TIMESTAMPTZ;
  v_component   TEXT;
  v_rdate       TIMESTAMPTZ[];
  v_clear_meeting BOOLEAN;
  v_rrule       TEXT;
  v_rrule_err   TEXT;
BEGIN
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  v_calendar_ids := ARRAY(
    SELECT c.id FROM public.calendars c
     WHERE c.mailbox_id = p_mailbox_id AND EXISTS (
       SELECT 1 FROM public.calendar_events ce
        WHERE ce.calendar_id = c.id AND ce.id IN (
          SELECT k::BIGINT FROM jsonb_object_keys(p_updates) AS k
        )
     )
     ORDER BY c.id FOR NO KEY UPDATE
  );
  v_old_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      v_rrule := NULLIF(btrim(v_patch->>'recurrenceRule', E' \t\r\n'), '');
      IF v_patch ? 'recurrenceRule' THEN
        v_rrule_err := public.validate_rrule(v_rrule);
        IF v_rrule_err IS NOT NULL THEN
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'invalidArguments', 'description', v_rrule_err));
          CONTINUE;
        END IF;
      END IF;

      IF v_patch ? 'timeZone' AND NOT public.calendar_valid_timezone(v_patch->>'timeZone') THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar time zone'));
        CONTINUE;
      END IF;

      SELECT ce.calendar_id, ce.recurrence_override, ce.component_type
      INTO v_event_cal_id, v_recurrence_override, v_component
      FROM public.calendar_events ce
      JOIN public.calendars c ON c.id = ce.calendar_id
      WHERE ce.id = v_id AND c.mailbox_id = p_mailbox_id AND c.id = ANY(v_calendar_ids)
      FOR NO KEY UPDATE OF ce;

      IF NOT FOUND THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      IF v_patch ? 'componentType' THEN
        v_component := v_patch->>'componentType';
        IF v_component IS NULL OR v_component NOT IN ('VEVENT', 'VTODO') THEN
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid calendar component'));
          CONTINUE;
        END IF;
      END IF;
      v_rdate := ARRAY(
        SELECT d::TIMESTAMPTZ
        FROM jsonb_array_elements_text(NULLIF(v_patch->'rdate', 'null'::JSONB)) d
        LIMIT 4097
      );
      IF cardinality(v_rdate) > 4096
         OR EXISTS (SELECT 1 FROM unnest(v_rdate) d WHERE isfinite(d) IS NOT TRUE)
         OR jsonb_typeof(v_patch->'attendees') <> 'array' THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Invalid recurrence dates or attendees'));
        CONTINUE;
      END IF;
      IF v_recurrence_override IS NOT NULL AND (v_rrule IS NOT NULL OR cardinality(v_rdate) > 0) THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Detached occurrences cannot have a recurrence rule'));
        CONTINUE;
      END IF;

      v_clear_meeting := (v_patch->>'isMeeting')::BOOL IS FALSE;
      UPDATE public.calendar_events ce SET
        component_type = v_component,
        title = COALESCE(v_patch->>'title', ce.title),
        description = COALESCE(v_patch->>'description', ce.description),
        location = COALESCE(v_patch->>'location', ce.location),
        color = CASE WHEN v_patch ? 'color' THEN v_patch->>'color' ELSE ce.color END,
        -- A DAV replacement sends explicit nulls. An omitted JMAP property stays unchanged.
        start_at = CASE WHEN v_component = 'VTODO' AND v_patch ? 'start' THEN (v_patch->>'start')::TIMESTAMPTZ
                        ELSE COALESCE((v_patch->>'start')::TIMESTAMPTZ, ce.start_at) END,
        end_at = CASE WHEN v_component = 'VTODO' AND v_patch ? 'end' THEN (v_patch->>'end')::TIMESTAMPTZ
                      ELSE COALESCE((v_patch->>'end')::TIMESTAMPTZ, ce.end_at) END,
        due_at = CASE WHEN v_component = 'VTODO' AND v_patch ? 'dueAt' THEN (v_patch->>'dueAt')::TIMESTAMPTZ
                      WHEN v_component = ce.component_type THEN ce.due_at END,
        completed_at = CASE WHEN v_component = 'VTODO' AND v_patch ? 'completedAt' THEN (v_patch->>'completedAt')::TIMESTAMPTZ
                            WHEN v_component = ce.component_type THEN ce.completed_at END,
        percent_complete = CASE WHEN v_component = 'VTODO' AND v_patch ? 'percentComplete' THEN (v_patch->>'percentComplete')::INT
                                WHEN v_component = ce.component_type THEN ce.percent_complete END,
        priority = CASE WHEN v_component = 'VTODO' AND v_patch ? 'priority' THEN (v_patch->>'priority')::INT
                        WHEN v_component = ce.component_type THEN ce.priority END,
        all_day = COALESCE((v_patch->>'isAllDay')::BOOL, ce.all_day),
        timezone = CASE WHEN v_patch->>'timeZone' = '' THEN 'UTC'
                        ELSE COALESCE(v_patch->>'timeZone', ce.timezone) END,
        status = COALESCE(v_patch->>'status', ce.status),
        -- Omission keeps the rule. Null and blank strings clear it.
        rrule = CASE WHEN v_patch ? 'recurrenceRule' THEN v_rrule ELSE ce.rrule END,
        rdate = CASE WHEN v_patch ? 'rdate' THEN NULLIF(v_rdate, '{}'::TIMESTAMPTZ[]) ELSE ce.rdate END,
        -- freeBusyStatus patch-present guard: only touch transp when the key is
        -- present (an unrelated update keeps the existing value). 'tentative' is
        -- driven by status, not transp, so it maps to OPAQUE here.
        transp = CASE WHEN v_patch ? 'freeBusyStatus'
          THEN (CASE WHEN v_patch->>'freeBusyStatus' = 'free' THEN 'TRANSPARENT' ELSE 'OPAQUE' END)
          ELSE ce.transp END,
        -- privacy patch-present guard: only touch classification when the key is present.
        classification = CASE WHEN v_patch ? 'privacy'
          THEN (CASE v_patch->>'privacy' WHEN 'private' THEN 'PRIVATE' WHEN 'secret' THEN 'CONFIDENTIAL' ELSE 'PUBLIC' END)
          ELSE ce.classification END,
        -- valarm patch-present guard: the client recomputes the absolute trigger on every
        -- edit (a start-time change must move the reminder), so an event edit always resends
        -- valarm; an unrelated patch (no 'valarm' key) keeps the existing reminder.
        valarm = CASE WHEN v_patch ? 'valarm' THEN v_patch->'valarm' ELSE ce.valarm END,
        -- Only a real roster or an attached meeting can set the flag.
        is_meeting = CASE WHEN v_patch ? 'attendees' THEN
            jsonb_array_length(v_patch->'attendees') > 0 OR (ce.meeting_url IS NOT NULL AND NOT v_clear_meeting)
          WHEN v_clear_meeting THEN false ELSE ce.is_meeting END,
        meeting_url = CASE WHEN v_clear_meeting THEN NULL ELSE ce.meeting_url END,
        organizer_email = CASE WHEN v_patch ? 'organizer'
          THEN NULLIF(v_patch->'organizer'->>'email', '') ELSE ce.organizer_email END,
        organizer_name = CASE WHEN v_patch ? 'organizer'
          THEN NULLIF(v_patch->'organizer'->>'name', '') ELSE ce.organizer_name END,
        sequence = COALESCE((v_patch->>'sequence')::INT, ce.sequence),
        updated_at = now(),
        jmap_state = ce.jmap_state + 1,
        etag = public.generate_etag()
      FROM public.calendars c
      WHERE ce.id = v_id AND ce.calendar_id = v_event_cal_id
        AND c.id = ce.calendar_id AND c.mailbox_id = p_mailbox_id;

      IF NOT FOUND THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT, jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      -- Replace the whole roster in this item's savepoint, including an explicit [].
      -- A constraint failure restores the old rows, event and ETag together.
      IF v_patch ? 'attendees' THEN
        DELETE FROM public.event_attendees a
        USING public.calendar_events ce, public.calendars c
        WHERE a.event_id = ce.id AND ce.id = v_id AND ce.calendar_id = v_event_cal_id
          AND c.id = ce.calendar_id AND c.mailbox_id = p_mailbox_id;

        INSERT INTO public.event_attendees (event_id, email, name, role, status, rsvp)
        SELECT ce.id, a->>'email', a->>'name', COALESCE(a->>'role', 'required'),
               COALESCE(a->>'participationStatus', 'needs-action'),
               COALESCE((a->>'expectReply')::BOOL, TRUE)
        FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id
        CROSS JOIN jsonb_array_elements(v_patch->'attendees') a
        WHERE ce.id = v_id AND ce.calendar_id = v_event_cal_id AND c.mailbox_id = p_mailbox_id;
      END IF;

      PERFORM public.notify_calendar_state(p_mailbox_id, v_id, v_event_cal_id, 'event_updated');
      v_updated := v_updated || to_jsonb(v_id);
    EXCEPTION
      WHEN deadlock_detected OR query_canceled OR transaction_rollback THEN
        RAISE;
      WHEN OTHERS THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  v_new_state := public.entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/jmap_contact.sql
CREATE OR REPLACE FUNCTION jmap_contact_query(
  p_mailbox_id  BIGINT,
  p_filter      JSONB DEFAULT NULL,
  p_sort        JSONB DEFAULT NULL,
  p_position    INT   DEFAULT 0,
  p_limit       INT   DEFAULT 50
) RETURNS JSONB AS $$
DECLARE
  v_state       BIGINT;
  v_ids         TEXT[];  -- JMAP Id[] is strings; numeric ids 400 in ContactCard/get ([]string)
  v_total       INT;
  v_where       TEXT := 'ab.mailbox_id = $1';
  v_order       TEXT := 'c.display_name ASC, c.id ASC';
  v_pat         TEXT;
BEGIN
  -- A4: the ContactCard /changes token is the monotonic entity_state counter
  -- (bumped by trg_journal_contact), decoupled from AddressBook.
  v_state := entity_state(p_mailbox_id, 'ContactCard');

  IF p_filter IS NOT NULL THEN
    IF p_filter ? 'inAddressBook' THEN
      v_where := v_where || format(' AND c.addressbook_id = %s', (p_filter->>'inAddressBook')::BIGINT);
    END IF;
    IF p_filter ? 'text' THEN
      v_pat := '%' || (p_filter->>'text') || '%';
      v_where := v_where || format(
        ' AND (c.display_name ILIKE %L OR c.company ILIKE %L OR c.emails::TEXT ILIKE %L)',
        v_pat, v_pat, v_pat
      );
    END IF;
  END IF;

  EXECUTE format('SELECT COUNT(*) FROM contacts c JOIN addressbooks ab ON ab.id = c.addressbook_id WHERE %s', v_where)
    INTO v_total USING p_mailbox_id;

  EXECUTE format(
    'SELECT array_agg(id::TEXT) FROM (
      SELECT c.id FROM contacts c JOIN addressbooks ab ON ab.id = c.addressbook_id WHERE %s ORDER BY %s LIMIT %s OFFSET %s
    ) sub',
    v_where, v_order, p_limit, p_position
  ) INTO v_ids USING p_mailbox_id;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', v_state::TEXT,
    'canCalculateChanges', false,
    'position', p_position,
    'total', v_total,
    'ids', COALESCE(to_jsonb(v_ids), '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/jmap_email.sql

CREATE OR REPLACE FUNCTION public.jmap_email_read_state(p_mailbox_id BIGINT)
RETURNS BIGINT STABLE SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor BIGINT := NULLIF(current_setting('app.current_user_id', true), '')::bigint;
  v_state BIGINT;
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
          mb.id, ARRAY['read','full_access']))
      ))
    )
  );
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;
  RETURN v_state;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.jmap_email_set_snooze(
  p_mailbox_id BIGINT,
  p_message_id BIGINT,
  p_until TIMESTAMPTZ
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_hint TEXT;
  v_error TEXT;
BEGIN
  BEGIN
    RETURN public.message_snooze(p_mailbox_id, p_message_id, p_until);
  EXCEPTION WHEN SQLSTATE 'BZ030' OR SQLSTATE 'BZ031' THEN
    GET STACKED DIAGNOSTICS v_hint = PG_EXCEPTION_HINT;
    IF v_hint IS JSON OBJECT THEN
      CASE
        WHEN SQLSTATE = 'BZ030' AND v_hint::jsonb->>'type' = 'message_not_found' THEN
          v_error := 'notFound';
        WHEN SQLSTATE = 'BZ031' AND v_hint::jsonb->>'type' = 'snooze_past' THEN
          v_error := 'invalidArguments';
        ELSE
          RAISE;
      END CASE;
    ELSE
      RAISE;
    END IF;
  END;
  RETURN jsonb_build_object('snoozed', false, 'messageId', p_message_id::text, 'type', v_error);
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_email_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[],
  p_properties TEXT[] DEFAULT NULL
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_result    JSONB := '[]'::JSONB;
  -- messages%ROWTYPE (not RECORD): a concrete composite so it can be passed to
  -- message_to_jmap_email(p_row messages) — a RECORD can't cast to a named type.
  v_row       messages%ROWTYPE;
  v_state     BIGINT := public.jmap_email_read_state(p_mailbox_id);
  -- Opt in only for an authenticated owner's selected mailbox. A read
  -- grant or a mailbox-only call cannot recover a personal reply target.
  v_reply_parent BOOLEAN := 'replyParentId' = ANY(p_properties)
    AND p_mailbox_id = NULLIF(current_setting('app.current_mailbox_id', true), '')::bigint
    AND EXISTS (
      SELECT 1 FROM public.account_scope(p_mailbox_id) AS owner_scope
      WHERE owner_scope.user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
    );
  v_obj       JSONB;
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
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
    -- A replacement draft will be created with this local Email ID.
    -- Require the stored tuple and the unambiguous create-time lookup
    -- to select the same live message, even with duplicate wire headers.
    IF v_reply_parent AND v_row.is_draft AND v_row.reply_parent_id > 0
       AND v_row.reply_parent_id <> v_row.id AND NULLIF(v_row.in_reply_to, '') IS NOT NULL THEN
      v_obj := v_obj || COALESCE((
        SELECT jsonb_build_object('replyParentId', parent.id::text)
        FROM public.verified_reply_parent(p_mailbox_id, v_row.reply_parent_id,
          v_row.reply_parent_received_at, v_row.in_reply_to) AS parent
        JOIN public.resolve_reply_parent(p_mailbox_id, to_jsonb(v_row.reply_parent_id::text)) AS resolved
          ON (resolved.id, resolved.received_at) = (parent.id, parent.received_at)
      ), '{}'::jsonb);
    END IF;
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

CREATE OR REPLACE FUNCTION jmap_email_query(
  p_mailbox_id  BIGINT,
  p_filter      JSONB DEFAULT NULL,
  p_sort        JSONB DEFAULT NULL,
  p_position    INT   DEFAULT 0,
  p_limit       INT   DEFAULT 50
) RETURNS JSONB AS $$
DECLARE
  v_state       BIGINT := public.jmap_email_read_state(p_mailbox_id);
  v_ids         TEXT[];
  v_total       INT;
  v_sql         TEXT := '';
  v_where       TEXT := 'm.mailbox_id = $1 AND NOT m.is_deleted';
  -- Total order (#223): every sort ends with `m.id` in the primary key's
  -- direction, so equal sort keys (several messages sharing a received_at)
  -- page by position without repeats or gaps. The Rust inbox-list read
  -- (server-rust/crates/domains/jmap/src/email_list.rs) uses the same order.
  v_order       TEXT := 'm.pinned_at IS NOT NULL DESC, m.received_at DESC, m.id DESC';
  v_in_mailbox  BIGINT;
  v_text        TEXT;
  v_other       BIGINT;
BEGIN
  -- Parse filter
  IF p_filter IS NOT NULL THEN
    IF p_filter ? 'inAllMail' THEN
      IF jsonb_typeof(p_filter->'inAllMail') IS DISTINCT FROM 'boolean' THEN
        RAISE EXCEPTION 'Invalid mail query filter'
          USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;

      -- Start from the mailbox's live messages so tagless archives qualify
      -- and multiple labels never multiply rows in either count or page.
      -- The quarantine ledger has no receipt timestamp. An active decision
      -- covers every partition with that message ID in this mailbox.
      IF p_filter->'inAllMail' = 'true'::JSONB THEN
        v_where := v_where || $all_mail$
          AND NOT EXISTS (
            SELECT 1 FROM public.message_tags mt
            JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = m.mailbox_id
            WHERE mt.message_id = m.id AND mt.received_at = m.received_at
              AND (t.exclusive_group = 'quarantine'
                   OR (t.tag_type = 'system' AND t.name IN ('Trash', 'Spam', 'Quarantined')))
          )
          AND NOT EXISTS (
            SELECT 1 FROM public.quarantined_messages q
            WHERE q.mailbox_id = m.mailbox_id AND q.message_id = m.id
              AND q.released_at IS NULL AND q.rejected_at IS NULL
          )
        $all_mail$;
      END IF;
    END IF;

    IF p_filter ? 'inMailbox' THEN
      -- The webmail sends the '__no_match__' sentinel when a `tag:`/`in:`/`label:`
      -- search names a tag that doesn't exist; a non-numeric id must return ZERO
      -- rows (the sentinel's intent), never crash the ::BIGINT cast below.
      IF p_filter->>'inMailbox' ~ '^\d+$' THEN
        v_in_mailbox := (p_filter->>'inMailbox')::BIGINT;
        v_where := v_where || format(' AND EXISTS (SELECT 1 FROM message_tags mt WHERE mt.message_id = m.id AND mt.received_at = m.received_at AND mt.tag_id = %s)', v_in_mailbox);
        -- Hide snoozed/scheduled messages from their LOCATION view. Snooze keeps the
        -- location tag (message_snooze sets is_primary FALSE so the message returns to
        -- Inbox on un-snooze) and adds a 'snooze'-group tag, so a location-mailbox query
        -- must exclude any message currently carrying a snooze-group tag. The Snoozed /
        -- Scheduled views query the snooze-group tag directly (inMailbox = that tag), so
        -- this exclusion must apply ONLY when the queried tag is itself in the 'location'
        -- group. Constant literal fragment (no user input) — DATABASE_SECURITY ok.
        IF (SELECT exclusive_group FROM tags WHERE id = v_in_mailbox) = 'location' THEN
          v_where := v_where ||
            ' AND NOT EXISTS (SELECT 1 FROM message_tags ms JOIN tags ts ON ts.id = ms.tag_id' ||
            ' WHERE ms.message_id = m.id AND ms.received_at = m.received_at' ||
            ' AND ts.exclusive_group = ''snooze'')';
        END IF;
      ELSE
        v_where := v_where || ' AND FALSE';
      END IF;
    END IF;

    -- inArchive (A2): archived = the message carries NO tag in the `location`
    -- exclusive group (Inbox/Sent/Drafts/Trash/Spam all do), but is not deleted.
    -- This naturally excludes every located mailbox view. The WHERE fragment is a
    -- constant literal (no user input concatenated) — DATABASE_SECURITY ok.
    IF p_filter ? 'inArchive' AND (p_filter->>'inArchive')::BOOL THEN
      v_where := v_where ||
        ' AND NOT EXISTS (SELECT 1 FROM message_tags mt JOIN tags t ON t.id = mt.tag_id' ||
        ' WHERE mt.message_id = m.id AND mt.received_at = m.received_at' ||
        ' AND t.exclusive_group = ''location'')';
    END IF;

    -- focus (Focused/Other inbox split): 'other' = carries the 'Other' tag;
    -- 'focused' (any other value) = does NOT. The Other tag id is a resolved
    -- BIGINT (%s-safe, no user input concatenated). A mailbox without an Other
    -- tag (e.g. journal): 'other' matches nothing (AND FALSE); 'focused' is a
    -- no-op (all rows qualify).
    IF p_filter ? 'focus' THEN
      v_other := get_tag_id('Other', p_mailbox_id);
      IF p_filter->>'focus' = 'other' THEN
        IF v_other IS NULL THEN
          v_where := v_where || ' AND FALSE';
        ELSE
          v_where := v_where || format(' AND EXISTS (SELECT 1 FROM message_tags mt WHERE mt.message_id = m.id AND mt.received_at = m.received_at AND mt.tag_id = %s)', v_other);
        END IF;
      ELSIF v_other IS NOT NULL THEN
        v_where := v_where || format(' AND NOT EXISTS (SELECT 1 FROM message_tags mt WHERE mt.message_id = m.id AND mt.received_at = m.received_at AND mt.tag_id = %s)', v_other);
      END IF;
    END IF;

    IF p_filter ? 'text' THEN
      v_text := lower(p_filter->>'text');
      v_where := v_where || format(
        ' AND (m.body_tsv @@ websearch_to_tsquery(''simple'', %L) OR m.subject_tsv @@ websearch_to_tsquery(''simple'', %L) OR m.from_tsv @@ websearch_to_tsquery(''simple'', %L))',
        v_text, v_text, v_text
      );
      -- Plain GIN/tsquery revert (2026-07-04 queue-B #2): no ParadeDB/BM25 is
      -- ever installed, so @@@/paradedb.score threw on every deployment. Rank
      -- by summed ts_rank across the 3 columns so a stronger match still sorts
      -- first; this is a plain-PostgreSQL relevance signal, not BM25.
      v_order := format(
        '(ts_rank(m.body_tsv, websearch_to_tsquery(''simple'', %L)) + ts_rank(m.subject_tsv, websearch_to_tsquery(''simple'', %L)) + ts_rank(m.from_tsv, websearch_to_tsquery(''simple'', %L))) DESC, %s',
        v_text, v_text, v_text, v_order
      );
    END IF;

    IF p_filter ? 'from' THEN
      v_where := v_where || format(' AND lower(m.from_addr) LIKE %L',
        '%' || lower(p_filter->>'from') || '%');
    END IF;

    IF p_filter ? 'to' THEN
      v_where := v_where || format(' AND m.to_addrs::TEXT ILIKE %L',
        '%' || p_filter->>'to' || '%');
    END IF;

    IF p_filter ? 'cc' THEN
      v_where := v_where || format(' AND m.cc_addrs::TEXT ILIKE %L',
        '%' || p_filter->>'cc' || '%');
    END IF;

    IF p_filter ? 'bcc' THEN
      v_where := v_where || format(' AND m.bcc_addrs::TEXT ILIKE %L',
        '%' || p_filter->>'bcc' || '%');
    END IF;

    IF p_filter ? 'subject' THEN
      v_where := v_where || format(' AND lower(m.subject) LIKE %L',
        '%' || lower(p_filter->>'subject') || '%');
    END IF;

    IF p_filter ? 'body' THEN
      v_text := lower(p_filter->>'body');
      v_where := v_where || format(' AND m.body_tsv @@ websearch_to_tsquery(''simple'', %L)',
        v_text);
      v_order := format('ts_rank(m.body_tsv, websearch_to_tsquery(''simple'', %L)) DESC, %s', v_text, v_order);
    END IF;

    IF p_filter ? 'hasAttachment' THEN
      v_where := v_where || format(' AND m.has_attachments = %L',
        (p_filter->>'hasAttachment')::BOOL);
    END IF;

    IF p_filter ? 'hasKeyword' THEN
      v_where := v_where || CASE lower(p_filter->>'hasKeyword')
        WHEN '$seen'     THEN ' AND m.is_read = TRUE'
        WHEN '$unseen'   THEN ' AND m.is_read = FALSE'
        WHEN '$flagged'  THEN ' AND m.is_flagged = TRUE'
        WHEN '$draft'    THEN ' AND m.is_draft = TRUE'
        WHEN '$answered' THEN ' AND m.is_answered = TRUE'
        ELSE ''
      END;
    END IF;

    IF p_filter ? 'before' THEN
      v_where := v_where || format(' AND m.received_at < %L', p_filter->>'before');
    END IF;

    IF p_filter ? 'after' THEN
      v_where := v_where || format(' AND m.received_at > %L', p_filter->>'after');
    END IF;

    IF p_filter ? 'minSize' THEN
      v_where := v_where || format(' AND m.size_bytes >= %s', (p_filter->>'minSize')::BIGINT);
    END IF;

    IF p_filter ? 'maxSize' THEN
      v_where := v_where || format(' AND m.size_bytes <= %s', (p_filter->>'maxSize')::BIGINT);
    END IF;
  END IF;

  -- Parse sort (simplified: only property + isAscending)
  IF p_sort IS NOT NULL AND jsonb_array_length(p_sort) > 0 THEN
    DECLARE
      v_sort_prop TEXT := p_sort->0->>'property';
      v_sort_asc  BOOL := COALESCE((p_sort->0->>'isAscending')::BOOL, true);
      v_sort_dir  TEXT;
    BEGIN
      v_sort_dir := CASE
        WHEN COALESCE(v_sort_prop, '') NOT IN ('receivedAt', 'sentAt', 'size', 'subject', 'from') THEN 'DESC'
        WHEN v_sort_asc THEN 'ASC' ELSE 'DESC' END;
      v_order := 'm.pinned_at IS NOT NULL DESC, ' || CASE v_sort_prop
        WHEN 'sentAt'     THEN 'm.sent_at '
        WHEN 'size'       THEN 'm.size_bytes '
        WHEN 'subject'    THEN 'm.subject '
        WHEN 'from'       THEN 'm.from_addr '
        ELSE 'm.received_at '
      END || v_sort_dir || ', m.id ' || v_sort_dir;
    END;
  END IF;

  -- Count total
  EXECUTE format('SELECT COUNT(*) FROM messages m WHERE %s', v_where)
    INTO v_total USING p_mailbox_id;

  -- Fetch ids
  EXECUTE format(
    'SELECT array_agg(id::TEXT) FROM (
      SELECT m.id FROM messages m WHERE %s ORDER BY %s LIMIT %s OFFSET %s
    ) sub',
    v_where, v_order, p_limit, p_position
  ) INTO v_ids USING p_mailbox_id;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', v_state::TEXT,
    'canCalculateChanges', false,
    'position', p_position,
    'total', v_total,
    'ids', COALESCE(to_jsonb(v_ids), '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_email_changes(
  p_mailbox_id  BIGINT,
  p_since_state TEXT,
  p_max_changes INT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_current   BIGINT := public.jmap_email_read_state(p_mailbox_id);
  v_since     BIGINT := p_since_state::BIGINT;
  v_oldest    BIGINT;
  v_new_state BIGINT;
  v_next_seq  BIGINT;
  v_created   BIGINT[] := '{}';
  v_updated   BIGINT[] := '{}';
  v_destroyed BIGINT[] := '{}';
  v_has_more        BOOLEAN  := FALSE;
  v_tombstone_floor TIMESTAMPTZ;
  v_cursor_at       TIMESTAMPTZ;
  r RECORD;
BEGIN
  IF v_since > v_current THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Pruned: sinceState predates the oldest retained journal row (decision 11).
  -- Guard v_since>0: sinceState=0 always means "full history from start", never pruned.
  SELECT MIN(state_seq) INTO v_oldest
    FROM jmap_changes_journal WHERE mailbox_id = p_mailbox_id AND datatype = 'email';  -- R1
  IF v_since > 0 AND (v_oldest IS NULL OR v_since < v_oldest - 1) THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Resync sentinel anywhere in (sinceState, currentState] → coarse path (BZ011).
  -- ponytail: sentinel means a counter-only bump happened here; we can't produce a
  -- precise list, so force full-resync. Task 4 converts sentinels to precise rows.
  IF EXISTS (
    SELECT 1 FROM jmap_changes_journal
     WHERE mailbox_id = p_mailbox_id AND datatype = 'email' AND state_seq > v_since AND op = 'resync'  -- R1
  ) THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Wave 2.6 (#553): if revocation tombstones have been pruned past this cursor
  -- (or no journal entry <= v_since remains to bound cursor age — fail-closed),
  -- force a mandatory full scope-membership reconcile via BZ011.
  v_tombstone_floor := public.sync_tombstone_floor_at();
  IF v_since > 0 AND v_tombstone_floor > '-infinity'::timestamptz THEN
    SELECT MAX(created_at)
      INTO v_cursor_at
      FROM jmap_changes_journal
     WHERE mailbox_id = p_mailbox_id
       AND datatype = 'email'
       AND state_seq <= v_since;  -- R1
    IF v_cursor_at IS NULL OR v_cursor_at < v_tombstone_floor THEN
      RAISE EXCEPTION 'Cannot calculate changes'
        USING ERRCODE = 'BZ011',
              HINT = '{"type":"cannotCalculateChanges","reason":"tombstoneFloorExceeded"}';
    END IF;
  END IF;

  v_new_state := v_current;

  -- Charge each ID at its first appearance. Ties share a rank, so the first
  -- excluded sequence starts only after a complete group reaches the cap.
  -- Later updates of admitted IDs alone do not consume another page.
  IF p_max_changes > 0 THEN
    WITH first_seen AS (
      SELECT MIN(state_seq) AS seq
        FROM jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id AND datatype = 'email'
         AND state_seq > v_since AND state_seq <= v_current
       GROUP BY entity_id
    ), ranked AS (
      SELECT seq, rank() OVER (ORDER BY seq) AS first_position FROM first_seen
    )
    SELECT MIN(seq) INTO v_next_seq FROM ranked WHERE first_position > p_max_changes;

    IF v_next_seq IS NOT NULL THEN
      SELECT MAX(state_seq) INTO v_new_state
        FROM jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id AND datatype = 'email'
         AND state_seq > v_since AND state_seq < v_next_seq;
      v_has_more := TRUE;
    END IF;
  END IF;

  -- Collapse only the selected prefix. Updates beyond the cursor must not
  -- move an earlier creation onto a later page.
  FOR r IN
    WITH per_id AS (
      SELECT entity_id,
             (array_agg(op ORDER BY state_seq DESC))[1] AS latest_op,
             bool_or(op = 'created')   AS had_created,
             MAX(state_seq)            AS max_seq
        FROM jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id AND datatype = 'email'
         AND state_seq > v_since AND state_seq <= v_new_state AND op <> 'resync'  -- R1
       GROUP BY entity_id
    )
    SELECT entity_id, latest_op, had_created, max_seq
      FROM per_id
     ORDER BY max_seq, entity_id
  LOOP
    -- RFC 8620 §5.2: created+destroyed since oldState → noop (omit from all lists)
    IF r.had_created AND r.latest_op = 'destroyed' THEN
      CONTINUE;
    END IF;

    IF r.latest_op = 'destroyed' THEN
      v_destroyed := v_destroyed || r.entity_id;
    ELSIF r.had_created THEN
      v_created   := v_created   || r.entity_id;
    ELSE
      v_updated   := v_updated   || r.entity_id;
    END IF;
  END LOOP;

  RETURN jsonb_build_object(
    'accountId',     p_mailbox_id::TEXT,
    'oldState',      p_since_state,
    'newState',      v_new_state::TEXT,
    'hasMoreChanges', v_has_more,
    'created',   v_created::TEXT[],
    'updated',   v_updated::TEXT[],
    'destroyed', v_destroyed::TEXT[]
  );
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION jmap_email_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_id           BIGINT;
  v_patch        JSONB;
  v_updated      JSONB    := '{}'::JSONB;
  v_notUpdated   JSONB    := '{}'::JSONB;
  v_old_state    BIGINT;
  v_new_state    BIGINT;
  v_folder_id    BIGINT;
  v_old_folder   BIGINT;
  v_msg_received_at TIMESTAMPTZ;
  v_is_read      BOOL;
  -- Patchable message fields before/after this message's patch, and whether
  -- anything (fields or labels) actually changed.
  v_fields_before JSONB;
  v_unflag BOOLEAN;
  v_trash BOOLEAN;
  v_fields_after  JSONB;
  v_changed       BOOL;
  -- RFC 8620 §5.3 JSON Pointer patch-path accumulators (per message).
  v_patch_key     TEXT;
  v_patch_val     JSONB;
  v_patch_type    TEXT;
  v_subkey        TEXT;
  v_patch_kw      JSONB;
  v_has_kw_patch  BOOL;
  v_patch_mb_add  BIGINT[];
  v_patch_mb_del  BIGINT[];
  v_has_mb_patch  BOOL;
  v_patch_err     TEXT;
  v_tag_id_chk    BIGINT;
  -- ponytail: collect successful ids → ONE bump + N journal rows + ONE push after loop.
  v_updated_ids  BIGINT[] := '{}'::BIGINT[];
BEGIN
  -- Capture oldState + acquire canonical #481 mailbox lock BEFORE locking messages.
  SELECT jmap_email_state INTO v_old_state FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  v_new_state := v_old_state;  -- fallback if no messages are updated

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      -- Verify message exists
      SELECT is_read, received_at,
             jsonb_build_array(is_read, is_flagged, is_answered, is_draft,
                               flag_due_at, flag_reminder_at, pinned_at)
      INTO v_is_read, v_msg_received_at, v_fields_before
      FROM public.messages WHERE id = v_id AND mailbox_id = p_mailbox_id FOR UPDATE;
      v_changed := FALSE;

      IF NOT FOUND THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;
      SELECT mt.tag_id INTO v_old_folder
      FROM public.message_tags mt JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
      WHERE mt.message_id = v_id AND mt.received_at = v_msg_received_at AND mt.is_primary
      LIMIT 1
      FOR UPDATE OF mt;

      IF jsonb_typeof(v_patch) != 'object' THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidPatch', 'description', 'Patch must be a JSON object'));
        CONTINUE;
      END IF;

      -- Parse and validate RFC 8620 §5.3 JSON Pointer patch paths (keywords/*, mailboxIds/*).
      -- Unsupported or conflicting slash paths fail with invalidPatch rather than being
      -- silently acknowledged in updated (#22/#255).
      v_patch_kw     := '{}'::JSONB;
      v_has_kw_patch := FALSE;
      v_patch_mb_add := '{}'::BIGINT[];
      v_patch_mb_del := '{}'::BIGINT[];
      v_has_mb_patch := FALSE;
      v_patch_err    := NULL;

      FOR v_patch_key, v_patch_val IN
        SELECT k, v FROM jsonb_each(v_patch) AS p(k, v) ORDER BY k
      LOOP
        IF position('/' IN v_patch_key) > 0 THEN
          IF v_patch_key LIKE 'keywords/%' THEN
            IF v_patch ? 'keywords' THEN
              v_patch_err := 'Cannot specify both keywords and keywords/* patch paths';
              EXIT;
            END IF;
            v_subkey := replace(replace(substring(v_patch_key FROM 10), '~1', '/'), '~0', '~');
            IF v_subkey NOT IN ('$seen', '$flagged', '$answered', '$draft') THEN
              v_patch_err := 'Unsupported keyword patch path: ' || v_patch_key;
              EXIT;
            END IF;
            v_patch_type := jsonb_typeof(v_patch_val);
            IF v_patch_type = 'boolean' THEN
              v_patch_kw := v_patch_kw || jsonb_build_object(v_subkey, v_patch_val);
            ELSIF v_patch_type = 'null' THEN
              v_patch_kw := v_patch_kw || jsonb_build_object(v_subkey, to_jsonb(FALSE));
            ELSE
              v_patch_err := 'Invalid keyword patch value for ' || v_patch_key;
              EXIT;
            END IF;
            v_has_kw_patch := TRUE;
          ELSIF v_patch_key LIKE 'mailboxIds/%' THEN
            IF v_patch ? 'mailboxIds' THEN
              v_patch_err := 'Cannot specify both mailboxIds and mailboxIds/* patch paths';
              EXIT;
            END IF;
            v_subkey := replace(replace(substring(v_patch_key FROM 12), '~1', '/'), '~0', '~');
            IF v_subkey !~ '^[1-9][0-9]{0,18}$'
               OR (length(v_subkey) = 19 AND v_subkey > '9223372036854775807')
            THEN
              v_patch_err := 'Invalid mailboxIds patch path: ' || v_patch_key;
              EXIT;
            END IF;
            v_tag_id_chk := v_subkey::BIGINT;
            PERFORM 1 FROM public.tags
            WHERE id = v_tag_id_chk AND mailbox_id = p_mailbox_id;
            IF NOT FOUND THEN
              RAISE EXCEPTION 'Tag not found'
                USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden","tag_id":"' || v_tag_id_chk || '"}';
            END IF;
            v_patch_type := jsonb_typeof(v_patch_val);
            IF v_patch_type = 'boolean' THEN
              IF v_patch_val = 'true'::JSONB THEN
                v_patch_mb_add := array_append(v_patch_mb_add, v_tag_id_chk);
              ELSE
                v_patch_mb_del := array_append(v_patch_mb_del, v_tag_id_chk);
              END IF;
            ELSIF v_patch_type = 'null' THEN
              v_patch_mb_del := array_append(v_patch_mb_del, v_tag_id_chk);
            ELSE
              v_patch_err := 'Invalid mailboxIds patch value for ' || v_patch_key;
              EXIT;
            END IF;
            v_has_mb_patch := TRUE;
          ELSE
            v_patch_err := 'Unsupported patch path: ' || v_patch_key;
            EXIT;
          END IF;
        END IF;
      END LOOP;

      IF v_patch_err IS NOT NULL THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidPatch', 'description', v_patch_err));
        CONTINUE;
      END IF;

      v_unflag := COALESCE((CASE WHEN v_has_kw_patch THEN v_patch_kw ELSE v_patch->'keywords' END
                            ->>'$flagged')::BOOLEAN = FALSE, FALSE);
      v_trash := FALSE;

      -- Handle keywords update (whole object or RFC 8620 keywords/* patch paths)
      IF v_patch ? 'keywords' OR v_has_kw_patch THEN
        DECLARE
          v_kw JSONB := CASE WHEN v_has_kw_patch THEN v_patch_kw ELSE v_patch->'keywords' END;
          v_new_read BOOL;
          v_old_read BOOL;
        BEGIN
          SELECT is_read INTO v_old_read
          FROM public.messages WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;

          UPDATE public.messages SET
            is_read = COALESCE((v_kw->>'$seen')::BOOL, is_read),
            is_flagged = COALESCE((v_kw->>'$flagged')::BOOL, is_flagged),
            is_answered = COALESCE((v_kw->>'$answered')::BOOL, is_answered),
            is_draft = COALESCE((v_kw->>'$draft')::BOOL, is_draft),
            -- Clearing the follow-up flag clears its due/reminder instants so a
            -- stale flag_reminder_at never fires for an un-flagged message (A2).
            flag_due_at = CASE WHEN (v_kw->>'$flagged') = 'false' THEN NULL ELSE flag_due_at END,
            flag_reminder_at = CASE WHEN (v_kw->>'$flagged') = 'false' THEN NULL ELSE flag_reminder_at END
          WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id
          RETURNING is_read INTO v_new_read;

          -- Adjust unread count on ALL tags for this message
          IF v_new_read IS DISTINCT FROM v_old_read THEN
            UPDATE public.tags SET
                unread_count = GREATEST(0, unread_count + CASE WHEN v_new_read THEN -1 ELSE 1 END),
                jmap_state   = jmap_state + 1
            WHERE mailbox_id = p_mailbox_id
              AND id IN (
                SELECT tag_id FROM public.message_tags
                WHERE message_id = v_id
                  AND received_at = v_msg_received_at
              );
          END IF;
        END;
      END IF;

      -- Only flagReminderAt schedules delivery. Unflag wins over dates in the same patch.
      IF NOT v_unflag AND v_patch ? 'flagDueAt' THEN
        UPDATE public.messages SET flag_due_at = NULLIF(v_patch->>'flagDueAt', '')::TIMESTAMPTZ
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;
      IF NOT v_unflag AND v_patch ? 'flagReminderAt' THEN
        UPDATE public.messages SET flag_reminder_at = NULLIF(v_patch->>'flagReminderAt', '')::TIMESTAMPTZ
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;

      -- Handle pinned toggle (true → NOW(), null/false → NULL)
      IF v_patch ? 'pinned' THEN
        UPDATE public.messages SET pinned_at = CASE WHEN (v_patch->>'pinned')::BOOL THEN NOW() ELSE NULL END
        WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
      END IF;

      -- Handle mailboxIds (whole object or RFC 8620 mailboxIds/* patch paths)
      IF v_patch ? 'mailboxIds' OR v_has_mb_patch THEN
        DECLARE
          v_new_primary BIGINT;
          v_added_location BIGINT;
          v_initial_tags BIGINT[];
          v_tag_id      BIGINT;
          v_add_group   TEXT;
          v_want_tags   BIGINT[] := '{}'::BIGINT[];
          v_inbox_id    BIGINT;
          v_return_to_inbox BOOLEAN;
        BEGIN
          IF v_patch ? 'mailboxIds' THEN
            -- Validate every tag before choosing the primary membership.
            FOR v_tag_id IN SELECT key::BIGINT FROM jsonb_each(v_patch->'mailboxIds')
            LOOP
              -- Verify tag belongs to p_mailbox_id's mailbox (R3: ownership check)
              PERFORM 1 FROM public.tags
              WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
              IF NOT FOUND THEN
                RAISE EXCEPTION 'Tag not found'
                  USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden","tag_id":"' || v_tag_id || '"}';
              END IF;

              v_want_tags := array_append(v_want_tags, v_tag_id);
            END LOOP;
          ELSE
            -- Start from current tag set and apply mailboxIds/* add/remove patches.
            SELECT COALESCE(array_agg(mt.tag_id ORDER BY mt.is_primary DESC, mt.tag_id), '{}'::BIGINT[])
            INTO v_want_tags
            FROM public.message_tags mt
            JOIN public.messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
            WHERE mt.message_id = v_id
              AND mt.received_at = v_msg_received_at
              AND m.mailbox_id = p_mailbox_id;
            v_initial_tags := v_want_tags;

            IF array_length(v_patch_mb_del, 1) IS NOT NULL THEN
              SELECT COALESCE(array_agg(t), '{}'::BIGINT[])
              INTO v_want_tags
              FROM unnest(v_want_tags) AS t
              WHERE t <> ALL(v_patch_mb_del);
            END IF;

            FOREACH v_tag_id IN ARRAY v_patch_mb_add
            LOOP
              SELECT exclusive_group INTO v_add_group
              FROM public.tags WHERE id = v_tag_id AND mailbox_id = p_mailbox_id;
              IF v_add_group IS NOT NULL THEN
                SELECT COALESCE(array_agg(t), '{}'::BIGINT[])
                INTO v_want_tags
                FROM unnest(v_want_tags) AS t
                WHERE t = v_tag_id
                   OR NOT EXISTS (
                     SELECT 1 FROM public.tags tg
                     WHERE tg.id = t AND tg.mailbox_id = p_mailbox_id
                       AND tg.exclusive_group = v_add_group
                   );
              END IF;
              IF NOT (v_tag_id = ANY(v_want_tags)) THEN
                v_want_tags := array_append(v_want_tags, v_tag_id);
                IF v_add_group = 'location' THEN
                  v_added_location := v_tag_id;
                END IF;
              END IF;
            END LOOP;
          END IF;

          SELECT id INTO v_inbox_id FROM public.tags
           WHERE mailbox_id = p_mailbox_id AND name = 'Inbox'
             AND exclusive_group = 'location' AND id = ANY(v_want_tags);
          IF v_old_folder IS NOT NULL AND v_old_folder = ANY(v_want_tags) THEN
            -- Archive can promote a surviving user label. Its inverse
            -- restores the location as the IMAP folder without losing labels.
            v_new_primary := COALESCE(v_added_location, v_old_folder);
          ELSIF v_patch ? 'mailboxIds' THEN
            -- A return from Trash needs a new primary. Preserve the existing
            -- whole-map behavior for label-only moves and other destinations.
            v_new_primary := COALESCE(v_inbox_id, v_old_folder, v_want_tags[1]);
          ELSIF v_old_folder IS NULL AND v_initial_tags @> v_want_tags AND v_initial_tags <@ v_want_tags THEN
            -- A previous whole-map Archive can leave no primary. A repeated
            -- removal must not assign one, rewrite UIDs or advance state.
            v_new_primary := NULL;
          ELSE
            SELECT u.t INTO v_new_primary
            FROM unnest(v_want_tags) WITH ORDINALITY AS u(t, ord)
            JOIN public.tags tg ON tg.id = u.t AND tg.mailbox_id = p_mailbox_id
            ORDER BY (tg.exclusive_group IS NOT DISTINCT FROM 'location') DESC, u.ord
            LIMIT 1;
          END IF;

          -- Re-label only when the requested (tag, primary) set differs from the
          -- current one; an identical set is a no-op (#219).
          IF EXISTS (
            WITH cur AS (
              SELECT mt.tag_id, mt.is_primary
              FROM public.message_tags mt
              JOIN public.messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
              WHERE mt.message_id = v_id AND mt.received_at = v_msg_received_at
                AND m.mailbox_id = p_mailbox_id
            ), want AS (
              SELECT t AS tag_id, (v_new_primary IS NOT NULL AND t = v_new_primary) AS is_primary
              FROM unnest(v_want_tags) AS t
            )
            (SELECT * FROM cur EXCEPT SELECT * FROM want)
            UNION ALL
            (SELECT * FROM want EXCEPT SELECT * FROM cur)
          ) THEN
            -- Relabeling rewrites every membership, even an unchanged Inbox.
            -- Observe the old membership before deletion. rule_rescue verifies
            -- the final persisted Inbox after the exclusive-group trigger.
            v_return_to_inbox := v_inbox_id IS NOT NULL
              AND NOT public.rule_message_in_inbox(p_mailbox_id, v_id, v_msg_received_at);

            -- Remove all current tags (counters handled by trigger)
            DELETE FROM public.message_tags
            WHERE message_id = v_id AND received_at = v_msg_received_at
              AND EXISTS (SELECT 1 FROM public.messages m
                          WHERE m.id = v_id AND m.received_at = v_msg_received_at
                            AND m.mailbox_id = p_mailbox_id);

            FOREACH v_tag_id IN ARRAY v_want_tags
            LOOP
              INSERT INTO public.message_tags (message_id, received_at, tag_id, added_by, is_primary)
              VALUES (v_id, v_msg_received_at, v_tag_id, 'user',
                      v_new_primary IS NOT NULL AND v_tag_id = v_new_primary);
            END LOOP;

            IF v_return_to_inbox THEN
              PERFORM public.rule_rescue(p_mailbox_id, v_id, v_msg_received_at, 'inbox');
            END IF;
            -- Bump mailbox state
            PERFORM public.bump_tag_mailbox_state(p_mailbox_id);
            v_changed := TRUE;
          END IF;
        END;
      END IF;

      -- Inspect final membership even when only the follow-up instant changed.
      IF v_patch ? 'flagReminderAt' OR v_patch ? 'mailboxIds' OR v_has_mb_patch THEN
        v_trash := EXISTS (
          SELECT 1 FROM public.message_tags mt JOIN public.tags t ON t.id = mt.tag_id
          WHERE mt.message_id = v_id AND mt.received_at = v_msg_received_at
            AND t.mailbox_id = p_mailbox_id AND t.tag_type = 'system' AND t.name = 'Trash'
        );
      END IF;
      IF v_trash THEN
        UPDATE public.messages SET flag_reminder_at = NULL
        WHERE mailbox_id = p_mailbox_id AND id = v_id AND received_at = v_msg_received_at;
      END IF;
      IF v_unflag OR v_trash OR (v_patch ? 'flagReminderAt' AND
          (v_fields_before->>5)::TIMESTAMPTZ IS DISTINCT FROM NULLIF(v_patch->>'flagReminderAt','')::TIMESTAMPTZ) THEN
        PERFORM public.cancel_source_reminders(p_mailbox_id, 'flag', v_id);
      END IF;

      -- Collect id for the post-loop batch bump (one bump + N journal rows + one
      -- push) only if a field or label actually changed (#219: no-op, no effect).
      IF NOT v_changed THEN
        SELECT jsonb_build_array(is_read, is_flagged, is_answered, is_draft,
                                 flag_due_at, flag_reminder_at, pinned_at)
        INTO v_fields_after
        FROM public.messages WHERE id = v_id AND received_at = v_msg_received_at AND mailbox_id = p_mailbox_id;
        v_changed := v_fields_after IS DISTINCT FROM v_fields_before;
      END IF;
      IF v_changed THEN
        v_updated_ids := array_append(v_updated_ids, v_id);
      END IF;
      v_updated := v_updated || jsonb_build_object(v_id::TEXT, NULL);
    EXCEPTION WHEN OTHERS THEN
      IF SQLSTATE = 'BZ002' THEN
        RAISE;  -- Re-raise security violations (tag ownership)
      END IF;
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'Update failed'));
    END;
  END LOOP;

  -- Batch-collapse (offline #3): ONE bump + N precise journal rows at that seq + ONE push.
  -- All N ids land at the same state_seq; jmap_email_changes pages by seq (never splits a group).
  IF array_length(v_updated_ids, 1) IS NOT NULL THEN
    v_new_state := public.bump_email_state(p_mailbox_id);
    FOREACH v_id IN ARRAY v_updated_ids LOOP
      PERFORM public.append_email_change(p_mailbox_id, v_new_state, v_id, 'updated');
    END LOOP;
    PERFORM public.app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_email_query_deleted(
  p_mailbox_id BIGINT,
  p_limit      INT DEFAULT 50,
  p_position   INT DEFAULT 0
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_result  JSONB := '[]'::JSONB;
  -- messages%ROWTYPE (not RECORD) so v_row can be passed to message_to_jmap_email().
  v_row     messages%ROWTYPE;
  v_total   INT;
BEGIN
  PERFORM public.jmap_email_read_state(p_mailbox_id);

  SELECT COUNT(*) INTO v_total
  FROM messages m
  WHERE m.mailbox_id = p_mailbox_id AND m.is_deleted;

  FOR v_row IN
    SELECT m.*
    FROM messages m
    WHERE m.mailbox_id = p_mailbox_id AND m.is_deleted
    ORDER BY m.deleted_at DESC, m.id DESC
    LIMIT p_limit OFFSET p_position
  LOOP
    -- Same single-sourced row projection jmap_email_get uses, so the inline
    -- trash-view objects never re-drift from the live Email/get objects. Deleted-
    -- specific overlay: deletedAt, plus mailboxIds forced to '{}' (a soft-deleted
    -- message is detached from its tags — there are no mailboxes to report).
    v_result := v_result || (
      message_to_jmap_email(v_row)
      || jsonb_build_object('deletedAt', v_row.deleted_at, 'mailboxIds', '{}'::JSONB)
    );
  END LOOP;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'ids', (SELECT jsonb_agg(sub.id::TEXT ORDER BY sub.deleted_at DESC, sub.id DESC) FROM (
      SELECT m.id, m.deleted_at FROM messages m
      WHERE m.mailbox_id = p_mailbox_id AND m.is_deleted
      ORDER BY m.deleted_at DESC, m.id DESC
      LIMIT p_limit OFFSET p_position
    ) sub),
    'total', v_total,
    'position', p_position,
    'list', v_result
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_email_recover(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_recovered     JSONB    := '[]'::JSONB;
  v_notRecovered  JSONB    := '{}'::JSONB;
  v_new_state     BIGINT;
  v_id            BIGINT;
  v_received_at   TIMESTAMPTZ;
  v_size_bytes    BIGINT;
  v_imap_uid      BIGINT;
  v_removed_tag   BIGINT;
  v_recovered_ids BIGINT[] := '{}'::BIGINT[];
  v_removed_tags  BIGINT[] := '{}'::BIGINT[];
  v_legacy_uids   BIGINT[] := '{}'::BIGINT[];
  v_idx           INT;
  v_had_inbox     BOOLEAN;
BEGIN
  -- Canonical #481 lock order (mailboxes -> messages -> message_tags).
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      -- The journal identifies a message by ID alone. As in purge, reject
      -- an ID shared by two receipt times before changing either partition.
      SELECT m.received_at, m.size_bytes, m.imap_uid
        INTO v_received_at, v_size_bytes, v_imap_uid
      FROM public.messages m
      WHERE m.id = v_id AND m.mailbox_id = p_mailbox_id AND m.is_deleted
        AND NOT EXISTS (
          SELECT 1 FROM public.messages other
          WHERE other.mailbox_id = p_mailbox_id AND other.id = v_id
            AND other.received_at <> m.received_at
        )
      FOR UPDATE;

      IF NOT FOUND THEN
        v_notRecovered := v_notRecovered || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      -- Check quota BEFORE mutating messages/tags so an over-quota rejection
      -- never commits unjournaled writes.
      IF NOT check_quota(p_mailbox_id, v_size_bytes) THEN
        v_notRecovered := v_notRecovered || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'overQuota', 'description', 'Not enough free space to recover'));
        CONTINUE;
      END IF;

      -- A retained Inbox UID survives recovery. Only a primary location
      -- displaced by the swap is a source folder for QRESYNC. folder_id
      -- can mirror another label and will point at Inbox after the swap.
      v_had_inbox := public.rule_message_in_inbox(p_mailbox_id, v_id, v_received_at);
      v_removed_tag := NULL;
      IF NOT v_had_inbox THEN
        SELECT mt.tag_id INTO v_removed_tag
        FROM public.message_tags mt
        JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
        WHERE mt.message_id = v_id AND mt.received_at = v_received_at
          AND mt.is_primary AND t.exclusive_group = 'location'
        FOR UPDATE OF mt;
      END IF;

      UPDATE public.messages SET is_deleted = FALSE, deleted_at = NULL
      WHERE id = v_id AND received_at = v_received_at
        AND mailbox_id = p_mailbox_id AND is_deleted;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Message recovery refused'
          USING ERRCODE = 'BZ020', HINT = '{"type":"message_not_found"}';
      END IF;

      IF NOT v_had_inbox THEN
        PERFORM transition_message_location(v_id, v_received_at, 'Inbox', p_mailbox_id, 'user', FALSE);
        PERFORM public.rule_rescue(p_mailbox_id, v_id, v_received_at, 'inbox');
      END IF;

      UPDATE mailboxes SET used_bytes = used_bytes + v_size_bytes
      WHERE id = p_mailbox_id;

      v_recovered_ids := array_append(v_recovered_ids, v_id);
      v_removed_tags := array_append(v_removed_tags, v_removed_tag);
      v_legacy_uids := array_append(v_legacy_uids, v_imap_uid);
      v_recovered := v_recovered || to_jsonb(v_id::TEXT);
    EXCEPTION WHEN OTHERS THEN
      v_notRecovered := v_notRecovered || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'Recover failed'));
    END;
  END LOOP;

  -- Batch-collapse (#554): ONE bump + N precise 'created' journal rows + ONE push (no resync sentinel).
  IF array_length(v_recovered_ids, 1) IS NOT NULL THEN
    v_new_state := bump_email_state(p_mailbox_id);
    FOR v_idx IN 1..array_length(v_recovered_ids, 1) LOOP
      PERFORM public.append_email_change(
        p_mailbox_id, v_new_state, v_recovered_ids[v_idx], 'created',
        v_removed_tags[v_idx], v_legacy_uids[v_idx]
      );
    END LOOP;
    PERFORM app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  ELSE
    SELECT jmap_email_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'newState', v_new_state::TEXT,
    'recovered', v_recovered,
    'notRecovered', v_notRecovered
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_email_purge(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[],
  p_notify     BOOLEAN DEFAULT TRUE
) RETURNS JSONB AS $$
DECLARE
  v_purged      JSONB    := '[]'::JSONB;
  v_notPurged   JSONB    := '{}'::JSONB;
  v_new_state   BIGINT;
  v_id          BIGINT;
  v_received_at TIMESTAMPTZ;
  v_raw_ref     TEXT;
  v_imap_uid    BIGINT;
  v_folder_id   BIGINT;
  v_primary_tag BIGINT;
  v_purged_ids  BIGINT[] := '{}'::BIGINT[];
  v_purged_tags BIGINT[] := '{}'::BIGINT[];
  v_purged_uids BIGINT[] := '{}'::BIGINT[];
  v_hint        TEXT;
  v_idx         INT;
BEGIN
  -- Canonical #481 lock order (mailboxes -> messages -> message_tags).
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      -- An ID alone must identify one message in this mailbox across partitions.
      SELECT m.received_at, m.raw_ref, m.imap_uid, m.folder_id
        INTO v_received_at, v_raw_ref, v_imap_uid, v_folder_id
      FROM messages m
      WHERE m.id = v_id AND m.mailbox_id = p_mailbox_id AND m.is_deleted
        AND NOT EXISTS (
          SELECT 1 FROM messages other
          WHERE other.mailbox_id = p_mailbox_id AND other.id = v_id
            AND other.received_at <> m.received_at
        )
      FOR UPDATE;

      IF NOT FOUND THEN
        v_notPurged := v_notPurged || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      -- The membership trigger needs the parent's read flag and size. Remove
      -- all labels here so the parent size trigger has nothing left to debit.
      -- A hold or failed DELETE rolls back this entire item's subtransaction.
      WITH removed AS (
        DELETE FROM message_tags mt USING tags t
        WHERE mt.message_id = v_id AND mt.received_at = v_received_at
          AND mt.tag_id = t.id AND t.mailbox_id = p_mailbox_id
        RETURNING mt.tag_id, mt.is_primary
      )
      SELECT tag_id INTO v_primary_tag FROM removed WHERE is_primary
      ORDER BY (tag_id = v_folder_id) DESC, tag_id LIMIT 1;

      -- Inline MIME has no object to collect and can exceed the hint index key limit.
      -- Check sharing only in this mailbox (#470). The worker rechecks globally.
      IF v_raw_ref !~ E'[\r\n]' AND NOT EXISTS (
        SELECT 1 FROM messages
        WHERE mailbox_id = p_mailbox_id AND raw_ref = v_raw_ref
          AND (id != v_id OR received_at != v_received_at)
      ) THEN
        INSERT INTO orphaned_message_blobs(raw_ref)
        VALUES (v_raw_ref)
        ON CONFLICT DO NOTHING;
      END IF;

      -- Never fall back to a cascade on a skipped or out-of-scope label.
      -- A BEFORE DELETE trigger can also silently suppress the parent delete.
      DELETE FROM messages m
      WHERE m.id = v_id AND m.received_at = v_received_at
        AND m.mailbox_id = p_mailbox_id AND m.is_deleted
        AND NOT EXISTS (
          SELECT 1 FROM message_tags mt
          WHERE mt.message_id = m.id AND mt.received_at = m.received_at
        );
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Message purge refused'
          USING ERRCODE = 'BZ020', HINT = '{"type":"message_not_found"}';
      END IF;

      v_purged_ids  := array_append(v_purged_ids,  v_id);
      v_purged_tags := array_append(v_purged_tags, COALESCE(v_primary_tag, v_folder_id));
      v_purged_uids := array_append(v_purged_uids, v_imap_uid);
      v_purged := v_purged || to_jsonb(v_id::TEXT);
    EXCEPTION WHEN SQLSTATE 'BZ015' THEN
      GET STACKED DIAGNOSTICS v_hint = PG_EXCEPTION_HINT;
      IF (CASE WHEN v_hint IS JSON OBJECT THEN v_hint::jsonb->>'type' END)
           IS DISTINCT FROM 'litigation_hold' THEN
        RAISE;
      END IF;
      v_notPurged := v_notPurged || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'litigation_hold'));
    WHEN OTHERS THEN
      v_notPurged := v_notPurged || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'Purge failed'));
    END;
  END LOOP;

  -- Batch-collapse (#554): ONE bump + N precise 'destroyed' journal rows (with
  -- pre-delete folder_id + imap_uid for QRESYNC VANISHED) + ONE push.
  IF p_notify AND array_length(v_purged_ids, 1) IS NOT NULL THEN
    v_new_state := bump_email_state(p_mailbox_id);
    FOR v_idx IN 1..array_length(v_purged_ids, 1) LOOP
      PERFORM append_email_change(
        p_mailbox_id, v_new_state, v_purged_ids[v_idx], 'destroyed',
        v_purged_tags[v_idx], v_purged_uids[v_idx]
      );
    END LOOP;
    PERFORM app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  ELSE
    SELECT jmap_email_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'newState', v_new_state::TEXT,
    'purged', v_purged,
    'notPurged', v_notPurged
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.purge_deleted_messages()
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_now constant timestamptz := now();
    v_limit constant integer := 1000;
    v_inherited integer;
    v_value jsonb;
    v_encrypted boolean;
    v_mailbox bigint;
    v_days integer;
    v_row record;
    v_raw_ref text;
    v_refs text[] := '{}';
    v_purged integer := 0;
BEGIN
    -- A scoped request cannot see all live raw references, even if it has
    -- accidentally been granted EXECUTE. Match the existing blob-GC boundary.
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = current_user AND (rolbypassrls OR rolsuper)
    ) THEN
        RAISE EXCEPTION 'Global mailbox visibility required for deleted-items cleanup'
            USING ERRCODE = 'BZ003',
                  HINT = '{"type":"forbidden","reason":"bypassrls_required"}';
    END IF;

    SELECT public.effective_deleted_purge_days(NULL, c.value, c.encrypted)
      INTO v_inherited FROM public.system_config c WHERE c.key = 'deleted_items_purge_days';

    -- No write locks during discovery. Use the partial (mailbox_id, deleted_at)
    -- index and exclude holds before either limit, including an outstanding
    -- draft whose matching payload has a missing or malformed receipt time.
    FOR v_row IN
        SELECT batch.* FROM (
            SELECT mb.id AS mailbox_id, due.id, due.received_at, due.deleted_at
            FROM public.mailboxes mb
            CROSS JOIN LATERAL (
                SELECT m.id, m.received_at, m.deleted_at
                FROM public.messages m
                WHERE m.mailbox_id = mb.id AND m.is_deleted AND NOT m.held
                  AND m.deleted_at <= v_now - interval '24 hours'
                  AND public.deleted_message_purge_due(
                      m.deleted_at, v_now, COALESCE(mb.deleted_purge_days, v_inherited))
                  AND NOT EXISTS (
                      SELECT 1 FROM public.message_retention_tags t
                      LEFT JOIN public.retention_policies p ON p.id = t.policy_id
                      WHERE t.message_id = m.id AND t.received_at = m.received_at
                        AND (p.id IS NULL OR p.action = 'hold' OR t.expires_at IS NULL OR t.expires_at > v_now)
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM public.approval_requests a
                      WHERE a.consumer_type = 'mail.external_send' AND a.status IN ('pending', 'approved')
                        AND a.payload->>'p_mailbox_id' = m.mailbox_id::text
                        AND a.payload->>'p_source_message_id' = m.id::text
                        AND CASE
                            WHEN a.payload->>'p_source_received_at' ~
                                 '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$'
                             AND pg_input_is_valid(a.payload->>'p_source_received_at', 'timestamptz')
                            THEN (a.payload->>'p_source_received_at')::timestamptz = m.received_at
                            ELSE true
                        END
                  )
                ORDER BY m.deleted_at, m.id, m.received_at
                LIMIT v_limit
            ) due
            WHERE NOT mb.litigation_hold AND COALESCE(mb.deleted_purge_days, v_inherited) > 0
              AND NOT EXISTS (
                  SELECT 1 FROM public.mailbox_lifecycle ml
                  WHERE ml.mailbox_id = mb.id AND ml.binding_state = 'retained'
                    AND ml.retention_until > v_now
              )
            ORDER BY due.deleted_at, mb.id, due.id, due.received_at
            LIMIT v_limit
        ) batch
        ORDER BY batch.mailbox_id, batch.id, batch.received_at
    LOOP
        -- The shortlist conveys no authority. Lock policy once, then follow
        -- the mailbox-first order of recovery and lifecycle transitions (#481).
        IF v_mailbox IS NULL THEN
            SELECT c.value, c.encrypted INTO v_value, v_encrypted
            FROM public.system_config c WHERE c.key = 'deleted_items_purge_days' FOR SHARE;
        END IF;
        IF v_mailbox IS DISTINCT FROM v_row.mailbox_id THEN
            v_mailbox := v_row.mailbox_id;
            SELECT public.effective_deleted_purge_days(mb.deleted_purge_days, v_value, v_encrypted)
              INTO v_days FROM public.mailboxes mb
             WHERE mb.id = v_mailbox AND NOT mb.litigation_hold FOR UPDATE;
            IF v_days > 0 THEN
                PERFORM 1 FROM public.mailbox_lifecycle ml
                 WHERE ml.mailbox_id = v_mailbox FOR SHARE;
            END IF;
        END IF;
        CONTINUE WHEN v_days IS NULL OR v_days <= 0;

        -- FOR UPDATE also fences new referencing tags through their FK. Lock
        -- existing tag and policy rows before rechecking in a fresh statement.
        PERFORM 1 FROM public.messages m
         WHERE m.mailbox_id = v_mailbox AND m.id = v_row.id AND m.received_at = v_row.received_at
           AND m.is_deleted AND NOT m.held AND m.deleted_at = v_row.deleted_at
           AND public.deleted_message_purge_due(m.deleted_at, v_now, v_days)
         FOR UPDATE;
        CONTINUE WHEN NOT FOUND;
        PERFORM 1 FROM public.message_retention_tags t
        JOIN public.retention_policies p ON p.id = t.policy_id
        WHERE t.message_id = v_row.id AND t.received_at = v_row.received_at
        FOR SHARE OF t, p;

        BEGIN
            DELETE FROM public.messages m
            USING public.mailboxes mb
            WHERE m.mailbox_id = v_mailbox AND m.id = v_row.id AND m.received_at = v_row.received_at
              AND m.is_deleted AND NOT m.held AND m.deleted_at = v_row.deleted_at
              AND public.deleted_message_purge_due(m.deleted_at, v_now, v_days)
              AND mb.id = m.mailbox_id AND NOT mb.litigation_hold
              AND NOT EXISTS (
                  SELECT 1 FROM public.mailbox_lifecycle ml
                  WHERE ml.mailbox_id = m.mailbox_id AND ml.binding_state = 'retained'
                    AND ml.retention_until > v_now
              )
              AND NOT EXISTS (
                  SELECT 1 FROM public.message_retention_tags t
                  LEFT JOIN public.retention_policies p ON p.id = t.policy_id
                  WHERE t.message_id = m.id AND t.received_at = m.received_at
                    AND (p.id IS NULL OR p.action = 'hold' OR t.expires_at IS NULL OR t.expires_at > v_now)
              )
              AND NOT EXISTS (
                  SELECT 1 FROM public.approval_requests a
                  WHERE a.consumer_type = 'mail.external_send' AND a.status IN ('pending', 'approved')
                    AND a.payload->>'p_mailbox_id' = m.mailbox_id::text
                    AND a.payload->>'p_source_message_id' = m.id::text
                    AND CASE
                        WHEN a.payload->>'p_source_received_at' ~
                             '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$'
                         AND pg_input_is_valid(a.payload->>'p_source_received_at', 'timestamptz')
                        THEN (a.payload->>'p_source_received_at')::timestamptz = m.received_at
                        ELSE true
                    END
              )
            RETURNING m.raw_ref INTO v_raw_ref;
            CONTINUE WHEN NOT FOUND;
        EXCEPTION WHEN SQLSTATE 'BZ015' THEN
            -- Only an actual litigation-hold refusal is a successful skip.
            CONTINUE;
        END;
        v_purged := v_purged + 1;
        -- Count inline MIME deletions without retaining their bodies as blob keys.
        IF v_raw_ref !~ E'[\r\n]' THEN
            v_refs := array_append(v_refs, v_raw_ref);
        END IF;
    END LOOP;

    -- Check the whole returned set only after the last deletion. The separate
    -- object worker rechecks live roots, staging, WORM and queue references.
    IF cardinality(v_refs) > 0 THEN
        INSERT INTO public.orphaned_message_blobs(raw_ref)
        SELECT DISTINCT r.ref FROM unnest(v_refs) AS r(ref)
        WHERE NOT EXISTS (SELECT 1 FROM public.messages m WHERE m.raw_ref = r.ref)
        ORDER BY r.ref
        ON CONFLICT DO NOTHING;
    END IF;
    RETURN v_purged;
END;
$$;

-- Source: sql/reducers/jmap_email_set_seen.sql

CREATE OR REPLACE FUNCTION public.jmap_email_set_seen(
  p_mailbox_id BIGINT,
  p_actor_user_id BIGINT,
  p_operation TEXT,
  p_message_ids BIGINT[],
  p_seen BOOLEAN[],
  p_if_in_state TEXT
) RETURNS JSONB LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor BIGINT := NULLIF(current_setting('app.current_user_id', true), '')::bigint;
  v_operation TEXT := current_setting('app.rust_operation_id', true);
  v_state BIGINT;
  v_updates JSONB;
  v_result JSONB;
BEGIN
  IF v_actor IS NULL OR v_actor IS DISTINCT FROM p_actor_user_id
      OR p_mailbox_id IS NULL
      OR current_setting('app.current_mailbox_id', true) IS DISTINCT FROM p_mailbox_id::text
      OR v_operation IS NULL OR v_operation IS DISTINCT FROM p_operation
      OR v_operation !~ '^[0-9a-f]{32}$' OR v_operation = repeat('0', 32) THEN
    RAISE EXCEPTION 'Invalid Seen scope'
      USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;

  IF COALESCE(cardinality(p_message_ids), 0) NOT BETWEEN 1 AND 128
      OR cardinality(p_seen) IS DISTINCT FROM cardinality(p_message_ids)
      OR array_ndims(p_message_ids) <> 1 OR array_ndims(p_seen) <> 1 THEN
    RAISE EXCEPTION 'Invalid Seen batch'
      USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;
  IF EXISTS (SELECT 1 FROM unnest(p_message_ids, p_seen) AS u(id, flag)
                 WHERE u.id IS NULL OR u.id <= 0 OR u.flag IS NULL)
      OR (SELECT count(DISTINCT id) FROM unnest(p_message_ids) AS u(id)) <> cardinality(p_message_ids)
  THEN
    RAISE EXCEPTION 'Invalid Seen updates'
      USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;

  -- Match the Email/set hierarchy lock order, including conditional updates.
  PERFORM u.id FROM public.users u JOIN public.mailboxes mb ON mb.user_id = u.id
    WHERE mb.id = p_mailbox_id FOR KEY SHARE OF u;
  -- Grant, revoke and lifecycle transitions lock this row. Check authority in
  -- a separate statement so a waiter sees the transaction that released it.
  PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;
  SELECT mb.jmap_email_state INTO v_state
    FROM public.mailboxes mb
    JOIN public.users actor ON actor.id = v_actor AND actor.enabled
   WHERE mb.id = p_mailbox_id AND mb.enabled
     AND public.mailbox_lifecycle_access_allowed(mb.id)
     AND (mb.user_id = v_actor OR public.rls_mailbox_delegate_for_current_user(
           mb.id, ARRAY['read','full_access']));
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;
  IF p_if_in_state IS NOT NULL AND p_if_in_state COLLATE "C" <> v_state::text THEN
    RAISE EXCEPTION 'Email state changed'
      USING ERRCODE = 'BZ304', HINT = '{"type":"stateMismatch"}';
  END IF;

  SELECT jsonb_object_agg(u.id::text, jsonb_build_object('keywords/$seen', u.flag))
    INTO v_updates FROM unnest(p_message_ids, p_seen) AS u(id, flag);
  v_result := public.jmap_email_set_update(p_mailbox_id, v_updates);

  INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
    VALUES (p_mailbox_id, v_actor, 'email_set', NULL, jsonb_build_object('operation', v_operation));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Seen audit was not recorded'
      USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
  END IF;
  RETURN v_result;
END;
$$;

-- Source: sql/reducers/jmap_email_submission.sql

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
  v_identity_id text;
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
      -- RFC 8621 §7. A selector can assert the already authorized sender.
      -- Only the owner has personal Identity/get IDs in this account.
      -- mail_submit_identity locked the actor, mailbox and selected alias.
      v_identity_id := NULL;
      IF v_identity->>'mode' = 'owner' THEN
        -- A personal alias can repeat the primary address. Omission
        -- prefers the primary, while an explicit selector must match exactly.
        IF (NOT (v_sub ? 'identityId') OR v_sub->'identityId' = to_jsonb('i' || p_user_id::text))
           AND v_identity->>'personal_mailbox_id' = p_mailbox_id::text AND EXISTS (
             SELECT 1 FROM public.users u WHERE u.id = p_user_id AND u.enabled
               AND lower(u.email) = v_identity->>'authorized_from'
           ) THEN
          v_identity_id := 'i' || p_user_id::text;
        ELSE
          SELECT 'a' || a.id::text INTO v_identity_id FROM public.aliases a
           WHERE a.mailbox_id = p_mailbox_id AND lower(a.email) = v_identity->>'authorized_from'
             AND (NOT (v_sub ? 'identityId') OR v_sub->'identityId' = to_jsonb('a' || a.id::text))
           FOR SHARE;
        END IF;
      END IF;
      IF v_sub ? 'identityId' AND v_sub->'identityId' IS DISTINCT FROM to_jsonb(v_identity_id) THEN
        RAISE EXCEPTION 'Invalid submission identity'
          USING ERRCODE='BZ301', HINT='{"type":"invalidProperties"}';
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
            'jmap_identity_id',v_identity_id,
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

CREATE OR REPLACE FUNCTION jmap_email_submission_get(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[] DEFAULT NULL
) RETURNS JSONB SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_list      JSONB;
  v_not_found JSONB;
  v_state     BIGINT;
  v_actor     text := NULLIF(current_setting('app.current_user_id',true),'');
BEGIN
  WITH account AS MATERIALIZED (
    SELECT mb.jmap_email_state AS state,
           CASE WHEN mb.user_id::text = v_actor
                  OR (v_actor IS NULL AND public.rls_caller_is_privileged())
                THEN mb.user_id END AS owner_id
    FROM public.mailboxes mb WHERE mb.id = p_mailbox_id
  ), pending AS MATERIALIZED (
    -- A message can have redundant actions. Select the earliest complete
    -- action before filtering. Never borrow an identity from a sibling UUID.
    SELECT DISTINCT ON (sa.payload->>'message_id')
           sa.payload->>'message_id' AS mid, sa.fire_at, sa.id AS action_id,
           sa.payload->>'undo' = 'true' AS undo,
           CASE WHEN a.owner_id > 0
             AND jsonb_typeof(sa.payload->'message_id') = 'number'
             AND jsonb_typeof(sa.payload->'received_at') = 'string'
             AND pg_input_is_valid(sa.payload->>'received_at','timestamptz')
             AND jsonb_typeof(sa.payload#>'{authority,authorized_from}') = 'string'
             AND sa.payload#>>'{authority,authorized_from}' <> ''
             AND sa.payload#>'{authority,authorized_from}' = sa.payload#>'{authority,envelope_from}'
             AND sa.payload @> jsonb_build_object(
               'version',17,'actor_user_id',a.owner_id,'submission_mailbox_id',p_mailbox_id,
               'authority',jsonb_build_object('mode','owner','actor_user_id',a.owner_id,
                                               'submission_mailbox_id',p_mailbox_id))
             AND jsonb_typeof(sa.payload->'jmap_identity_id') = 'string'
             AND ((sa.payload->>'jmap_identity_id' = 'i' || a.owner_id::text
                   AND sa.payload#>'{authority,personal_mailbox_id}' = to_jsonb(p_mailbox_id))
                  OR (sa.payload->>'jmap_identity_id' ~ '^a[1-9][0-9]{0,18}$'
                      AND pg_input_is_valid(substr(sa.payload->>'jmap_identity_id',2),'bigint')))
             THEN sa.payload->>'jmap_identity_id' END AS identity_id
    FROM public.scheduled_actions sa CROSS JOIN account a
    WHERE sa.mailbox_id = p_mailbox_id AND sa.action_kind = 'send'
      AND sa.status IN ('pending','enqueued')
      AND (p_ids IS NULL OR (sa.payload->>'message_id')::bigint = ANY(p_ids))
    ORDER BY sa.payload->>'message_id', sa.fire_at, sa.id
  ), requested AS (
    SELECT r.mid, min(r.ord) AS ord
    FROM unnest(p_ids) WITH ORDINALITY AS r(mid,ord)
    GROUP BY r.mid
  )
  SELECT (SELECT state FROM account),
         COALESCE((SELECT jsonb_agg(
           jsonb_build_object('id',p.mid,'emailId',p.mid,'undoStatus','pending',
                              'sendAt',p.fire_at,'undoSendBefore',CASE WHEN p.undo THEN p.fire_at END)
           || CASE WHEN p.identity_id IS NULL THEN '{}'::jsonb
                   ELSE jsonb_build_object('identityId',p.identity_id) END
           ORDER BY p.fire_at,p.action_id) FROM pending p), '[]'::jsonb),
         COALESCE((SELECT jsonb_agg(r.mid::text ORDER BY r.ord)
                   FROM requested r
                   WHERE NOT EXISTS (SELECT 1 FROM pending p WHERE p.mid::bigint = r.mid)),
                  '[]'::jsonb)
    INTO v_state,v_list,v_not_found;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', COALESCE(v_state, 0)::TEXT,
    'list', v_list,
    'notFound', v_not_found
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_email_submission_query(
  p_mailbox_id BIGINT,
  p_filter     JSONB DEFAULT NULL,
  p_position   INT   DEFAULT 0,
  p_limit      INT   DEFAULT 50
) RETURNS JSONB AS $$
DECLARE
  v_ids    JSONB;
  v_total  BIGINT;
  v_state  BIGINT;
  v_filter JSONB := CASE WHEN p_filter IS NOT NULL AND jsonb_typeof(p_filter) = 'object'
                         THEN p_filter ELSE '{}'::JSONB END;
  v_before TIMESTAMPTZ;
  v_after  TIMESTAMPTZ;
  v_undo   TEXT;
  v_actor  text := NULLIF(current_setting('app.current_user_id',true),'');
  v_identity_ids jsonb;
BEGIN
  IF v_filter ? 'before' AND NULLIF(v_filter->>'before', '') IS NOT NULL THEN
    v_before := (v_filter->>'before')::TIMESTAMPTZ;
  END IF;
  IF v_filter ? 'after' AND NULLIF(v_filter->>'after', '') IS NOT NULL THEN
    v_after := (v_filter->>'after')::TIMESTAMPTZ;
  END IF;
  IF v_filter ? 'undoStatus' AND (v_filter->>'undoStatus') IS NOT NULL THEN
    v_undo := v_filter->>'undoStatus';
  END IF;

  IF v_filter ? 'identityIds' THEN
    v_identity_ids := v_filter->'identityIds';
    IF jsonb_typeof(v_identity_ids) <> 'array' THEN
      v_identity_ids := '[]'::jsonb;
    ELSIF EXISTS (SELECT 1 FROM jsonb_array_elements(v_identity_ids) e
                  WHERE jsonb_typeof(e) <> 'string') THEN
      v_identity_ids := '[]'::jsonb;
    END IF;
  END IF;

  -- Count and page the same scoped, filtered snapshot, including empty pages.
  WITH account AS MATERIALIZED (
    SELECT mb.jmap_email_state AS state,
           CASE WHEN mb.user_id::text = v_actor
                  OR (v_actor IS NULL AND public.rls_caller_is_privileged())
                THEN mb.user_id END AS owner_id
    FROM public.mailboxes mb WHERE mb.id = p_mailbox_id
  ), pending AS (
    -- A message can have redundant actions. Select the earliest complete
    -- action before filtering. Never borrow an identity from a sibling UUID.
    SELECT DISTINCT ON (sa.payload->>'message_id')
           sa.payload->>'message_id' AS mid, sa.fire_at, sa.id AS action_id,
           sa.payload->>'received_at' AS received_at,
           CASE WHEN a.owner_id > 0
             AND jsonb_typeof(sa.payload->'message_id') = 'number'
             AND jsonb_typeof(sa.payload->'received_at') = 'string'
             AND pg_input_is_valid(sa.payload->>'received_at','timestamptz')
             AND jsonb_typeof(sa.payload#>'{authority,authorized_from}') = 'string'
             AND sa.payload#>>'{authority,authorized_from}' <> ''
             AND sa.payload#>'{authority,authorized_from}' = sa.payload#>'{authority,envelope_from}'
             AND sa.payload @> jsonb_build_object(
               'version',17,'actor_user_id',a.owner_id,'submission_mailbox_id',p_mailbox_id,
               'authority',jsonb_build_object('mode','owner','actor_user_id',a.owner_id,
                                               'submission_mailbox_id',p_mailbox_id))
             AND jsonb_typeof(sa.payload->'jmap_identity_id') = 'string'
             AND ((sa.payload->>'jmap_identity_id' = 'i' || a.owner_id::text
                   AND sa.payload#>'{authority,personal_mailbox_id}' = to_jsonb(p_mailbox_id))
                  OR (sa.payload->>'jmap_identity_id' ~ '^a[1-9][0-9]{0,18}$'
                      AND pg_input_is_valid(substr(sa.payload->>'jmap_identity_id',2),'bigint')))
             THEN sa.payload->>'jmap_identity_id' END AS identity_id
    FROM public.scheduled_actions sa CROSS JOIN account a
    WHERE sa.mailbox_id = p_mailbox_id AND sa.action_kind = 'send'
      AND sa.status IN ('pending','enqueued')
    ORDER BY sa.payload->>'message_id', sa.fire_at, sa.id
  ), matched AS MATERIALIZED (
    SELECT p.mid,p.fire_at,p.action_id FROM pending p
    WHERE (v_before IS NULL OR p.fire_at < v_before)
      AND (v_after IS NULL OR p.fire_at >= v_after)
      AND (v_undo IS NULL OR v_undo = 'pending')
      AND (v_identity_ids IS NULL OR p.identity_id IN (
        SELECT jsonb_array_elements_text(v_identity_ids)
      ))
      AND (
        NOT (v_filter ? 'emailIds')
        OR jsonb_typeof(v_filter->'emailIds') <> 'array'
        OR p.mid IN (SELECT jsonb_array_elements_text(v_filter->'emailIds'))
      )
      AND (
        NOT (v_filter ? 'threadIds')
        OR jsonb_typeof(v_filter->'threadIds') <> 'array'
        OR EXISTS (
          SELECT 1 FROM public.messages m
          WHERE m.mailbox_id = p_mailbox_id AND m.id = p.mid::bigint
            AND (p.received_at IS NULL OR m.received_at =
                 CASE WHEN pg_input_is_valid(p.received_at,'timestamptz')
                      THEN p.received_at::timestamptz END)
            AND m.thread_id IN (SELECT jsonb_array_elements_text(v_filter->'threadIds'))
        )
      )
  ), page AS (
    SELECT mid, fire_at, action_id FROM matched
    ORDER BY fire_at, action_id
    OFFSET GREATEST(p_position, 0)
    LIMIT LEAST(GREATEST(p_limit, 1), 256)
  )
  SELECT (SELECT state FROM account), (SELECT count(*) FROM matched),
         COALESCE(jsonb_agg(mid ORDER BY fire_at, action_id), '[]'::jsonb)
    INTO v_state,v_total,v_ids FROM page;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'queryState', COALESCE(v_state, 0)::TEXT,
    'canCalculateChanges', FALSE,
    'position', GREATEST(p_position, 0),
    'total', v_total,
    'ids', v_ids
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/jmap_entity_changes.sql

CREATE OR REPLACE FUNCTION jmap_entity_changes(
  p_mailbox_id  BIGINT,
  p_datatype    TEXT,
  p_since_state TEXT,
  p_max_changes INT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_current   BIGINT := entity_state(p_mailbox_id, p_datatype);  -- R1: auth-derived mailbox
  v_since     BIGINT := p_since_state::BIGINT;
  v_oldest    BIGINT;
  v_new_state BIGINT;
  v_next_seq  BIGINT;
  v_created   BIGINT[] := '{}';
  v_updated   BIGINT[] := '{}';
  v_destroyed BIGINT[] := '{}';
  v_has_more        BOOLEAN  := FALSE;
  v_tombstone_floor TIMESTAMPTZ;
  v_cursor_at       TIMESTAMPTZ;
  r RECORD;
BEGIN
  IF v_since > v_current THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Pruned: sinceState predates the oldest retained journal row for this datatype.
  -- Guard v_since>0: sinceState=0 always means "full history from start", never pruned.
  SELECT MIN(state_seq) INTO v_oldest
    FROM jmap_changes_journal
   WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype;  -- R1
  IF v_since > 0 AND (v_oldest IS NULL OR v_since < v_oldest - 1) THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Resync sentinel anywhere in (sinceState, currentState] → coarse path → BZ011.
  IF EXISTS (
    SELECT 1 FROM jmap_changes_journal
     WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype
       AND state_seq > v_since AND op = 'resync'  -- R1
  ) THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  -- Wave 2.6 (#553): if revocation tombstones have been pruned past this cursor
  -- (or no journal entry <= v_since remains to bound cursor age — fail-closed),
  -- force a mandatory full scope-membership reconcile via BZ011.
  v_tombstone_floor := public.sync_tombstone_floor_at();
  IF v_since > 0 AND v_tombstone_floor > '-infinity'::timestamptz THEN
    SELECT MAX(created_at)
      INTO v_cursor_at
      FROM jmap_changes_journal
     WHERE mailbox_id = p_mailbox_id
       AND datatype = p_datatype
       AND state_seq <= v_since;  -- R1
    IF v_cursor_at IS NULL OR v_cursor_at < v_tombstone_floor THEN
      RAISE EXCEPTION 'Cannot calculate changes'
        USING ERRCODE = 'BZ011',
              HINT = '{"type":"cannotCalculateChanges","reason":"tombstoneFloorExceeded"}';
    END IF;
  END IF;

  v_new_state := v_current;

  -- Count each ID at first appearance. Equal ranks keep a state group atomic,
  -- even when it exceeds the soft cap. Repeated IDs cost no extra slots.
  IF p_max_changes > 0 THEN
    WITH first_seen AS (
      SELECT MIN(state_seq) AS seq
        FROM jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype
         AND state_seq > v_since AND state_seq <= v_current
       GROUP BY entity_id
    ), ranked AS (
      SELECT seq, rank() OVER (ORDER BY seq) AS first_position FROM first_seen
    )
    SELECT MIN(seq) INTO v_next_seq FROM ranked WHERE first_position > p_max_changes;

    IF v_next_seq IS NOT NULL THEN
      SELECT MAX(state_seq) INTO v_new_state
        FROM jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype
         AND state_seq > v_since AND state_seq < v_next_seq;
      v_has_more := TRUE;
    END IF;
  END IF;

  -- An update or destruction on a later page must not hide an earlier creation.
  FOR r IN
    WITH per_id AS (
      SELECT entity_id,
             (array_agg(op ORDER BY state_seq DESC))[1] AS latest_op,
             bool_or(op = 'created')   AS had_created,
             MAX(state_seq)            AS max_seq
        FROM jmap_changes_journal
       WHERE mailbox_id = p_mailbox_id AND datatype = p_datatype
         AND state_seq > v_since AND state_seq <= v_new_state AND op <> 'resync'  -- R1
       GROUP BY entity_id
    )
    SELECT entity_id, latest_op, had_created, max_seq
      FROM per_id
     ORDER BY max_seq, entity_id
  LOOP
    -- RFC 8620 §5.2: created+destroyed since oldState → noop (omit from all lists).
    IF r.had_created AND r.latest_op = 'destroyed' THEN
      CONTINUE;
    END IF;

    IF r.latest_op = 'destroyed' THEN
      v_destroyed := v_destroyed || r.entity_id;
    ELSIF r.had_created THEN
      v_created   := v_created   || r.entity_id;
    ELSE
      v_updated   := v_updated   || r.entity_id;
    END IF;
  END LOOP;

  RETURN jsonb_build_object(
    'accountId',     p_mailbox_id::TEXT,
    'oldState',      p_since_state,
    'newState',      v_new_state::TEXT,
    'hasMoreChanges', v_has_more,
    'created',   v_created::TEXT[],
    'updated',   v_updated::TEXT[],
    'destroyed', v_destroyed::TEXT[]
  );
END;
$$ LANGUAGE plpgsql STABLE;

-- Source: sql/reducers/jmap_mailbox.sql

CREATE OR REPLACE FUNCTION public.jmap_mailbox_parent_valid(
  p_mailbox_id BIGINT,
  p_parent_id  BIGINT,
  p_child_id   BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_max_depth CONSTANT INT := 64; -- eas_folder_sync::MAX_DEPTH, top level is 1
  v_parent_depth INT;
BEGIN
  -- Require a root. A missing or foreign hop, a repeated id, the child
  -- itself or exhaustion of the depth budget all terminate short of one.
  WITH RECURSIVE ancestors(parent_id, visited) AS (
    SELECT t.parent_id, ARRAY[t.id]
      FROM public.tags t
     WHERE t.mailbox_id = p_mailbox_id AND t.id = p_parent_id
       AND t.id IS DISTINCT FROM p_child_id
    UNION ALL
    SELECT t.parent_id, a.visited || t.id
      FROM ancestors a JOIN public.tags t ON t.id = a.parent_id
     WHERE t.mailbox_id = p_mailbox_id AND t.id IS DISTINCT FROM p_child_id
       AND t.id <> ALL(a.visited) AND cardinality(a.visited) < v_max_depth - 1
  )
  SELECT cardinality(visited) INTO v_parent_depth FROM ancestors WHERE parent_id IS NULL;
  IF NOT FOUND THEN
    RETURN FALSE;
  END IF;
  IF p_child_id IS NULL THEN
    RETURN TRUE;
  END IF;

  -- Each tag has a single parent. The only possible back edge in this
  -- downward walk is the moved tag's old edge, which we must ignore.
  RETURN NOT EXISTS (
    WITH RECURSIVE subtree(id, depth) AS (
      SELECT t.id, v_parent_depth + 1
        FROM public.tags t
       WHERE t.mailbox_id = p_mailbox_id AND t.id = p_child_id
      UNION ALL
      SELECT t.id, s.depth + 1
        FROM subtree s JOIN public.tags t ON t.parent_id = s.id
       WHERE t.mailbox_id = p_mailbox_id AND t.id <> p_child_id
         AND s.depth <= v_max_depth
    )
    SELECT 1 FROM subtree WHERE depth > v_max_depth
  );
END;
$$;

CREATE OR REPLACE FUNCTION jmap_mailbox_query(
  p_mailbox_id BIGINT,
  p_filter     JSONB DEFAULT NULL,
  p_sort       JSONB DEFAULT NULL,
  p_position   INT   DEFAULT 0,
  p_limit      INT   DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_state     TEXT;
  v_total     BIGINT;
  v_ids       JSONB;
  v_where     TEXT := '';
  v_order     TEXT := 'ORDER BY t.sort_order, t.name';
  v_limit     INT  := COALESCE(p_limit, 50);
  v_filter_name TEXT;
  v_filter_role TEXT;
BEGIN
  IF v_limit < 1 THEN v_limit := 1; END IF;
  IF v_limit > 256 THEN v_limit := 256; END IF;

  SELECT jmap_mailbox_state::TEXT INTO v_state FROM mailboxes WHERE id = p_mailbox_id;
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  v_where := format('t.mailbox_id = %s', p_mailbox_id);

  IF p_filter IS NOT NULL THEN
    -- RFC 8621 §2.3: an explicit null selects roots. Omission allows all levels.
    IF p_filter->'parentId' = 'null'::JSONB THEN
      v_where := v_where || ' AND t.parent_id IS NULL';
      -- Older versions returned descendants at this same mailbox counter.
      v_state := 'root1-' || v_state;
    ELSIF p_filter ? 'parentId' AND p_filter->>'parentId' IS NOT NULL THEN
      v_where := v_where || format(' AND t.parent_id = %s', (p_filter->>'parentId')::BIGINT);
    END IF;
    IF p_filter ? 'name' AND p_filter->>'name' IS NOT NULL THEN
      v_filter_name := p_filter->>'name';
      v_filter_name := '%' || v_filter_name || '%';
      v_where := v_where || format(' AND t.name ILIKE %L', v_filter_name);
    END IF;
    IF p_filter ? 'role' AND p_filter->>'role' IS NOT NULL THEN
      v_filter_role := p_filter->>'role';
      v_where := v_where || format(' AND LOWER(t.name) = LOWER(%L)', v_filter_role);
    END IF;
    IF p_filter ? 'hasAnyRole' AND (p_filter->>'hasAnyRole')::BOOL THEN
      v_where := v_where || ' AND LOWER(t.name) IN (''inbox'',''sent'',''drafts'',''trash'',''spam'',''archive'',''templates'')';
    END IF;
    IF p_filter ? 'isSubscribed' THEN
      v_where := v_where || format(' AND t.imap_expose = %L', (p_filter->>'isSubscribed')::BOOL);
    END IF;
  END IF;

  IF p_sort IS NOT NULL AND jsonb_array_length(p_sort) > 0 THEN
    v_order := 'ORDER BY ';
    FOR i IN 0..jsonb_array_length(p_sort)-1 LOOP
      DECLARE
        v_sort_obj JSONB := p_sort->i;
        v_prop     TEXT := v_sort_obj->>'property';
        v_asc      BOOL := COALESCE(v_sort_obj->>'isAscending', 'true') = 'true';
      BEGIN
        IF i > 0 THEN v_order := v_order || ', '; END IF;
        IF v_prop = 'sortOrder' THEN
          v_order := v_order || 't.sort_order ' || CASE WHEN v_asc THEN 'ASC' ELSE 'DESC' END;
        ELSIF v_prop = 'name' THEN
          v_order := v_order || 't.name ' || CASE WHEN v_asc THEN 'ASC' ELSE 'DESC' END;
        ELSE
          v_order := v_order || 't.sort_order ASC';
        END IF;
      END;
    END LOOP;
  END IF;

  EXECUTE 'SELECT COUNT(*) FROM tags t WHERE ' || v_where INTO v_total;
  EXECUTE 'SELECT COALESCE(to_jsonb(array_agg(id::TEXT)), ''[]''::JSONB) FROM (SELECT id FROM tags t WHERE ' || v_where || ' ' || v_order || ' LIMIT ' || v_limit || ' OFFSET ' || p_position || ') sub'
    INTO v_ids;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'state', v_state,
    'canCalculateChanges', true,
    'position', p_position,
    'total', v_total,
    'ids', COALESCE(v_ids, '[]'::JSONB)
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_mailbox_query_changes(
  p_mailbox_id         BIGINT,
  p_filter             JSONB DEFAULT NULL,
  p_sort               JSONB DEFAULT NULL,
  p_since_query_state  TEXT DEFAULT '0'
) RETURNS JSONB AS $$
DECLARE
  v_current_state BIGINT;
  v_since_state   BIGINT;
  v_roots BOOLEAN := COALESCE(p_filter->'parentId' = 'null'::JSONB, FALSE);
  v_query_state TEXT;
BEGIN
  IF NOT v_roots THEN
    v_since_state := p_since_query_state::BIGINT;
  END IF;

  SELECT jmap_mailbox_state INTO v_current_state FROM mailboxes WHERE id = p_mailbox_id;
  IF v_current_state IS NULL THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  -- No tombstones are available for a delta. Only the exact versioned
  -- token proves a root listing used the corrected filter. Preserve numeric
  -- comparison for every other query, including unfiltered mailbox scope.
  v_query_state := CASE WHEN v_roots THEN 'root1-' ELSE '' END || v_current_state::TEXT;
  IF (v_roots AND p_since_query_state IS DISTINCT FROM v_query_state)
     OR (NOT v_roots AND v_since_state != v_current_state) THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldQueryState', p_since_query_state,
    'newQueryState', v_query_state,
    'removed', '[]'::JSONB,
    'added', '[]'::JSONB
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_mailbox_set_create(
  p_mailbox_id BIGINT,
  p_creates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_key         TEXT;
  v_obj         JSONB;
  v_created     JSONB := '{}'::JSONB;
  v_notCreated  JSONB := '{}'::JSONB;
  v_new_id      BIGINT;
  v_name        TEXT;
  v_parent_id   BIGINT;
  v_changed     BOOLEAN := FALSE;
  v_new_state   BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  FOR v_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
  LOOP
    BEGIN
      v_name := NULLIF(btrim(COALESCE(v_obj->>'name', '')), '');

      -- A name is required and must not collide with an exclusive-group system
      -- tag (Inbox/Sent/Drafts/Trash/Spam/Snoozed/Scheduled/Quarantined etc),
      -- which are product-reserved and created automatically per mailbox.
      IF v_name IS NULL THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidProperties',
            'properties', jsonb_build_array('name'),
            'description', 'name is required'));
        CONTINUE;
      END IF;

      IF EXISTS (
        SELECT 1 FROM tags
        WHERE mailbox_id = p_mailbox_id
          AND tag_type = 'system'
          AND LOWER(name) = LOWER(v_name)
      ) THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'forbidden',
            'description', 'cannot create a system mailbox'));
        CONTINUE;
      END IF;

      -- Check the entire chain even for a brand new leaf.
      v_parent_id := NULL;
      IF v_obj ? 'parentId' AND v_obj->>'parentId' IS NOT NULL THEN
        v_parent_id := (v_obj->>'parentId')::BIGINT;
        IF NOT public.jmap_mailbox_parent_valid(p_mailbox_id, v_parent_id, NULL) THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_key,
            jsonb_build_object('type', 'invalidProperties',
              'properties', jsonb_build_array('parentId'),
              'description', 'parent mailbox not found'));
          CONTINUE;
        END IF;
      END IF;

      INSERT INTO tags (mailbox_id, parent_id, name, color, tag_type, sort_order, imap_expose)
      VALUES (
        p_mailbox_id, v_parent_id, v_name, normalize_tag_color(v_obj->>'color'), 'user',
        COALESCE((v_obj->>'sortOrder')::INT, 100),
        COALESCE((v_obj->>'isSubscribed')::BOOL, TRUE)
      )
      RETURNING id INTO v_new_id;

      v_created := v_created || jsonb_build_object(v_key,
        jsonb_build_object('id', v_new_id::TEXT));
      v_changed := TRUE;
    EXCEPTION
      WHEN unique_violation THEN
        -- A user tag with this name already exists in the mailbox.
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidProperties',
            'properties', jsonb_build_array('name'),
            'description', 'a mailbox with this name already exists'));
      WHEN OTHERS THEN
        v_notCreated := v_notCreated || jsonb_build_object(v_key,
          jsonb_build_object('type', 'invalidArguments',
            'description', 'create failed'));
    END;
  END LOOP;

  IF v_changed THEN
    v_new_state := bump_mailbox_set_state(p_mailbox_id, 'mailbox_created');
  ELSE
    SELECT jmap_mailbox_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', CASE WHEN v_changed THEN (v_new_state - 1)::TEXT ELSE v_new_state::TEXT END,
    'newState', v_new_state::TEXT,
    'created', v_created,
    'notCreated', v_notCreated
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_mailbox_set_destroy(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_destroyed   JSONB := '[]'::JSONB;
  v_notDestroyed JSONB := '{}'::JSONB;
  v_tag_type    TEXT;
  v_has_email   BOOLEAN;
  v_has_child   BOOLEAN;
  v_changed     BOOLEAN := FALSE;
  v_new_state   BIGINT;
BEGIN
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Account not found'
      USING ERRCODE = 'BZ006', HINT = '{"type":"accountNotFound"}';
  END IF;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      -- Block FK KEY SHARE from new children and message labels. Keep both
      -- probes in later statements so they see writers we waited for.
      SELECT tag_type INTO v_tag_type
      FROM tags WHERE id = v_id AND mailbox_id = p_mailbox_id FOR UPDATE;

      IF v_tag_type IS NULL THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'mailbox not found'));
        CONTINUE;
      END IF;

      -- System tags (Inbox/Sent/Drafts/Trash/Spam, location/snooze/quarantine
      -- exclusive groups) carry product semantics and are never destroyable.
      IF v_tag_type = 'system' THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'forbidden', 'description', 'cannot destroy a system mailbox'));
        CONTINUE;
      END IF;

      -- A mailbox can only be destroyed when it holds no Email (RFC 8621 §2.5).
      v_has_email := EXISTS (SELECT 1 FROM message_tags WHERE tag_id = v_id);
      IF v_has_email THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'mailboxHasEmail', 'description', 'mailbox is not empty'));
        CONTINUE;
      END IF;

      -- Refuse to orphan child mailboxes (RFC 8621 §2.5 — must have no children).
      v_has_child := EXISTS (SELECT 1 FROM tags WHERE parent_id = v_id AND mailbox_id = p_mailbox_id);
      IF v_has_child THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'mailboxHasChild', 'description', 'mailbox has child mailboxes'));
        CONTINUE;
      END IF;

      DELETE FROM tags WHERE id = v_id AND mailbox_id = p_mailbox_id AND tag_type = 'user';
      IF FOUND THEN
        v_destroyed := v_destroyed || to_jsonb(v_id::TEXT);
        v_changed := TRUE;
      ELSE
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'mailbox not found'));
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'destroy failed'));
    END;
  END LOOP;

  IF v_changed THEN
    v_new_state := bump_mailbox_set_state(p_mailbox_id, 'mailbox_destroyed');
  ELSE
    SELECT jmap_mailbox_state INTO v_new_state FROM mailboxes WHERE id = p_mailbox_id;
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', CASE WHEN v_changed THEN (v_new_state - 1)::TEXT ELSE v_new_state::TEXT END,
    'newState', v_new_state::TEXT,
    'destroyed', v_destroyed,
    'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_mailbox_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_id          BIGINT;
  v_patch       JSONB;
  v_updated     JSONB := '[]'::JSONB;
  v_notUpdated  JSONB := '{}'::JSONB;
  v_old_state   BIGINT;
  v_new_state   BIGINT;
  v_new_parent  BIGINT;
  v_parent_patch BOOLEAN := FALSE;
BEGIN
  SELECT jmap_mailbox_state INTO v_old_state FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    v_parent_patch := v_parent_patch OR (v_patch ? 'parentId');
    BEGIN
      -- Prevent rename/reparent/recolor of system tags (Inbox/Sent/… carry product
      -- semantics + render with icons, not user hues — recolor is meaningless there).
      IF EXISTS (SELECT 1 FROM tags WHERE id = v_id AND mailbox_id = p_mailbox_id AND tag_type = 'system'  -- #478: own tags only
                 AND (v_patch ? 'name' OR v_patch ? 'parentId' OR v_patch ? 'color')) THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'Cannot modify system tag'));
        CONTINUE;
      END IF;

      -- An explicit null detaches the tag, including from a corrupt chain.
      -- An absent parentId leaves the existing edge alone.
      IF v_patch ? 'parentId' AND v_patch->>'parentId' IS NOT NULL THEN
        v_new_parent := (v_patch->>'parentId')::BIGINT;
        IF NOT public.jmap_mailbox_parent_valid(p_mailbox_id, v_new_parent, v_id) THEN
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'invalidProperties',
              'properties', jsonb_build_array('parentId'),
              'description', 'invalid parent mailbox'));
          CONTINUE;
        END IF;
      END IF;

      -- color: patch-present + whitelist guarded in one COALESCE — an absent key or
      -- an out-of-whitelist hue both normalize to NULL and keep the existing color;
      -- only a present, whitelisted hue recolors the user tag.
      UPDATE tags SET
        name = COALESCE(v_patch->>'name', name),
        color = COALESCE(normalize_tag_color(v_patch->>'color'), color),
        parent_id = CASE WHEN v_patch ? 'parentId' THEN (v_patch->>'parentId')::BIGINT ELSE parent_id END,
        sort_order = COALESCE((v_patch->>'sortOrder')::INT, sort_order),
        imap_expose = COALESCE((v_patch->>'isSubscribed')::BOOL, imap_expose),
        updated_at = now()
      WHERE id = v_id AND mailbox_id = p_mailbox_id;

      IF FOUND THEN
        v_updated := v_updated || to_jsonb(v_id);
      ELSE
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'tag not found'));
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  -- A rejected move must leave the locked state and tag channel untouched.
  -- Preserve the existing phase bump for batches without hierarchy edits.
  v_new_state := v_old_state;
  IF NOT v_parent_patch OR jsonb_array_length(v_updated) > 0 THEN
    v_new_state := bump_mailbox_set_state(p_mailbox_id, 'mailbox_updated');
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/jmap_task.sql

CREATE OR REPLACE FUNCTION jmap_task_set_update(
  p_mailbox_id BIGINT,
  p_updates    JSONB
) RETURNS JSONB AS $$
DECLARE
  v_id           BIGINT;
  v_patch        JSONB;
  v_updated      JSONB := '[]'::JSONB;
  v_notUpdated   JSONB := '{}'::JSONB;
  v_new_state    BIGINT;
  v_email        TEXT;
  v_assignee_id  BIGINT;
  v_assignee_set BOOLEAN;
  v_prev_status  TEXT;
  v_prev_assignee BIGINT;
  v_prev_due     TIMESTAMPTZ;
  v_prev_reminder TIMESTAMPTZ;
  v_row          public.tasks%ROWTYPE;
  v_anchor       TIMESTAMPTZ;
  v_next         TIMESTAMPTZ;
  v_delta        INTERVAL;
  v_rr_count     INT;
  v_new_rrule    TEXT;
  v_new_id        BIGINT;
  v_owner_user_id BIGINT;
  v_update_ids    BIGINT[];
  v_user_ids      BIGINT[];
  v_mailbox_ids   BIGINT[];
  v_list_ids      BIGINT[];
BEGIN
  SELECT user_id INTO v_owner_user_id FROM public.mailboxes WHERE id = p_mailbox_id;

  SELECT array_agg(DISTINCT k::BIGINT ORDER BY k::BIGINT) INTO v_update_ids
  FROM jsonb_object_keys(COALESCE(p_updates, '{}'::JSONB)) AS k
  WHERE k ~ '^[0-9]+$';

  -- Canonical lock order: users (sorted) -> mailboxes (sorted) -> task_lists (sorted, 0-row tolerant under FORCE RLS) -> tasks.
  SELECT array_agg(DISTINCT u_id ORDER BY u_id) INTO v_user_ids
  FROM (
    SELECT v_owner_user_id AS u_id WHERE v_owner_user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(COALESCE(p_updates, '{}'::JSONB)) e(k, patch)
      CROSS JOIN LATERAL public.resolve_identity(NULLIF(btrim(e.patch->>'assigneeEmail'), '')) ri
     WHERE (e.patch ? 'assigneeEmail')
       AND NULLIF(btrim(e.patch->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
    UNION
    SELECT t.assignee_user_id AS u_id
      FROM public.tasks t
     WHERE v_update_ids IS NOT NULL
       AND t.id = ANY(v_update_ids)
       AND t.mailbox_id = p_mailbox_id
       AND t.assignee_user_id IS NOT NULL
  ) u;

  IF v_user_ids IS NOT NULL THEN
    PERFORM 1 FROM public.users WHERE id = ANY(v_user_ids) ORDER BY id FOR KEY SHARE;
  END IF;

  SELECT array_agg(DISTINCT mb_id ORDER BY mb_id) INTO v_mailbox_ids
  FROM (
    SELECT p_mailbox_id AS mb_id
    UNION
    SELECT mb.id AS mb_id
      FROM public.mailboxes mb
     WHERE v_user_ids IS NOT NULL
       AND mb.user_id = ANY(v_user_ids)
       AND mb.is_primary
  ) m;

  PERFORM 1 FROM public.mailboxes WHERE id = ANY(v_mailbox_ids) ORDER BY id FOR NO KEY UPDATE;

  IF v_update_ids IS NOT NULL THEN
    SELECT array_agg(DISTINCT list_id ORDER BY list_id) INTO v_list_ids
      FROM public.tasks
     WHERE id = ANY(v_update_ids)
       AND mailbox_id = p_mailbox_id
       AND list_id IS NOT NULL;
    IF v_list_ids IS NOT NULL THEN
      -- Tolerate 0 rows under FORCE RLS (non-owner member editing a shared-list task via personal surface).
      PERFORM 1 FROM public.task_lists WHERE id = ANY(v_list_ids) ORDER BY id FOR NO KEY UPDATE;
    END IF;
  END IF;

  FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
  LOOP
    BEGIN
      -- Assignment authz (mirrors set_create): a PRESENT 'assigneeEmail' is resolved
      -- to an INTERNAL users.id in-reducer; empty/absent value = explicit unassign
      -- (NULL). The raw client 'assigneeUserId' is IGNORED — closing the enumeration
      -- oracle. An unresolvable-but-present email fails LOUD (BZ040 → notUpdated).
      v_assignee_set := v_patch ? 'assigneeEmail';
      v_assignee_id  := NULL;
      IF v_assignee_set THEN
        v_email := NULLIF(btrim(v_patch->>'assigneeEmail'), '');
        IF v_email IS NOT NULL THEN
          SELECT user_id INTO v_assignee_id FROM public.resolve_identity(v_email);
          IF v_assignee_id IS NULL THEN
            RAISE EXCEPTION 'assigneeEmail % does not resolve to an internal user', v_email
              USING ERRCODE = 'BZ040',
                    HINT = '{"type":"invalidArguments","detail":"assigneeEmail is not an internal user"}';
          END IF;
        END IF;
      END IF;

      -- Prior status (recurring-completion transition) + prior assignee (so we can
      -- tell an ACTUAL reassignment from a re-save of the same assignee) — SET refs
      -- see OLD values but the decisions below run after the UPDATE, so capture here.
      SELECT status, assignee_user_id, due_at, reminder_at
      INTO v_prev_status, v_prev_assignee, v_prev_due, v_prev_reminder
      FROM public.tasks WHERE id = v_id AND mailbox_id = p_mailbox_id FOR UPDATE;

      IF (v_patch->>'linkedMessageId' IS NOT NULL OR
          (NOT v_patch ? 'linkedMessageId' AND v_patch->>'linkedMessageReceivedAt' IS NOT NULL))
         AND public.task_message_key(p_mailbox_id, (v_patch->>'linkedMessageId')::BIGINT,
                              (v_patch->>'linkedMessageReceivedAt')::TIMESTAMPTZ) IS NULL THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT, jsonb_build_object('type','notFound'));
        CONTINUE;
      END IF;
      UPDATE public.tasks SET
        title = COALESCE(v_patch->>'title', title),
        description = COALESCE(v_patch->>'description', description),
        status = COALESCE(v_patch->>'status', status),
        priority = COALESCE((v_patch->>'priority')::INT, priority),
        start_at = CASE WHEN v_patch ? 'startAt' THEN (v_patch->>'startAt')::TIMESTAMPTZ ELSE start_at END,
        due_at = CASE WHEN v_patch ? 'dueAt' THEN (v_patch->>'dueAt')::TIMESTAMPTZ ELSE due_at END,
        reminder_at = CASE WHEN v_patch ? 'reminderAt' THEN (v_patch->>'reminderAt')::TIMESTAMPTZ ELSE reminder_at END,
        completed_at = CASE
          WHEN v_patch->>'status' = 'completed' AND status != 'completed' AND NOT v_patch ? 'completedAt' THEN now()
          WHEN v_patch ? 'completedAt' THEN (v_patch->>'completedAt')::TIMESTAMPTZ
          -- Un-complete: the patch explicitly moves status off 'completed' → clear the
          -- stale stamp (guard on `? 'status'` so a plain edit to a completed task keeps it).
          WHEN v_patch ? 'status' AND v_patch->>'status' != 'completed' AND status = 'completed' THEN NULL
          ELSE completed_at
        END,
        assignee_user_id = CASE WHEN v_assignee_set THEN v_assignee_id ELSE assignee_user_id END,
        linked_message_id = CASE WHEN v_patch ? 'linkedMessageId'
          THEN (v_patch->>'linkedMessageId')::BIGINT ELSE linked_message_id END,
        linked_message_received_at = CASE WHEN v_patch ? 'linkedMessageId'
          THEN CASE WHEN v_patch->>'linkedMessageId' IS NOT NULL
                    THEN (v_patch->>'linkedMessageReceivedAt')::TIMESTAMPTZ END
          ELSE linked_message_received_at END,
        linked_event_id = COALESCE(
          (SELECT ce.id FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id
            WHERE ce.id = (v_patch->>'linkedEventId')::BIGINT AND c.mailbox_id = p_mailbox_id),
          linked_event_id),
        -- Subtask parent (guard on `? 'parentId'` so a plain edit leaves it alone):
        -- accept only a parent task IN THIS mailbox and never self (a foreign/dangling/
        -- self id resolves to NULL → the task becomes top-level rather than carrying a
        -- cross-tenant or self-cyclic parent). An explicit null/'' clears the parent.
        parent_id = CASE
          WHEN v_patch ? 'parentId' THEN
            (SELECT id FROM public.tasks WHERE id = NULLIF(v_patch->>'parentId', '')::BIGINT
               AND mailbox_id = p_mailbox_id AND id <> v_id)
          ELSE parent_id
        END,
        categories = CASE WHEN v_patch ? 'categories'
          THEN ARRAY(SELECT jsonb_array_elements_text(v_patch->'categories')) ELSE categories END,
        rrule = COALESCE(v_patch->>'recurrenceRule', rrule),
        -- QoL #20: drag/reorder rides the same Task/set path as every other field.
        sort_order = COALESCE((v_patch->>'sortOrder')::DOUBLE PRECISION, sort_order),
        -- QoL #21: whole-array replace ONLY when the key is present (an absent key
        -- on an unrelated edit must not wipe the checklist — task_checklist_normalize
        -- returns '[]' for a NULL input, so a plain COALESCE would clobber it).
        checklist = CASE WHEN v_patch ? 'checklist'
          THEN public.task_checklist_normalize(v_patch->'checklist') ELSE checklist END,
        updated_at = now(),
        jmap_state = jmap_state + 1
      WHERE id = v_id AND mailbox_id = p_mailbox_id
      RETURNING * INTO v_row;

      IF FOUND THEN
        PERFORM public.notify_task_state(p_mailbox_id, 'task_updated', v_id);

        -- C1 fix: a shared-list task (v_row.list_id NOT NULL) still carries the
        -- CREATOR's mailbox_id, so it is reachable through this personal Task/set
        -- surface too (not just task_list_task_set). Without this, editing/
        -- destroying it here silently skipped task_lists.state_seq — other
        -- members' task_list_tasks poll never saw the change (state token frozen).
        IF v_row.list_id IS NOT NULL THEN
          PERFORM public.notify_task_list_state(v_row.list_id, 'task_updated', v_id);
        END IF;

        -- Change history (QoL #17): record a task_activity row whenever status,
        -- assignee, or due_at ACTUALLY changed — the system-entry half of the
        -- unified feed, written alongside the notify_task_assignee call below (not
        -- a new mechanism). author = the mailbox owner; meta carries old→new.
        IF v_row.status IS DISTINCT FROM v_prev_status THEN
          INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
          VALUES (v_id, p_mailbox_id, v_owner_user_id, 'status_change',
                  jsonb_build_object('old', v_prev_status, 'new', v_row.status));
        END IF;
        IF v_row.assignee_user_id IS DISTINCT FROM v_prev_assignee THEN
          INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
          VALUES (v_id, p_mailbox_id, v_owner_user_id, 'assignee_change',
                  jsonb_build_object('old', v_prev_assignee, 'new', v_row.assignee_user_id));
        END IF;
        IF v_row.due_at IS DISTINCT FROM v_prev_due THEN
          INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
          VALUES (v_id, p_mailbox_id, v_owner_user_id, 'due_change',
                  jsonb_build_object('old', v_prev_due, 'new', v_row.due_at));
        END IF;

        -- Reassigned to someone other than the owner → notify them, but only on an
        -- ACTUAL change of assignee (one-time notification, not a repeat on every
        -- unrelated edit that happens to re-send the same assigneeEmail).
        IF v_assignee_set AND v_assignee_id IS NOT NULL
           AND v_assignee_id IS DISTINCT FROM v_owner_user_id
           AND v_assignee_id IS DISTINCT FROM v_prev_assignee THEN
          BEGIN
            PERFORM public.notify_task_assignee(p_mailbox_id, v_id, v_assignee_id, v_row.title);
          EXCEPTION WHEN OTHERS THEN
            NULL; -- ponytail: best-effort notification, not load-bearing for the update
          END;
        END IF;

        -- Recurring regeneration: on the fresh transition into 'completed' of a task
        -- that carries an rrule, spawn the NEXT occurrence as a new needs-action task
        -- scoped to this mailbox. Bounds (data-bloat / infinite-chain guard): COUNT is
        -- decremented per spawn so a COUNT-bounded series stops at its last occurrence,
        -- and UNTIL is honoured by expand_recurrence (no occurrence strictly after the
        -- anchor ⇒ no spawn). The anchor is strictly-after the current due_at (or
        -- start_at) so the same date is never re-spawned.
        IF v_patch->>'status' = 'completed'
           AND COALESCE(v_prev_status, '') <> 'completed'
           AND v_row.rrule IS NOT NULL AND v_row.rrule <> '' THEN

          v_rr_count := substring(v_row.rrule FROM 'COUNT=(\d+)')::INT;
          v_anchor   := COALESCE(v_row.due_at, v_row.start_at);

          -- COUNT<=1 ⇒ this WAS the final occurrence; a NULL anchor ⇒ no date to shift.
          IF v_anchor IS NOT NULL AND (v_rr_count IS NULL OR v_rr_count > 1) THEN
            -- Re-anchor the expansion at the current occurrence (itself a valid series
            -- point, so the forward sequence/phase is preserved) and take the first
            -- occurrence strictly after it. UNTIL (absolute) still bounds the walk.
            SELECT MIN(occ_start) INTO v_next
            FROM public.expand_recurrence(v_anchor, v_anchor, v_row.rrule,
                                   v_anchor + INTERVAL '1 microsecond',
                                   'infinity'::TIMESTAMPTZ)
            WHERE occ_start > v_anchor;

            IF v_next IS NOT NULL THEN
              v_delta := v_next - v_anchor;
              -- Decrement COUNT on the copy so the regeneration chain stays bounded.
              v_new_rrule := CASE WHEN v_rr_count IS NOT NULL
                THEN regexp_replace(v_row.rrule, 'COUNT=\d+', 'COUNT=' || (v_rr_count - 1))
                ELSE v_row.rrule END;

              INSERT INTO public.tasks (
                mailbox_id, parent_id, title, description, status, priority,
                start_at, due_at, reminder_at, assignee_user_id,
                linked_message_id, linked_message_received_at, linked_event_id,
                categories, rrule, sort_order, jmap_state
              ) VALUES (
                p_mailbox_id, v_row.parent_id, v_row.title, v_row.description,
                'needs-action', v_row.priority,
                CASE WHEN v_row.start_at    IS NOT NULL THEN v_row.start_at    + v_delta END,
                CASE WHEN v_row.due_at      IS NOT NULL THEN v_row.due_at      + v_delta END,
                CASE WHEN v_row.reminder_at IS NOT NULL THEN v_row.reminder_at + v_delta END,
                v_row.assignee_user_id,
                v_row.linked_message_id, v_row.linked_message_received_at, v_row.linked_event_id,
                v_row.categories, v_new_rrule,
                -- QoL #20: the spawned successor appends at the end of the manual order.
                (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM public.tasks WHERE mailbox_id = p_mailbox_id),
                (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM public.tasks WHERE mailbox_id = p_mailbox_id)
              )
              RETURNING id INTO v_new_id;

              PERFORM public.notify_task_state(p_mailbox_id, 'task_created', v_new_id);
            END IF;
          END IF;
        END IF;
        IF v_row.reminder_at IS DISTINCT FROM v_prev_reminder
           OR v_prev_status IN ('completed','cancelled')
           OR v_row.status IN ('completed','cancelled') THEN
          PERFORM public.cancel_source_reminders(v_row.mailbox_id, 'task', v_id);
        END IF;
        IF v_prev_status NOT IN ('completed','cancelled') AND v_row.status IN ('completed','cancelled') THEN
          PERFORM public.finish_task_followup(v_row.mailbox_id, v_id, v_owner_user_id);
        END IF;
        v_updated := v_updated || to_jsonb(v_id);
      ELSE
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound', 'description', 'task not found'));
      END IF;
    EXCEPTION WHEN OTHERS THEN
      v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
    END;
  END LOOP;

  v_new_state := public.entity_state(p_mailbox_id, 'Task');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', v_updated,
    'notUpdated', v_notUpdated
  );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- Source: sql/reducers/jmap_thread.sql

CREATE OR REPLACE FUNCTION jmap_thread_get(
  p_mailbox_id BIGINT,
  p_ids        TEXT[] DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_result    JSONB := '[]'::JSONB;
  v_thread_id TEXT;
  v_email_ids BIGINT[];
  v_state     BIGINT := public.jmap_email_read_state(p_mailbox_id);
  v_found     TEXT[] := ARRAY[]::TEXT[];
BEGIN
  -- RFC 8620 §5.1 (#261): NULL p_ids returns all threads in the mailbox;
  -- empty array returns an empty list (never crash on FOREACH NULL).
  IF p_ids IS NULL THEN
    FOR v_thread_id, v_email_ids IN
      SELECT thread_id, array_agg(id ORDER BY received_at DESC, id DESC)
      FROM messages
      WHERE mailbox_id = p_mailbox_id
        AND thread_id IS NOT NULL
        AND NOT is_deleted
      GROUP BY thread_id
      ORDER BY MAX(received_at) DESC, thread_id
    LOOP
      v_result := v_result || jsonb_build_object(
        'id', v_thread_id,
        'emailIds', (SELECT array_agg(x::TEXT) FROM unnest(v_email_ids) AS x)
      );
      v_found := v_found || v_thread_id;
    END LOOP;
  ELSE
    FOREACH v_thread_id IN ARRAY p_ids
    LOOP
      SELECT array_agg(id ORDER BY received_at DESC, id DESC)
      INTO v_email_ids
      FROM messages
      WHERE mailbox_id = p_mailbox_id
        AND thread_id = v_thread_id
        AND NOT is_deleted;

      IF v_email_ids IS NOT NULL THEN
        v_result := v_result || jsonb_build_object(
          'id', v_thread_id,
          'emailIds', (SELECT array_agg(x::TEXT) FROM unnest(v_email_ids) AS x)
        );
        v_found := v_found || v_thread_id;
      END IF;
    END LOOP;
  END IF;

  RETURN build_jmap_get_response(p_mailbox_id, v_state, v_result, v_found, p_ids);
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_thread_changes(
  p_mailbox_id   BIGINT,
  p_since_state  TEXT
) RETURNS JSONB AS $$
DECLARE
  -- Thread/get and Thread/changes share the email counter and read grant.
  v_current BIGINT := public.jmap_email_read_state(p_mailbox_id);
BEGIN
  -- No thread journal yet (real per-thread delta deferred to F11): an up-to-date
  -- client (since == current) falls through to an empty delta; any advance forces
  -- a full resync via BZ011 (correct — coarse but never silently stale).
  IF p_since_state::BIGINT != v_current THEN
    RAISE EXCEPTION 'Cannot calculate changes'
      USING ERRCODE = 'BZ011', HINT = '{"type":"cannotCalculateChanges"}';
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', p_since_state,
    'newState', v_current::TEXT,
    'hasMoreChanges', false,
    'created', '[]'::JSONB,
    'updated', '[]'::JSONB,
    'destroyed', '[]'::JSONB
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION jmap_search_snippet_get(
  p_mailbox_id BIGINT,
  p_filter     JSONB,
  p_email_ids  BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_result    JSONB := '[]'::JSONB;
  v_row       RECORD;
  v_query     TEXT;
BEGIN
  PERFORM public.jmap_email_read_state(p_mailbox_id);

  -- Extract text query from filter
  IF p_filter ? 'text' THEN
    v_query := p_filter->>'text';
  ELSIF p_filter ? 'subject' THEN
    v_query := p_filter->>'subject';
  ELSIF p_filter ? 'body' THEN
    v_query := p_filter->>'body';
  END IF;

  IF v_query IS NULL OR v_query = '' THEN
    RAISE EXCEPTION 'SearchSnippet/get requires a text/subject/body filter'
      USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;

  FOR v_row IN
    SELECT id, body_text, subject
    FROM messages
    WHERE mailbox_id = p_mailbox_id
      AND id = ANY(p_email_ids)
      AND NOT is_deleted
  LOOP
    -- Plain GIN/tsquery revert (2026-07-04 queue-B #2): paradedb.snippet threw
    -- on every deployment (ParadeDB never installed). ts_headline is the plain-
    -- PostgreSQL equivalent; NULL body_text (encrypted messages) still falls
    -- through to the left()/subject fallback, unchanged.
    v_result := v_result || jsonb_build_object(
      'emailId', v_row.id::TEXT,
      'subject', COALESCE(ts_headline('simple', v_row.subject, websearch_to_tsquery('simple', v_query),
        'StartSel=<mark>, StopSel=</mark>, MaxWords=20, MinWords=5'), v_row.subject),
      'preview', COALESCE(ts_headline('simple', v_row.body_text, websearch_to_tsquery('simple', v_query),
        'StartSel=<mark>, StopSel=</mark>, MaxWords=35, MinWords=15, MaxFragments=1'), left(v_row.body_text, 200))
    );
  END LOOP;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'list', v_result,
    'notFound', CASE WHEN p_email_ids IS NOT NULL THEN
      (SELECT array_agg(x::TEXT) FROM unnest(p_email_ids) AS x
       WHERE NOT EXISTS (
         SELECT 1 FROM messages
         WHERE id = x AND mailbox_id = p_mailbox_id AND NOT is_deleted
       ))
    END
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/mail_attachment_readable.sql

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
          AND md.permission IN ('read', 'full_access')
      ))
  );
END;
$$;

-- Source: sql/reducers/mail_deliver_attributed.sql

CREATE OR REPLACE FUNCTION public.mail_deliver_attributed_v3(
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
  p_sender_addr text,
  p_reverse_path text
) RETURNS jsonb SECURITY INVOKER SET search_path = pg_catalog, public AS $$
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
  v_vacation        jsonb;
  v_domain          TEXT;
  v_is_muted        BOOL := FALSE;
  v_muted_tag_id    BIGINT;
  v_is_first_time   BOOL := TRUE;
  v_group_id        BIGINT;
  v_member_copy     jsonb;
  v_leaves          jsonb[] := '{}';
  v_discard_rule_id bigint;
  v_smtp boolean := NULLIF(current_setting('app.smtp_submission_phase',true),'') IS NOT NULL;
  v_transfer jsonb;
BEGIN
  IF current_user <> 'setjoin_worker' AND NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='Delivery worker required';
  END IF;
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

  -- Check group roots as well as leaves, before recursion or a row lock.
  -- A changed binding is a transaction retry, never a skippable BZ007.
  IF v_smtp THEN
    PERFORM public.smtp_submission_assert_target(v_mailbox.domain_id,v_mailbox.id);
    IF NOT EXISTS (
      SELECT 1 FROM jsonb_array_elements(
        current_setting('app.smtp_submission_reservation')::jsonb->'routes') r
       WHERE (r->>'mailbox_id')::bigint=v_mailbox.id
         AND lower(r->>'addr')=lower(p_rcpt_addr) AND r->>'sender'=lower(p_from_addr)
         AND (r->>'member')::bigint IS NOT DISTINCT FROM p_expected_member
    ) THEN
      RAISE serialization_failure USING MESSAGE='SMTP delivery route changed';
    END IF;
  END IF;

  -- Cycle guard: abort if recursion depth exceeds 10 (max nested groups).
  IF p_depth IS NULL OR p_depth NOT BETWEEN 0 AND 10 THEN
    RAISE EXCEPTION 'delivery_loop: distribution group nesting exceeded max depth';
  END IF;

  -- 1a. Distribution group expansion (detected via satellite table, not type enum)
  SELECT id INTO v_group_id FROM distribution_groups WHERE mailbox_id = v_mailbox.id;

  IF p_expected_member IS NOT NULL AND v_mailbox.id IS DISTINCT FROM p_expected_member THEN
    RAISE serialization_failure USING MESSAGE='Group member binding changed';
  END IF;
  IF p_held_group IS NOT NULL AND p_expected_member IS NULL
     AND v_group_id IS DISTINCT FROM p_held_group THEN
    RAISE EXCEPTION 'held group delivery target changed' USING ERRCODE = 'BZ108';
  END IF;

  IF v_group_id IS NOT NULL THEN
    FOR v_member IN
      SELECT m.mailbox_id AS id FROM expand_group(v_group_id) m ORDER BY m.mailbox_id
    LOOP
      -- Skip only a missing or over-quota mailbox. Journal failures and other
      -- unexpected errors must roll back the entire group delivery.
      BEGIN
        -- Deliver individually to each member's primary email
        v_member_copy := public.mail_deliver_attributed_v3(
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
          p_source_mailbox_id => p_source_mailbox_id, p_sender_addr => p_sender_addr,
          p_reverse_path => p_reverse_path
        );
        IF v_member_copy->>'outcome' = 'expanded' THEN
          v_leaves := v_leaves || ARRAY(SELECT jsonb_array_elements(v_member_copy->'leaves'));
        ELSE
          v_leaves := array_append(v_leaves, v_member_copy);
        END IF;
      EXCEPTION WHEN SQLSTATE 'BZ001' OR SQLSTATE 'BZ007' THEN
        RAISE WARNING 'distribution group % fan-out: delivery to member % skipped: %',
          v_group_id, v_member.id, SQLERRM;
      END;
    END LOOP;
    RETURN jsonb_build_object('outcome','expanded', 'group_id',v_group_id,
                              'envelope_to',p_rcpt_addr, 'leaves',v_leaves);
  END IF;

  -- A later moderation decision has no live SMTP verifier. Never mutate a
  -- protected member or nested vacation destination without its journal.
  -- The approval row is already locked, so this reservation must not wait.
  IF p_held_group IS NOT NULL OR current_setting('app.smtp_moderation_replay',true)='true' THEN
    IF NOT pg_try_advisory_xact_lock(hashtextextended(
         'ews-cutover:'||v_mailbox.domain_id||':'||v_mailbox.id,0)) THEN
      RAISE lock_not_available USING MESSAGE='Moderation cutover reservation busy';
    END IF;
    IF EXISTS (SELECT 1 FROM public.migration_jobs j
                WHERE j.target_mailbox_id=v_mailbox.id AND j.progress ? 'ewsFenceV2')
       OR EXISTS (SELECT 1 FROM public.ews_cutover_heads h WHERE h.mailbox_id=v_mailbox.id) THEN
      RAISE serialization_failure USING MESSAGE='Moderation release requires EWS verification';
    END IF;
  END IF;

  -- Canonical lock order: mailboxes FOR UPDATE before check_quota()/tags/messages/journal.
  PERFORM 1 FROM mailboxes WHERE id = v_mailbox.id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE serialization_failure USING MESSAGE='Delivery mailbox disappeared';
  END IF;
  SELECT mb.* INTO STRICT v_mailbox FROM public.mailboxes mb
   WHERE mb.id=v_mailbox.id AND mb.domain_id=v_mailbox.domain_id
     AND mb.user_id IS NOT DISTINCT FROM v_mailbox.user_id
     AND public.mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';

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

  -- 7c. The domain sum already includes the charge from step 7b.
  DECLARE
    v_domain_quota BIGINT;
    v_domain_used  BIGINT;
  BEGIN
    SELECT d.quota_bytes, COALESCE(SUM(mb.used_bytes), 0)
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
    -- Each local leaf gets its own locator before a rule can discard it.
    IF v_smtp AND NULLIF(current_setting('app.smtp_vacation_creates',true),'') IS NULL THEN
      v_transfer := NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb;
    END IF;
    IF v_transfer->'requires_binarymime'='true'::jsonb THEN
      PERFORM set_config('app.smtp_submission_transfer',(v_transfer || jsonb_build_object(
        'rule_target',jsonb_build_array(v_mailbox.id,v_message_id,v_received_at)))::text,true);
    END IF;
    v_discard_rule_id := public.apply_rules_result(
      v_message_id, v_received_at, v_mailbox.id, 'server', FALSE, NULL, NULL, NULL);
    IF v_transfer->'requires_binarymime'='true'::jsonb THEN
      PERFORM set_config('app.smtp_submission_transfer',v_transfer::text,true);
    END IF;
  END IF;

  -- 10. Skip retention tagging for discarded mail. Journal the envelope
  -- even on discard and let enqueue failures abort the transaction.
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true'
     AND v_discard_rule_id IS NULL THEN
    PERFORM tag_retention(v_message_id, v_received_at, v_mailbox.id);
  END IF;
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    PERFORM public.journal_if_policy_matches(
      p_message_id, p_from_addr, p_rcpt_addr, p_raw_ref,
      v_mailbox.domain_id, 'inbound'
    );
  END IF;

  -- 11. Only the transport can supply an eligible return address. Also
  -- suppress rule-discarded or spam-filed mail and high scores on accounts
  -- with the Spam folder disabled.
  IF current_setting('app.skip_vacation', true) IS DISTINCT FROM 'true'
     AND NULLIF(p_reverse_path, '') IS NOT NULL AND p_list_id IS NULL
     AND v_discard_rule_id IS NULL AND v_folder_id IS DISTINCT FROM v_spam_tag_id
     AND (p_spam_score IS NULL OR p_spam_score < v_spam_threshold)
     AND NOT EXISTS (
       SELECT 1 FROM public.message_tags mt JOIN public.tags t ON t.id=mt.tag_id
       WHERE t.mailbox_id=v_mailbox.id AND t.name IN ('Spam','Quarantined')
         AND mt.message_id=v_message_id AND mt.received_at=v_received_at
     ) THEN
    v_vacation := public.mail_vacation_reply(v_mailbox.id,p_reverse_path,p_message_id);
  END IF;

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
  ) IS DISTINCT FROM (v_discard_rule_id IS NULL) THEN
    RAISE serialization_failure USING MESSAGE='Delivery result and message presence disagree';
  END IF;
  IF v_discard_rule_id IS NULL THEN
    IF v_smtp THEN
      PERFORM set_config('app.smtp_submission_creates',
        (current_setting('app.smtp_submission_creates')::jsonb || jsonb_build_object(
          'mailbox_id',v_mailbox.id,'message_id',v_message_id,'received_at',v_received_at))::text,true);
    END IF;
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
  END IF;

  RETURN jsonb_build_object(
    'outcome', CASE WHEN v_discard_rule_id IS NULL THEN 'delivered' ELSE 'discarded' END,
    'envelope_to', p_rcpt_addr,
    'subject_user_id', v_mailbox.user_id, 'subject_mailbox_id', v_mailbox.id,
    'message_id', CASE WHEN v_discard_rule_id IS NULL THEN v_message_id END,
    'received_at', CASE WHEN v_discard_rule_id IS NULL THEN v_received_at END,
    'discard', CASE WHEN v_discard_rule_id IS NOT NULL THEN jsonb_build_object(
      'rule_id', v_discard_rule_id, 'message_id', v_message_id, 'received_at', v_received_at) END)
    || CASE WHEN v_vacation IS NULL THEN '{}'::jsonb
            ELSE jsonb_build_object('vacation',v_vacation) END;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.mail_deliver_attributed_v2(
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
  p_source_message_id   BIGINT,
  p_source_received_at  TIMESTAMPTZ,
  p_source_mailbox_id bigint,
  p_sender_addr text
) RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN public.mail_deliver_attributed_v3(
    p_held_group, p_expected_member, p_raw_ref, p_message_id,
    p_from_addr, p_from_name, p_rcpt_addr, p_to_addrs,
    p_cc_addrs, p_bcc_addrs, p_subject, p_in_reply_to,
    p_references_hdr, p_body_text, p_body_html, p_size_bytes,
    p_has_attachments, p_sent_at, p_spf_result, p_dkim_result,
    p_dmarc_result, p_spam_score, p_spam_headers, p_vote_response,
    p_crypto_type, p_is_external, p_sender_display_name, p_is_name_spoof,
    p_depth, p_list_id, p_smime_status, p_smime_signer_email,
    p_smime_signer_cn, p_smime_issuer_cn, p_is_encrypted, p_source_message_id,
    p_source_received_at, p_source_mailbox_id, p_sender_addr, NULL);
END;
$$;

-- Source: sql/reducers/mail_external_approval_decide.sql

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
  v_status := approval_decide(p_request_id, p_actor, p_decision, p_comment);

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
  v_identity jsonb;
  v_reserved boolean := p_lock AND NULLIF(current_setting('app.smtp_submission_phase',true),'') IS NOT NULL;
BEGIN
  -- SMTP already holds the complete ordered set. Never extend it by
  -- selecting a newly elected primary or a replacement delegate here.
  IF p_lock AND NOT v_reserved THEN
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
    IF (p_mode IS NOT NULL AND p_mode NOT IN ('send_as','send_on_behalf'))
       OR (v_shared IS NOT NULL AND v_behalf) THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    -- Select one grant before validating the selector. Replays supply the
    -- recorded mode and compare the entire authority, including grant_instance.
    SELECT * INTO v_grant FROM public.mailbox_delegates d
    WHERE d.mailbox_id=p_mailbox_id AND d.user_id=p_user_id
      AND d.permission IN ('send_as','send_on_behalf')
      AND (p_mode IS NULL OR d.permission=p_mode)
    ORDER BY CASE d.permission WHEN 'send_as' THEN 0 ELSE 1 END
    LIMIT 1;
    v_mode := v_grant.permission;
    IF v_grant.grant_instance IS NULL
       OR (v_mode='send_as' AND v_shared IS NULL)
       OR (v_mode='send_on_behalf' AND (v_behalf IS NOT TRUE OR v_shared IS NOT NULL))
       OR (v_personal IS NULL AND public.mail_sent_policy(v_box,v_mode) <> 'shared_only') THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
  END IF;
  v_identity := jsonb_build_object('actor_user_id',p_user_id,'submission_mailbox_id',p_mailbox_id,
    'personal_mailbox_id',v_personal,'mode',v_mode,'permission',v_grant.permission,
    'grant_instance',v_grant.grant_instance,'authorized_from',v_selector,'envelope_from',v_selector,
    'wire_from',CASE WHEN v_mode='send_on_behalf' THEN v_box.email ELSE v_shared END,
    'wire_from_name',CASE WHEN v_mode='owner' THEN v_actor.display_name
                          ELSE COALESCE(NULLIF(btrim(v_box.display_name),''),v_box.email) END,
    'sender_addr',CASE WHEN v_mode='send_on_behalf' THEN v_actor.email END);
  IF v_reserved THEN
    IF v_identity IS DISTINCT FROM
       NULLIF(current_setting('app.smtp_submission_reservation',true),'')::jsonb->'authority' THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission identity changed';
    END IF;
    PERFORM public.smtp_submission_assert_target(v_box.domain_id,p_mailbox_id);
    IF v_personal IS NOT NULL AND v_personal<>p_mailbox_id THEN
      PERFORM public.smtp_submission_assert_target(
        (SELECT domain_id FROM public.mailboxes WHERE id=v_personal AND user_id=p_user_id AND is_primary),
        v_personal);
    END IF;
  END IF;
  RETURN v_identity;
END;
$$;

-- Source: sql/reducers/mail_vacation_reply.sql

CREATE OR REPLACE FUNCTION public.mail_vacation_reply(
  p_mailbox_id bigint, p_reverse_path text, p_message_id text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public SET app.smtp_vacation_creates = '[]' AS $$
DECLARE
  v_vacation public.vacation_settings%ROWTYPE;
  v_from text;
  v_internal boolean;
  v_subject text;
  v_encoded_subject text;
  v_text text;
  v_html text;
  v_parent text;
  v_id text;
  v_boundary text;
  v_raw text;
  v_sent bigint;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='Delivery worker required';
  END IF;

  -- The same lock also serializes the rolling window across a change of
  -- start date or midnight. The key includes vacation_start for retention.
  SELECT m.email INTO v_from FROM public.mailboxes m
   WHERE m.id=p_mailbox_id AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
   FOR UPDATE;
  IF NOT FOUND OR NULLIF(p_reverse_path,'') IS NULL
     OR octet_length(p_reverse_path)>254 OR octet_length(v_from)>254
     OR public.rule_forwarding_address_valid(to_jsonb(p_reverse_path)) IS NOT TRUE
     OR public.rule_forwarding_address_valid(to_jsonb(v_from)) IS NOT TRUE
     -- send() routes by the one @ separator. A quoted @ is ambiguous there.
     OR p_reverse_path LIKE '%@%@%' OR v_from LIKE '%@%@%' THEN
    RETURN NULL;
  END IF;
  SELECT * INTO v_vacation FROM public.vacation_settings v
   WHERE v.mailbox_id=p_mailbox_id AND v.enabled
     AND (v.start_date IS NULL OR v.start_date<=CURRENT_DATE)
     AND (v.end_date IS NULL OR v.end_date>=CURRENT_DATE)
   FOR SHARE;
  IF NOT FOUND OR EXISTS (
    SELECT 1 FROM public.vacation_replies r
     WHERE r.mailbox_id=p_mailbox_id AND r.sender_email=lower(p_reverse_path)
       AND r.replied_at>now()-interval '24 hours'
  ) THEN
    RETURN NULL;
  END IF;

  -- Locality must match send()'s delivery path. An external domain can
  -- never receive the internal-only body by matching a display address.
  v_internal := EXISTS (SELECT 1 FROM public.domains d
    WHERE d.is_local AND lower(d.name)=lower(split_part(p_reverse_path,'@',2)));
  IF NOT v_internal THEN
    IF v_vacation.only_contacts OR v_vacation.external_audience='none'
       OR (v_vacation.external_audience='contacts' AND NOT EXISTS (
         SELECT 1 FROM public.contacts c
           JOIN public.addressbooks ab ON ab.id=c.addressbook_id
           CROSS JOIN LATERAL jsonb_array_elements(c.emails) e
         WHERE ab.mailbox_id=p_mailbox_id AND lower(e->>'address')=lower(p_reverse_path)
       )) THEN
      RETURN NULL;
    END IF;
  END IF;
  IF v_internal OR (v_vacation.body_external IS NULL AND v_vacation.body_external_html IS NULL) THEN
    v_text := v_vacation.body_text;
    v_html := v_vacation.body_html;
  ELSE
    v_text := COALESCE(v_vacation.body_external,'');
    v_html := v_vacation.body_external_html;
  END IF;
  -- Oversize settings suppress this optional response without blocking mail
  -- or reserving a reply. Bound both representations before any encoding.
  IF octet_length(v_text)::bigint+COALESCE(octet_length(v_html),0)>262144 THEN
    RETURN NULL;
  END IF;
  v_subject := regexp_replace(left(v_vacation.subject,256), U&'[[:cntrl:]\2028\2029]+',' ','g');
  IF octet_length(v_subject)<=68 AND v_subject COLLATE "C" !~ '[^[:print:]]'
     AND position('=?' IN v_subject)=0 THEN
    v_encoded_subject := v_subject;
  ELSE
    -- Ten characters are at most 40 UTF-8 octets, so each RFC 2047 word
    -- fits on one 78-column line even with the first field label.
    SELECT string_agg('=?UTF-8?B?' ||
      encode(convert_to(substr(v_subject,i,10),'UTF8'),'base64') || '?=',E'\r\n ' ORDER BY i)
      INTO v_encoded_subject FROM generate_series(1,length(v_subject),10) i;
  END IF;
  -- Echo only a bounded, single, syntactically simple Message-ID.
  IF octet_length(p_message_id)<=256 AND p_message_id COLLATE "C" ~
     '^<[A-Za-z0-9!#$%&''*+/=?^_~-]+([.][A-Za-z0-9!#$%&''*+/=?^_~-]+)*@[A-Za-z0-9-]+([.][A-Za-z0-9-]+)*>$' THEN
    v_parent := p_message_id;
  END IF;
  v_id := '<vacation-'||gen_random_uuid()||'@'||split_part(v_from,'@',2)||'>';
  v_boundary := '=_vacation_'||gen_random_uuid();
  v_raw := 'From: '||v_from||E'\r\nTo: '||p_reverse_path||
    E'\r\nDate: '||to_char(now() AT TIME ZONE 'UTC','Dy, DD Mon YYYY HH24:MI:SS +0000')||
    E'\r\nMessage-ID: '||v_id||
    COALESCE(E'\r\nIn-Reply-To: '||v_parent,'')||
    E'\r\nSubject: '||v_encoded_subject||
    E'\r\nAuto-Submitted: auto-replied\r\nX-Auto-Response-Suppress: All\r\nMIME-Version: 1.0\r\n';
  IF v_html IS NOT NULL THEN
    v_raw := v_raw||'Content-Type: multipart/alternative;'||E'\r\n boundary="'||v_boundary||
      E'"\r\n\r\n--'||v_boundary||E'\r\n';
  END IF;
  -- PostgreSQL base64 wraps at 76 columns with LF. Normalize the MIME
  -- source before encoding, and the encoded lines again for SMTP DATA.
  v_raw := v_raw||E'Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n'||
    replace(rtrim(encode(convert_to(regexp_replace(v_text,E'\r\n?|\n',E'\r\n','g'),'UTF8'),'base64'),E'\n'),
            E'\n',E'\r\n')||E'\r\n';
  IF v_html IS NOT NULL THEN
    v_raw := v_raw||'--'||v_boundary||
      E'\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n'||
      replace(rtrim(encode(convert_to(regexp_replace(v_html,E'\r\n?|\n',E'\r\n','g'),'UTF8'),'base64'),E'\n'),
              E'\n',E'\r\n')||E'\r\n--'||v_boundary||E'--\r\n';
  END IF;

  -- Claim before recursion. A failed handoff rolls back the claim, Sent
  -- copy, quota, notifications and all local or queued deliveries together.
  INSERT INTO public.vacation_replies AS r (sender_email,mailbox_id,vacation_start,replied_at)
  VALUES (lower(p_reverse_path),p_mailbox_id,COALESCE(v_vacation.start_date,CURRENT_DATE),now())
  ON CONFLICT (sender_email,mailbox_id,vacation_start) DO UPDATE SET replied_at=EXCLUDED.replied_at
   WHERE r.mailbox_id=p_mailbox_id AND r.replied_at<=EXCLUDED.replied_at-interval '24 hours';
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  v_sent := public.send(NULL,p_mailbox_id,v_raw,v_id,v_from,
    jsonb_build_array(jsonb_build_object('email',p_reverse_path)),'[]','[]',
    v_subject,v_parent,'',v_text,v_html,octet_length(v_raw),false,NULL);
  IF v_sent IS NULL THEN
    RAISE serialization_failure USING MESSAGE='Vacation response handoff failed';
  END IF;
  RETURN jsonb_build_object('raw_sha256',encode(sha256(convert_to(v_raw,'UTF8')),'hex'),
    'creates',current_setting('app.smtp_vacation_creates')::jsonb);
END;
$$;

-- Source: sql/reducers/meeting_activity_lock.sql

CREATE OR REPLACE FUNCTION public.meeting_activity_lock(
    p_meeting_id bigint, p_skip_locked boolean DEFAULT false
) RETURNS boolean
LANGUAGE plpgsql VOLATILE STRICT SET search_path = pg_catalog, public AS $$
DECLARE
    v_key bigint := hashtextextended('meeting-activity:' || p_meeting_id::text, 0);
BEGIN
    IF p_skip_locked THEN
        RETURN pg_try_advisory_xact_lock(v_key);
    END IF;
    PERFORM pg_advisory_xact_lock(v_key);
    RETURN true;
END;
$$;

-- Source: sql/reducers/meeting_breakout.sql

CREATE OR REPLACE FUNCTION meeting_breakout_open(
    p_user_id bigint, p_meeting_id bigint, p_count int,
    p_titles text[] DEFAULT NULL, p_auto_assign boolean DEFAULT false
) RETURNS jsonb AS $$
DECLARE
    v_state text; v_i int; v_row RECORD; v_out jsonb := '[]'::jsonb;
    v_member RECORD; v_slot int := 0; v_ids bigint[] := '{}';
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);
    -- E5: the meetings-row lock (B2 genre) — serializes open/assign/close per
    -- meeting. Without it two concurrent opens race the partial unique index
    -- (loser = 23505 → 500, not BZ201) and close-all ∥ assign can commit an
    -- assignment onto a just-closed row. Do not "simplify" this away.
    SELECT state INTO v_state FROM meetings WHERE id = p_meeting_id FOR UPDATE;
    IF v_state = 'ended' THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;
    IF p_count IS NULL OR p_count < 1 OR p_count > 20 THEN
        RAISE EXCEPTION 'breakout count must be 1..20'
            USING ERRCODE='BZ188', HINT='{"type":"invalidArguments"}';
    END IF;
    IF EXISTS (SELECT 1 FROM meeting_breakouts WHERE meeting_id = p_meeting_id AND state = 'open') THEN
        PERFORM raise_breakout_invalid();
    END IF;
    FOR v_i IN 1..p_count LOOP
        INSERT INTO meeting_breakouts (meeting_id, idx, title)
        VALUES (p_meeting_id, v_i,
                NULLIF(trim(p_titles[v_i]), ''))  -- D5: NULL = client-rendered i18n default (meet.breakouts.defaultName)
        RETURNING id, idx, title, room_name INTO v_row;
        v_out := v_out || jsonb_build_object('breakoutId', v_row.id, 'idx', v_row.idx,
                                             'title', v_row.title, 'roomName', v_row.room_name);
        v_ids := v_ids || v_row.id;
    END LOOP;
    PERFORM notify_meet_state(p_meeting_id, 'breakout_opened',
                               jsonb_build_object('count', p_count));
    IF p_auto_assign THEN
        -- round-robin over current live, non-banned MEMBERS only (D7:
        -- host/cohost roam; guests are unassignable by construction here —
        -- role='member' excludes them).
        FOR v_member IN
            SELECT user_id, identity FROM meeting_participants
             WHERE meeting_id = p_meeting_id AND role = 'member'
               AND banned_at IS NULL AND left_at IS NULL AND user_id IS NOT NULL
             ORDER BY id
        LOOP
            UPDATE meeting_participants SET breakout_id = v_ids[(v_slot % p_count) + 1]
             WHERE meeting_id = p_meeting_id AND user_id = v_member.user_id;
            PERFORM notify_meet_state(p_meeting_id, 'breakout_assigned',
                jsonb_build_object('identity', v_member.identity,
                                   'breakoutId', v_ids[(v_slot % p_count) + 1]));
            v_slot := v_slot + 1;
        END LOOP;
    END IF;
    RETURN v_out;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_breakout_assign(
    p_user_id bigint, p_meeting_id bigint, p_target_user_id bigint, p_breakout_id bigint
) RETURNS text AS $$
DECLARE
    v_target RECORD; v_current_room text; v_parent uuid;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);
    -- E5: same meetings-row FOR UPDATE as open/close — the three serialize.
    SELECT room_name INTO v_parent FROM meetings WHERE id = p_meeting_id AND state <> 'ended'
       FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;
    -- target: a live, non-banned, PRESENT MEMBER-kind participant (u:-identity
    -- ⇒ never a guest; left_at IS NULL matches the auto-assign arm — E6a:
    -- assigning a departed participant is deliberately not allowed).
    -- Anti-oracle: every failure is the same BZ201.
    SELECT p.id, p.identity, p.breakout_id INTO v_target
      FROM meeting_participants p
     WHERE p.meeting_id = p_meeting_id AND p.user_id = p_target_user_id
       AND p.banned_at IS NULL AND p.left_at IS NULL AND p.identity LIKE 'u:%';
    IF NOT FOUND THEN PERFORM raise_breakout_invalid(); END IF;
    IF p_breakout_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM meeting_breakouts
         WHERE id = p_breakout_id AND meeting_id = p_meeting_id AND state = 'open'
    ) THEN PERFORM raise_breakout_invalid(); END IF;

    -- CURRENT room (pre-move): the F1 contract — Go evicts from where the
    -- target actually is, so their client re-runs the join choreography.
    SELECT COALESCE(
        (SELECT b.room_name::text FROM meeting_breakouts b
          WHERE b.id = v_target.breakout_id AND b.state = 'open'),
        v_parent::text) INTO v_current_room;

    UPDATE meeting_participants SET breakout_id = p_breakout_id WHERE id = v_target.id;
    PERFORM notify_meet_state(p_meeting_id, 'breakout_assigned',
        jsonb_build_object('identity', v_target.identity, 'breakoutId', p_breakout_id));
    RETURN v_current_room;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_breakout_close(
    p_user_id bigint, p_meeting_id bigint
) RETURNS jsonb AS $$
DECLARE
    v_out jsonb;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);
    -- E5: same meetings-row lock as open/assign — a close-all cannot race an
    -- in-flight assign for this meeting (close-all ∥ assign cannot commit an
    -- assignment onto a just-closed row).
    PERFORM 1 FROM meetings WHERE id = p_meeting_id FOR UPDATE;

    SELECT COALESCE(jsonb_agg(room_name), '[]'::jsonb) INTO v_out
      FROM meeting_breakouts WHERE meeting_id = p_meeting_id AND state = 'open';

    UPDATE meeting_breakouts SET state = 'closed', closed_at = now()
     WHERE meeting_id = p_meeting_id AND state = 'open';
    IF v_out <> '[]'::jsonb THEN
        UPDATE meeting_participants SET breakout_id = NULL
         WHERE meeting_id = p_meeting_id AND breakout_id IS NOT NULL;
        PERFORM notify_meet_state(p_meeting_id, 'breakout_closed', NULL);
    END IF;
    RETURN v_out;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_breakout_join(
    p_user_id bigint, p_meeting_id bigint, p_breakout_id bigint DEFAULT NULL
) RETURNS jsonb AS $$
DECLARE
    v_meeting   RECORD;
    v_identity  text := 'u:' || p_user_id;
    v_part      RECORD;
    v_name      text;
    v_ttl       int;
    v_room      uuid;
    v_recording boolean;
BEGIN
    IF is_guest_account(p_user_id) THEN
        -- A breakout JWT can outlive this transaction, so share-lock the guest
        -- lifecycle row exactly like meeting_join before returning a grant.
        PERFORM guest_require_grantable(p_user_id);
        PERFORM guest_require_meet_ready(p_user_id);
        IF NOT check_user_app_entitlement(p_user_id, 'meet') THEN
            RAISE EXCEPTION 'not available to guest accounts'
                USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
        END IF;
    END IF;

    PERFORM public.meeting_activity_lock(p_meeting_id);
    SELECT id, room_name, state, scheduled_end INTO v_meeting
      FROM meetings WHERE id = p_meeting_id;
    IF NOT FOUND OR v_meeting.state = 'ended' THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;

    -- A historical participant row is not durable guest authority. Breakout
    -- re-mints (including p_breakout_id=NULL for the main room) must use the
    -- same live scope as meeting_join: current channel membership, ownership,
    -- or an admitted authenticated knock.
    IF is_guest_account(p_user_id)
       AND NOT meeting_guest_join_allowed(p_user_id, p_meeting_id) THEN
        RAISE EXCEPTION 'not available to guest accounts'
            USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
    END IF;

    SELECT role, banned_at, breakout_id INTO v_part
      FROM meeting_participants WHERE meeting_id = p_meeting_id AND identity = v_identity;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'participant % not found in meeting %', v_identity, p_meeting_id
            USING ERRCODE='BZ186', HINT='{"type":"forbidden"}';
    END IF;
    IF v_part.banned_at IS NOT NULL THEN
        RAISE EXCEPTION 'participant % is banned from meeting %', v_identity, p_meeting_id
            USING ERRCODE='BZ186', HINT='{"type":"forbidden","detail":"kicked; awaiting host re-admit"}';
    END IF;

    IF v_part.role IN ('host', 'cohost') THEN
        -- roams: any open breakout (validated) or NULL (main).
        IF p_breakout_id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM meeting_breakouts
             WHERE id = p_breakout_id AND meeting_id = p_meeting_id AND state = 'open'
        ) THEN PERFORM raise_breakout_invalid(); END IF;
    ELSE
        -- member: only their OWN assignment is joinable (anti-oracle, F13).
        IF p_breakout_id IS DISTINCT FROM v_part.breakout_id THEN
            PERFORM raise_breakout_invalid();
        END IF;
    END IF;

    IF p_breakout_id IS NOT NULL THEN
        SELECT room_name INTO v_room FROM meeting_breakouts
         WHERE id = p_breakout_id AND meeting_id = p_meeting_id AND state = 'open';
        IF NOT FOUND THEN PERFORM raise_breakout_invalid(); END IF;
        v_recording := false; -- DN4: breakouts are never recorded
    ELSE
        v_room := v_meeting.room_name;
        v_recording := meeting_recording_active(p_meeting_id);
    END IF;

    SELECT display_name INTO v_name FROM users WHERE id = p_user_id;
    v_ttl := LEAST(14400, extract(epoch from (
        COALESCE(v_meeting.scheduled_end, now() + interval '4 hours')
        + interval '1 hour' - now()))::int);
    IF v_ttl < 900 THEN
        v_ttl := 900;
    END IF;
    v_ttl := identity_media_mint_fence(
        p_user_id,v_room::text,v_identity,v_ttl
    );

    RETURN jsonb_build_object(
        'room', v_room,
        'identity', v_identity,
        'name', COALESCE(v_name, 'User'),
        'role', v_part.role,
        'canPublish', true,
        'canSubscribe', true,
        'canPublishData', true,
        'roomAdmin', v_part.role IN ('host', 'cohost'),
        'hidden', false,
        'external', is_guest_account(p_user_id),
        'ttlSeconds', v_ttl,
        'recordingActive', v_recording
    );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/meeting_control.sql

CREATE OR REPLACE FUNCTION meeting_lock(
    p_user_id bigint, p_meeting_id bigint, p_locked boolean
) RETURNS void AS $$
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);
    UPDATE meetings SET locked = p_locked WHERE id = p_meeting_id;
    PERFORM notify_meet_state(p_meeting_id, 'meeting_state', jsonb_build_object('locked', p_locked));
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_set_guest_allowed(
    p_user_id bigint, p_meeting_id bigint, p_guest_allowed boolean
) RETURNS void AS $$
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);
    UPDATE meetings
       SET settings = jsonb_set(settings, '{guestAllowed}', to_jsonb(COALESCE(p_guest_allowed, false)))
     WHERE id = p_meeting_id;
    PERFORM notify_meet_state(p_meeting_id, 'meeting_state',
                               jsonb_build_object('guestAllowed', p_guest_allowed));
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_captions_set(
    p_user_id bigint, p_meeting_id bigint, p_on boolean
) RETURNS jsonb AS $$
DECLARE
    v_room_name uuid;
    v_state     text;
    v_settings  jsonb;
    v_was_on    boolean;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);

    SELECT room_name, state, settings INTO v_room_name, v_state, v_settings
      FROM meetings WHERE id = p_meeting_id FOR UPDATE;
    IF v_state = 'ended' THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;

    v_was_on := COALESCE((v_settings ->> 'captionsOn')::boolean, false);
    IF v_was_on = COALESCE(p_on, false) THEN
        RETURN NULL;
    END IF;

    IF p_on THEN
        UPDATE meetings
           SET settings = jsonb_set(
                 jsonb_set(settings, '{captionsOn}', 'true'),
                 '{captionsSince}', to_jsonb(clock_timestamp()))
         WHERE id = p_meeting_id;
        PERFORM notify_meet_state(p_meeting_id, 'captions_state',
            jsonb_build_object('on', true, 'botIdentity', 'cc:' || p_meeting_id));
        RETURN jsonb_build_object(
            'room', v_room_name,
            'identity', 'cc:' || p_meeting_id,
            'name', 'Captions',
            'role', 'bot',
            'canPublish', false,
            'canSubscribe', true,
            'canPublishData', true,
            'roomAdmin', false,
            'hidden', false,
            'ttlSeconds', 14400,
            'recordingActive', false
        );
    ELSE
        UPDATE meetings
           SET settings = jsonb_set(settings, '{captionsOn}', 'false')
         WHERE id = p_meeting_id;
        PERFORM notify_meet_state(p_meeting_id, 'captions_state',
            jsonb_build_object('on', false, 'botIdentity', 'cc:' || p_meeting_id));
        RETURN NULL;
    END IF;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_set_role(
    p_user_id bigint, p_meeting_id bigint, p_identity text, p_role text
) RETURNS void AS $$
DECLARE
    v_role           text;
    v_state          text;
    v_target_user_id bigint;
BEGIN
    -- floor (host or cohost) via the shared authorize-preamble, then the
    -- STRICTER host-only requirement this action needs (role transfer is
    -- host-exclusive, unlike lock/guest-access/captions/kick above).
    v_role := meeting_require_authority(p_meeting_id, p_user_id);
    IF v_role <> 'host' THEN
        RAISE EXCEPTION 'host authority required to set participant role in meeting %', p_meeting_id
            USING ERRCODE='BZ186', HINT='{"type":"forbidden"}';
    END IF;
    SELECT state INTO v_state FROM meetings WHERE id = p_meeting_id;
    IF v_state = 'ended' THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;
    IF p_role NOT IN ('cohost', 'member') THEN
        RAISE EXCEPTION 'invalid role %', p_role
            USING ERRCODE='BZ188', HINT='{"type":"invalidArguments","detail":"role must be cohost or member"}';
    END IF;
    IF p_identity !~ '^u:[0-9]+$' THEN
        RAISE EXCEPTION 'guests cannot be promoted (identity %)', p_identity
            USING ERRCODE='BZ188', HINT='{"type":"invalidArguments","detail":"target must be a member identity"}';
    END IF;

    BEGIN
        v_target_user_id := substring(p_identity from 3)::bigint;
    EXCEPTION WHEN numeric_value_out_of_range THEN
        RAISE EXCEPTION 'invalid member identity %', p_identity
            USING ERRCODE='BZ188', HINT='{"type":"invalidArguments","detail":"target must be a member identity"}';
    END;
    -- Guest G3: every role mutation can clear banned_at, so every guest target
    -- must still be active and Meet-entitled. allow_meet_host is narrower: it
    -- gates promotion to cohost in somebody else's meeting, while member
    -- demotion/re-admit remains available without that profile permission.
    IF is_guest_account(v_target_user_id) THEN
        PERFORM guest_require_grantable(v_target_user_id);
        IF NOT check_user_app_entitlement(v_target_user_id, 'meet') THEN
            RAISE EXCEPTION 'not available to guest accounts'
                USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
        END IF;
        IF p_role = 'cohost'
           AND NOT guest_profile_flag(v_target_user_id, 'allow_meet_host') THEN
            RAISE EXCEPTION 'not available to guest accounts'
                USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
        END IF;
    END IF;

    -- Guest lifecycle locks precede meeting activity. Recheck both host
    -- authority and meeting state after a wait behind an end or demotion.
    PERFORM public.meeting_activity_lock(p_meeting_id);
    IF meeting_require_authority(p_meeting_id, p_user_id) <> 'host' THEN
        RAISE EXCEPTION 'host authority required to set participant role in meeting %', p_meeting_id
            USING ERRCODE='BZ186', HINT='{"type":"forbidden"}';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM meetings WHERE id = p_meeting_id AND state <> 'ended') THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;
    UPDATE meeting_participants
       SET role = p_role, banned_at = NULL
     WHERE meeting_id = p_meeting_id AND identity = p_identity;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'participant % not found in meeting %', p_identity, p_meeting_id
            USING ERRCODE='BZ188', HINT='{"type":"invalidArguments","detail":"participant not found"}';
    END IF;

    PERFORM notify_meet_state(p_meeting_id, 'participant_role',
                               jsonb_build_object('identity', p_identity, 'role', p_role));
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_kick(
    p_user_id bigint, p_meeting_id bigint, p_identity text
) RETURNS text AS $$
DECLARE
    v_target_breakout bigint; v_current_room text; v_parent uuid;
    v_removed_channel bigint; v_removed_user bigint; v_removed_role text;
    v_kicked_user bigint; v_bound_space bigint;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);

    SELECT room_name INTO v_parent FROM meetings WHERE id = p_meeting_id;

    -- resolve the target's CURRENT (pre-move) room BEFORE the UPDATE below
    -- clears breakout_id — the meeting_breakout_assign COALESCE shape (F1:
    -- Go must evict from where the target actually is, main or a child).
    SELECT breakout_id INTO v_target_breakout
      FROM meeting_participants WHERE meeting_id = p_meeting_id AND identity = p_identity;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'participant % not found in meeting %', p_identity, p_meeting_id
            USING ERRCODE='BZ188', HINT='{"type":"invalidArguments","detail":"participant not found"}';
    END IF;
    SELECT COALESCE(
        (SELECT b.room_name::text FROM meeting_breakouts b
          WHERE b.id = v_target_breakout AND b.state = 'open'),
        v_parent::text) INTO v_current_room;

    -- banned_at is stamped for EVERY identity kind, member and guest alike: it is
    -- the single marker a kick leaves behind, and meeting_participant_event's
    -- participant_joined guard reads it to refuse resurrecting a kicked
    -- participant from a replayed (unordered) LiveKit webhook. Scoping it to u:
    -- left the guest half of that hole open — a kicked guest's revocation lived
    -- only in join_requests.state, which the webhook ingest does not consult.
    -- Every other banned_at consumer (meeting_join, the meeting_set_role and
    -- meeting_admit re-admit clears, meeting_lobby's member arm) is u:-scoped, so
    -- stamping guests here is inert everywhere except closing that hole.
    -- breakout_id is ALSO cleared here (B3): a kick is a full eviction, not a
    -- move — the target must land back at "main" bookkeeping-wise even
    -- though they never rejoin without re-admit.
    UPDATE meeting_participants
       SET left_at = now(),
           banned_at = now(),
           breakout_id = NULL
     WHERE meeting_id = p_meeting_id AND identity = p_identity;

    IF p_identity LIKE 'g:%' THEN
        UPDATE meeting_join_requests
           SET state = 'denied', decided_by = p_user_id, decided_at = now()
         WHERE meeting_id = p_meeting_id
           AND id = substring(p_identity FROM 3)::bigint
           AND state <> 'denied';
    END IF;

    -- D13: a kicked participant must not keep posting into the meeting's
    -- bridged chat/polls/Q&A. meeting_join re-inserts membership on re-admit
    -- + rejoin (meeting_join.sql's ON CONFLICT upsert).
    --
    -- V131-gated (pipeline-review confirmation fix): ONLY for a channel
    -- meeting_create provisioned FOR the meeting (chat_channel_provisioned).
    -- A huddle bound to a PRE-EXISTING channel/DM (provisioned=false) never
    -- reaches this DELETE — per V131's invariant, every member of a
    -- provisioned=false channel is a member who pre-dates the meeting, so
    -- clearing their membership on kick would strip legitimate access they
    -- held before the meeting ever existed, permanently (the re-INSERT paths
    -- in meeting_join/meeting_admit are ALSO provisioned-gated, so nothing
    -- ever restores it). meeting_join's/meeting_admit's re-insert gate and
    -- this DELETE's gate must stay symmetric.
    IF p_identity LIKE 'u:%' THEN
        WITH removed AS (
            DELETE FROM chat_channel_members cm
             USING meetings m
             WHERE m.id = p_meeting_id AND m.chat_channel_id IS NOT NULL
               AND m.chat_channel_provisioned
               AND cm.channel_id = m.chat_channel_id
               AND cm.user_id = substring(p_identity FROM 3)::bigint
            RETURNING cm.channel_id, cm.user_id, cm.role
        )
        SELECT channel_id, user_id, role INTO v_removed_channel, v_removed_user, v_removed_role FROM removed;

        -- Audit-chain coverage (pipeline review fix): a kick removes chat
        -- membership straight from chat_channel_members (never routing
        -- through chat_member_remove), so it bypassed the A4a chain
        -- entirely. Mirror chat_member_remove's member.remove act shape —
        -- only when a row was actually removed (a kick on a channel the
        -- target was never a member of, or a huddle-bound channel they
        -- never joined per V131, writes nothing).
        IF v_removed_channel IS NOT NULL THEN
            PERFORM public.emit_scope_revoked(
                v_removed_user, 'channel', v_removed_channel, 'meeting_kicked', NULL
            );
        END IF;
        IF v_removed_channel IS NOT NULL
           AND COALESCE((SELECT enabled FROM feature_toggles
                         WHERE key = 'feature.chat_compliance'), FALSE) THEN
            PERFORM chat_access_audit(p_user_id, v_removed_channel, 'member.remove',
              'member', v_removed_user, NULL,
              jsonb_build_object('userId', v_removed_user, 'role', v_removed_role), NULL, NULL);
        END IF;
        v_kicked_user := substring(p_identity FROM 3)::bigint;
        FOR v_bound_space IN
            SELECT s.id
              FROM public.drive_spaces s
             WHERE s.meeting_id = p_meeting_id
                OR (v_removed_channel IS NOT NULL AND s.chat_channel_id = v_removed_channel)
        LOOP
            IF NOT public.drive_user_has_space_access(v_kicked_user, v_bound_space) THEN
                PERFORM public.emit_scope_revoked(
                    v_kicked_user, 'space', v_bound_space, 'meeting_kicked', NULL
                );
            END IF;
        END LOOP;
    END IF;

    PERFORM notify_meet_state(p_meeting_id, 'participant_kicked', jsonb_build_object('identity', p_identity));
    RETURN v_current_room;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION public.meeting_end_transition(
    p_meeting_id bigint, p_user_id bigint, p_event_at timestamptz
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
    v_room_name  uuid;
    v_rec_flip   RECORD;
    v_at         timestamptz := now();
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    IF current_user = 'setjoin_app' AND p_user_id IS DISTINCT FROM
       NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
        RAISE EXCEPTION 'host authority required to end meeting %', p_meeting_id
            USING ERRCODE='BZ186', HINT='{"type":"forbidden"}';
    END IF;
    IF current_user = 'setjoin_worker' AND p_user_id IS NULL AND p_event_at IS NOT NULL THEN
        v_at := p_event_at;
    ELSIF meeting_require_authority(p_meeting_id, p_user_id) <> 'host' THEN
        RAISE EXCEPTION 'host authority required to end meeting %', p_meeting_id
            USING ERRCODE='BZ186', HINT='{"type":"forbidden"}';
    END IF;

    UPDATE meetings SET state = 'ended', ended_at = v_at
     WHERE id = p_meeting_id AND state <> 'ended'
    RETURNING room_name INTO v_room_name;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;

    -- B2 law 1: any in-flight recording flips in the SAME txn — but ONLY a
    -- row with an egress binding may enter 'stopping' (every convergence leg
    -- keys on egress_id; an unbound row parked in 'stopping' is a permanent
    -- wedge — eng E-F2 / plan delta 11). An unbound 'requested' row (Go never
    -- got as far as StartRoomComposite) goes straight to 'failed', with the
    -- banner-off push. The end route then calls StopEgress per bound egress
    -- BEFORE DeleteRoom, and the worker's stop leg sweeps any residue.
    FOR v_rec_flip IN
        WITH flipped AS (
            UPDATE meeting_recordings
               SET state = CASE WHEN state = 'active' OR egress_id IS NOT NULL
                                THEN 'stopping' ELSE 'failed' END,
                   stopped_at = CASE WHEN state = 'requested' AND egress_id IS NULL
                                     THEN v_at ELSE stopped_at END,
                   error = CASE WHEN state = 'requested' AND egress_id IS NULL
                                THEN 'meeting ended before egress bind' ELSE error END
             WHERE meeting_id = p_meeting_id AND state IN ('requested', 'active')
             RETURNING id, state
        )
        SELECT id FROM flipped WHERE state = 'failed'
    LOOP
        PERFORM notify_meet_state(p_meeting_id, 'recording_state',
            jsonb_build_object('recordingId', v_rec_flip.id, 'state', 'failed'));
    END LOOP;

    -- B3: close any open breakouts in the SAME txn (law 1: end drops
    -- everyone — Go's end handler DeleteRooms every child after this commits;
    -- the worker's child-GC arm is the belt).
    UPDATE meeting_breakouts SET state = 'closed', closed_at = v_at
     WHERE meeting_id = p_meeting_id AND state = 'open';
    IF FOUND THEN
        UPDATE meeting_participants SET breakout_id = NULL
         WHERE meeting_id = p_meeting_id AND breakout_id IS NOT NULL;
        PERFORM notify_meet_state(p_meeting_id, 'breakout_closed', NULL);
    END IF;

    -- M2 (V265): a live presentation session cannot outlive its meeting —
    -- the same law-1 same-txn flip the recording arm above makes. CANCELLED
    -- (not ENDED): the actor is the meeting ending, never a presenter hand
    -- back, and PREPARING/READY are the cancel arm of the M0 state machine.
    -- The push rides BEFORE the left_at mass-stamp below (notify_meet_state
    -- fans out to left_at IS NULL rows — the third end-path ordering bug
    -- class this file already documents twice).
    UPDATE meeting_presentations
       SET status = 'CANCELLED', ended_at = v_at, updated_at = v_at
     WHERE meeting_id = p_meeting_id
       AND status IN ('PREPARING','READY','ACTIVE','DEGRADED');
    IF FOUND THEN
        PERFORM notify_meet_state(p_meeting_id, 'presentation_state',
            jsonb_build_object('status', 'CANCELLED'));
    END IF;

    -- M4 (V266): an in-flight semantic recording cannot outlive its meeting
    -- either — the same law-1 same-txn flip, the recording arm's shape. The
    -- segments it never closed stay whatever they truthfully are; the worker
    -- plane marks them interrupted against the now-terminal recording. The
    -- push rides before the left_at mass-stamp (the ordering rule above).
    FOR v_rec_flip IN
        UPDATE meeting_semantic_recordings
           SET rec_state = 'stopped', stopped_at = v_at, updated_at = v_at
         WHERE meeting_id = p_meeting_id AND rec_state = 'active'
         RETURNING id
    LOOP
        PERFORM notify_meet_state(p_meeting_id, 'recording_state',
            jsonb_build_object('recordingId', v_rec_flip.id, 'state', 'stopped',
                               'mode', 'semantic'));
    END LOOP;

    -- M5 (V268): a live local-capture lease cannot outlive its meeting —
    -- the same law-1 same-txn flip, the revocation/meeting-end stop the
    -- plan names. The recording stop rode the M4 arm above (same txn); the
    -- lease flip records WHY it stopped so the capturing device's next
    -- heartbeat meets the stop fact, never a refreshed deadline.
    UPDATE meeting_local_capture_leases
       SET lease_state = 'stopped', stop_reason = 'meeting_ended',
           stopped_at = v_at, updated_at = v_at
     WHERE meeting_id = p_meeting_id AND lease_state = 'live';

    -- Emit BEFORE stamping left_at below: notify_meet_state's fan-out
    -- filters WHERE left_at IS NULL, so firing after the mass-stamp reaches
    -- zero recipients by construction (the identical ordering bug fixed in
    -- meeting_participant_event's room_finished arm) — the terminal push
    -- must go out while the recipient set is still live.
    PERFORM notify_meet_state(p_meeting_id, 'meeting_state', jsonb_build_object('state', 'ended'));

    -- Expire pending knocks BEFORE the left_at mass-stamp below: the V134
    -- meeting_join_requests UPDATE policy authorizes via meeting_member_role,
    -- which filters left_at IS NULL — after the stamp the ending host's own
    -- row no longer counts, the policy USING goes false, and this UPDATE
    -- silently hits 0 rows under the constrained setjoin_app role (a pending
    -- knock then outlives the meeting, polling forever). The third instance
    -- of this end-path ordering bug class (notify fan-out, room_finished) —
    -- found live by the 2026-07-16 fresh-VM gate's guest leg.
    UPDATE meeting_join_requests SET state = 'expired'
     WHERE meeting_id = p_meeting_id AND state = 'pending';
    UPDATE meeting_participants SET left_at = v_at
     WHERE meeting_id = p_meeting_id AND left_at IS NULL;

    RETURN v_room_name::text;
END;
$$;

CREATE OR REPLACE FUNCTION meeting_end(
    p_user_id bigint, p_meeting_id bigint
) RETURNS text AS $$
BEGIN
    RETURN public.meeting_end_transition(p_meeting_id, p_user_id, NULL);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/meeting_join.sql

CREATE OR REPLACE FUNCTION meeting_join(
    p_user_id bigint, p_meeting_id bigint
) RETURNS jsonb AS $$
DECLARE
    v_meeting  RECORD;
    v_identity text := 'u:' || p_user_id;
    v_role     text;
    v_name     text;
    v_ttl      int;
    v_redirect_room uuid;
    v_external boolean := is_guest_account(p_user_id);
    v_peek_channel bigint;
    v_channel_change_seq bigint;
    v_guest_can_post boolean;
    v_guest_history_from_join boolean;
BEGIN
    -- Guest G3: members keep the gate-ratified org-open posture; authenticated
    -- guest accounts must be active, entitled, and scoped by current channel
    -- membership, ownership, or a host-admitted authenticated knock.
    IF v_external THEN
        -- Guest transfer takes the custodian key before the guest row.
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || p_user_id::text));
        -- Token mint must serialize with guest_set_status. After this reducer
        -- commits Go may still be signing the JWT while disable runs; the
        -- retained participant row lets G5 snapshot every possible room and
        -- retry eviction through the token horizon.
        PERFORM guest_require_grantable(p_user_id);
        PERFORM guest_require_meet_ready(p_user_id);
        IF NOT check_user_app_entitlement(p_user_id, 'meet') THEN
            RAISE EXCEPTION 'not available to guest accounts'
                USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
        END IF;
    END IF;

    -- Match the custodian/channel order in meeting_admit. Only the
    -- provisioned channel key is needed before the activity lock.
    SELECT chat_channel_id INTO v_peek_channel FROM meetings
     WHERE id = p_meeting_id AND chat_channel_provisioned;
    IF v_peek_channel IS NOT NULL THEN
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || p_user_id::text));
        PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_peek_channel::text));
    END IF;
    PERFORM public.meeting_activity_lock(p_meeting_id);
    SELECT id, room_name, state, locked, scheduled_end, chat_channel_id, owner_user_id,
           chat_channel_provisioned
      INTO v_meeting
      FROM meetings WHERE id = p_meeting_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'meeting % not found', p_meeting_id
            USING ERRCODE='BZ185', HINT='{"type":"notFound"}';
    END IF;
    IF v_meeting.state = 'ended' THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;

    IF v_external AND NOT meeting_guest_join_allowed(p_user_id, p_meeting_id) THEN
        RAISE EXCEPTION 'not available to guest accounts'
            USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
    END IF;

    -- Ban check BEFORE the lock check (gate-ratified): a banned member must
    -- not even knock-bypass a locked meeting via a stale existing row.
    IF EXISTS (
      SELECT 1 FROM meeting_participants
       WHERE meeting_id = p_meeting_id AND identity = v_identity AND banned_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'participant % is banned from meeting %', v_identity, p_meeting_id
            USING ERRCODE='BZ186', HINT='{"type":"forbidden","detail":"kicked; awaiting host re-admit"}';
    END IF;

    IF v_meeting.locked AND NOT EXISTS (
      SELECT 1 FROM meeting_participants WHERE meeting_id = p_meeting_id AND identity = v_identity
    ) THEN
        RAISE EXCEPTION 'meeting % is locked', p_meeting_id
            USING ERRCODE='BZ187', HINT='{"type":"forbidden","detail":"meeting is locked; knock instead"}';
    END IF;

    IF v_peek_channel IS DISTINCT FROM
       (CASE WHEN v_meeting.chat_channel_provisioned THEN v_meeting.chat_channel_id END) THEN
        RAISE EXCEPTION 'meeting channel changed during join' USING ERRCODE='40001';
    END IF;

    -- Org-open upsert: role assigned once on first join (owner -> host, else
    -- member); a rejoin only clears left_at, never touching an established
    -- role (a demoted/promoted member's role survives a leave/rejoin cycle).
    -- joined_at is deliberately left untouched here — it is webhook-fed
    -- attendance (meeting_participant_event), not a reducer-stamped field.
    INSERT INTO meeting_participants (meeting_id, user_id, identity, role)
      VALUES (p_meeting_id, p_user_id, v_identity,
              CASE WHEN v_meeting.owner_user_id = p_user_id THEN 'host' ELSE 'member' END)
      ON CONFLICT (meeting_id, identity) DO UPDATE SET left_at = NULL
      RETURNING role INTO v_role;

    -- Huddle Slack semantics (V131, pipeline review fix): only auto-add to a
    -- MEETING-PROVISIONED channel. A huddle bound to a pre-existing channel/
    -- DM leaves a non-member joiner OUT of the channel — they get the
    -- meeting, never the channel's history (an already-member joiner is
    -- untouched either way, ON CONFLICT DO NOTHING). Audit-chain coverage:
    -- an actual insert on the provisioned path is a member.join act, the
    -- exact shape chat_channel_join's self-join act uses.
    IF v_meeting.chat_channel_id IS NOT NULL AND v_meeting.chat_channel_provisioned THEN
        SELECT change_seq INTO v_channel_change_seq
          FROM chat_channels WHERE id = v_meeting.chat_channel_id FOR NO KEY UPDATE;
        IF v_external THEN
            -- A guest rejoining through an admitted knock may have had the
            -- provisioned membership removed. Re-grant it with the SAME live
            -- policy snapshot/history boundary as every other guest add;
            -- NULL defaults would both disable chat and expose old history.
            PERFORM guest_require_grantable(p_user_id);
            SELECT s.can_post, s.history_from_join
              INTO v_guest_can_post, v_guest_history_from_join
              FROM guest_chat_policy_snapshot(p_user_id) s;
        END IF;
        INSERT INTO chat_channel_members
            (channel_id, user_id, can_post, history_floor_seq)
          VALUES (
            v_meeting.chat_channel_id, p_user_id,
            CASE WHEN v_external THEN v_guest_can_post ELSE NULL END,
            CASE WHEN v_external AND v_guest_history_from_join
                 THEN v_channel_change_seq ELSE NULL END
          )
          ON CONFLICT DO NOTHING;
        IF FOUND AND COALESCE((SELECT enabled FROM feature_toggles
                                WHERE key = 'feature.chat_compliance'), FALSE) THEN
            PERFORM chat_access_audit(p_user_id, v_meeting.chat_channel_id, 'member.join',
              'member', p_user_id, NULL, jsonb_build_object('userId', p_user_id, 'role', 'member'), NULL, NULL);
        END IF;
    END IF;

    SELECT display_name INTO v_name FROM users WHERE id = p_user_id;

    v_ttl := LEAST(14400, extract(epoch from (
        COALESCE(v_meeting.scheduled_end, now() + interval '4 hours')
        + interval '1 hour' - now()))::int);
    IF v_ttl < 900 THEN
        v_ttl := 900;
    END IF;

    -- D10 (B3): assigned to an OPEN breakout ⇒ the grant names the CHILD
    -- room — a member cannot mint a main-room token around an assignment.
    -- Return-to-main is the host's act (assign NULL) or close-all, never a
    -- rejoin side effect. Envelope shape otherwise unchanged.
    SELECT b.room_name INTO v_redirect_room
      FROM meeting_participants p JOIN meeting_breakouts b ON b.id = p.breakout_id
     WHERE p.meeting_id = p_meeting_id AND p.identity = v_identity AND b.state = 'open';
    v_ttl := identity_media_mint_fence(
        p_user_id,
        COALESCE(v_redirect_room,v_meeting.room_name)::text,
        v_identity,
        v_ttl
    );

    RETURN jsonb_build_object(
        'room', COALESCE(v_redirect_room, v_meeting.room_name),
        'identity', v_identity,
        'name', COALESCE(v_name, 'User'),
        'role', v_role,
        'canPublish', true,
        'canSubscribe', true,
        'canPublishData', true,
        'roomAdmin', v_role IN ('host', 'cohost'),
        'hidden', false,
        -- Guest G3: Go translates this reducer-authored fact into a signed
        -- LiveKit participant attribute; identity prefixes are not authority.
        'external', v_external,
        'ttlSeconds', v_ttl,
        -- D5 "rides EVERY admission envelope" — member join included (E-F3):
        -- Task 10's RecordingBanner seeds off this key, never local state.
        -- A breakout is never recorded (DN4): redirected into a child room,
        -- the flag is hard false regardless of the parent's live recording.
        'recordingActive', CASE WHEN v_redirect_room IS NOT NULL THEN false
                                 ELSE meeting_recording_active(p_meeting_id) END
    );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/meeting_lobby.sql

CREATE OR REPLACE FUNCTION meeting_join_request_create(
    p_slug text, p_display_name text, p_user_id bigint DEFAULT NULL
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_meeting       RECORD;
    v_meeting_id    bigint;
    v_name          text;
    v_request_id    bigint;
    v_secret        text;
    v_pending_count int;
BEGIN
    IF p_user_id IS NOT NULL AND NOT public.rls_caller_is_privileged()
       AND NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_user_id THEN
        RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
    -- Guest G3: authenticated guest accounts use this same secret-bound knock
    -- rail, but must pass the lifecycle + Meet entitlement belts before a
    -- request exists. Anonymous model-3 callers remain p_user_id IS NULL and
    -- continue through the guestAllowed/meet.guest_access anti-oracle below.
    IF p_user_id IS NOT NULL AND is_guest_account(p_user_id) THEN
        PERFORM guest_require_grantable(p_user_id);
        IF NOT check_user_app_entitlement(p_user_id, 'meet') THEN
            RAISE EXCEPTION 'not available to guest accounts'
                USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
        END IF;
    END IF;

    SELECT id INTO v_meeting_id FROM meetings WHERE slug = p_slug;
    PERFORM public.meeting_activity_lock(v_meeting_id);
    SELECT id, state, settings INTO v_meeting
      FROM meetings WHERE id = v_meeting_id AND slug = p_slug;

    IF NOT FOUND OR v_meeting.state = 'ended' THEN
        RAISE EXCEPTION 'meeting not found'
            USING ERRCODE='BZ185', HINT='{"type":"notFound"}';
    END IF;

    -- guest-only anti-oracle arm (Task 5 scoping note): unscoped, this would
    -- also 404 a legitimate member knock with guest_access OFF.
    IF p_user_id IS NULL THEN
        IF COALESCE((v_meeting.settings ->> 'guestAllowed')::boolean, false) IS NOT TRUE
           OR NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'meet.guest_access'), false)
        THEN
            RAISE EXCEPTION 'meeting not found'
                USING ERRCODE='BZ185', HINT='{"type":"notFound"}';
        END IF;
    END IF;

    v_name := btrim(COALESCE(p_display_name, ''));
    IF length(v_name) < 1 OR length(v_name) > 80 THEN
        RAISE EXCEPTION 'display name must be 1-80 characters'
            USING ERRCODE='BZ188', HINT='{"type":"invalidArguments","detail":"display name must be 1-80 characters"}';
    END IF;

    SELECT count(*) INTO v_pending_count
      FROM meeting_join_requests
     WHERE meeting_id = v_meeting.id AND state = 'pending'
       AND expires_at > now()
       AND (user_id IS NULL) = (p_user_id IS NULL);
    IF v_pending_count >= 100 THEN
        RAISE EXCEPTION 'too many pending join requests for meeting %', v_meeting.id
            USING ERRCODE='BZ188', HINT='{"type":"invalidArguments","detail":"join-request flood cap reached"}';
    END IF;

    INSERT INTO meeting_join_requests (meeting_id, display_name, user_id)
      VALUES (v_meeting.id, v_name, p_user_id)
      RETURNING id, secret INTO v_request_id, v_secret;

    PERFORM notify_meet_state(v_meeting.id, 'join_request_created', NULL, ARRAY['host', 'cohost']);

    RETURN jsonb_build_object('requestId', v_request_id, 'secret', v_secret);
END;
$$;

CREATE OR REPLACE FUNCTION meeting_join_request_poll(
    p_slug text, p_request_id bigint, p_secret text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_req       RECORD;
    v_meeting   RECORD;
    v_name      text;
    v_role      text;
    v_banned_at timestamptz;
    v_ttl       int;
    v_guest_id  bigint;
    v_meeting_id bigint;
BEGIN
    -- Discover the guest and meeting keys under the same secret check as
    -- the final read. Guest disable locks the guest before all its meetings.
    SELECT r.user_id, r.meeting_id INTO v_guest_id, v_meeting_id
      FROM meeting_join_requests r
      JOIN meetings m ON m.id = r.meeting_id AND m.slug = p_slug
     WHERE r.id = p_request_id AND r.secret = p_secret;
    IF v_guest_id IS NOT NULL AND is_guest_account(v_guest_id) THEN
        PERFORM guest_require_grantable(v_guest_id);
    END IF;
    PERFORM public.meeting_activity_lock(v_meeting_id);
    SELECT r.id, r.meeting_id, r.display_name, r.user_id, r.state, r.expires_at
      INTO v_req
      FROM meeting_join_requests r
      JOIN meetings m ON m.id = r.meeting_id AND m.slug = p_slug
     WHERE r.id = p_request_id AND r.secret = p_secret
       AND r.meeting_id = v_meeting_id AND r.user_id IS NOT DISTINCT FROM v_guest_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'join request not found'
            USING ERRCODE='BZ185', HINT='{"type":"notFound"}';
    END IF;

    -- lazy clock-expiry: a poll landing after expires_at settles the row
    -- instead of waiting on the worker sweep.
    IF v_req.state = 'pending' AND v_req.expires_at < clock_timestamp() THEN
        UPDATE meeting_join_requests SET state = 'expired'
         WHERE id = v_req.id AND meeting_id = v_meeting_id AND state = 'pending';
        v_req.state := 'expired';
    END IF;

    -- the guest re-mint kill (Task 5): an admitted guest must not keep
    -- re-minting a token after the org flips meet.guest_access OFF — keeps
    -- the V125 toggle description ("the public surface 404s everywhere")
    -- literally true. Member-knock rows (user_id NOT NULL) are unaffected.
    IF v_req.user_id IS NULL
       AND NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'meet.guest_access'), false)
    THEN
        RAISE EXCEPTION 'meeting not found'
            USING ERRCODE='BZ185', HINT='{"type":"notFound"}';
    END IF;

    -- An authenticated guest knock completes on this public, secret-bound
    -- poll route, outside the JWT/RequireApp middleware. Re-apply both belts
    -- before every grant re-mint so disable/profile entitlement changes cannot
    -- be bypassed with a previously-issued poll secret.
    IF v_req.user_id IS NOT NULL AND is_guest_account(v_req.user_id) THEN
        IF NOT check_user_app_entitlement(v_req.user_id, 'meet') THEN
            RAISE EXCEPTION 'not available to guest accounts'
                USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
        END IF;
    END IF;

    -- D5: the pending return carries recordingActive (the poll→admit
    -- flicker-window belt — with the D4 arms a guest can never be admitted
    -- WHILE recording, but the guest UI treats this as a belt, not the
    -- primary guarantee). denied/expired carry no flag: D-7 — no consent
    -- decision remains on a dead request.
    IF v_req.state = 'pending' THEN
        RETURN jsonb_build_object('state', v_req.state,
                                   'recordingActive', meeting_recording_active(v_req.meeting_id));
    ELSIF v_req.state IN ('denied', 'expired') THEN
        RETURN jsonb_build_object('state', v_req.state);
    END IF;

    -- admitted: compose the grant by row kind. A poll must never hand a
    -- knocking member a guest identity, nor vice versa.
    SELECT room_name, scheduled_end, state, settings INTO v_meeting FROM meetings WHERE id = v_req.meeting_id;

    -- the DES-011 authority check (Task 5 blocker fix): an admitted row
    -- outlives meeting_end (meeting_control.sql only expires 'pending' rows
    -- at end), so without this the poll would keep re-minting a live grant
    -- for a room that no longer exists — the exact re-mint window the kick
    -- path (above) deliberately slams shut. Synthesize 'expired' on the wire
    -- without touching the persisted row: 'admitted' stays the true historical
    -- decision record: the host really did admit this request.
    IF v_meeting.state NOT IN ('scheduled', 'live') THEN
        RETURN jsonb_build_object('state', 'expired');
    END IF;

    v_ttl := LEAST(14400, extract(epoch from (
        COALESCE(v_meeting.scheduled_end, now() + interval '4 hours')
        + interval '1 hour' - now()))::int);
    IF v_ttl < 900 THEN
        v_ttl := 900;
    END IF;

    -- The durable admitted re-mint window (occ_bcdf321's reducer half): the
    -- mint capability is fenced per join request at 15 minutes past the FIRST
    -- admitted mint (meeting_lobby_mint_fence, V270 — the reducer owns the
    -- truth, lobby.go's per-process admittedMintFence is the second layer).
    -- The fence consults sit immediately before each RETURN that would mint —
    -- after every shape-deciding arm above (toggle-off BZ185, meeting-ended
    -- expired, banned denied, the identity_media_mint_fence admission gate on
    -- the member arm), so the wire-shape priority is exactly what the Go
    -- fence produced when it was the only time bound. A past-window mint
    -- raises BZ329; the handler maps it to the SAME wire shape the
    -- meeting-ended arm just above synthesizes — {"state":"expired"}, bare,
    -- no riders, the persisted row untouched — so a fenced poll is
    -- indistinguishable from that arm on the wire, and a WITHIN-window poll
    -- is byte-identical to the pre-fence behavior. (The member arm's fence
    -- runs after identity_media_mint_fence so a mint that the identity
    -- transition gate refuses never burns window; conversely a BZ329 refusal
    -- here rolls the whole nested block back — the identity admission lease
    -- that arm just refreshed dies with it, truthful for a poll that minted
    -- nothing.)
    BEGIN
        IF v_req.user_id IS NULL THEN
            PERFORM meeting_lobby_mint_fence(v_req.id);
            RETURN jsonb_build_object('state', 'admitted', 'recordingActive',
                meeting_recording_active(v_req.meeting_id),
                -- B3 Task 13, DN3: the captions indicator is visible to guests
                -- too — the recordingActive shape, same envelope, same rider.
                'captionsOn', COALESCE((v_meeting.settings ->> 'captionsOn')::boolean, false),
                -- B3 Task 18 retro fix (design finding #4, the guest-captions
                -- ceiling): the bot's OWN attested identity, unconditional on
                -- captionsOn — wave B's guest page needs it to pre-attest cc
                -- frames whether or not captions happen to be on at admit time.
                'ccIdentity', 'cc:' || v_req.meeting_id,
                'grant', jsonb_build_object(
                'room', v_meeting.room_name,
                'identity', 'g:' || v_req.id,
                'name', v_req.display_name,
                'role', 'guest',
                'canPublish', true, 'canSubscribe', true, 'canPublishData', true,
                'roomAdmin', false, 'hidden', false, 'external', false,
                'ttlSeconds', v_ttl
            ));
        ELSE
            IF is_guest_account(v_req.user_id) THEN
                PERFORM guest_require_meet_ready(v_req.user_id);
            END IF;
            SELECT role, banned_at INTO v_role, v_banned_at FROM meeting_participants
              WHERE meeting_id = v_req.meeting_id AND identity = 'u:' || v_req.user_id;

            -- the banned-member re-mint kill (Task 5 blocker fix, live-reproduced
            -- 2026-07-12): meeting_kick stamps banned_at on the participant row
            -- but — unlike the g:-identity arm, where the join_request IS the
            -- guest's only identity record — a member-knock's join_request row
            -- and the participant row it created are two records of the SAME
            -- ban decision. banned_at on meeting_participants is the single
            -- source of truth every other authority check already reads
            -- (meeting_join.sql:40, meeting_set_role's re-admit clear); teaching
            -- meeting_kick to ALSO flip this join_request to 'denied' would just
            -- create a second copy of the same fact to keep in sync. Read the
            -- one source instead: a banned identity's knock reports 'denied' on
            -- the wire (mirroring the guest kick shape) without rewriting the
            -- persisted 'admitted' history, exactly like the meeting_end arm
            -- above. Cleared the moment a host re-admits (meeting_set_role),
            -- same as meeting_join.
            IF v_banned_at IS NOT NULL THEN
                RETURN jsonb_build_object('state', 'denied');
            END IF;

            SELECT display_name INTO v_name FROM users WHERE id = v_req.user_id;
            v_ttl := identity_media_mint_fence(
                v_req.user_id,v_meeting.room_name::text,
                'u:'||v_req.user_id::text,v_ttl
            );
            PERFORM meeting_lobby_mint_fence(v_req.id);
            RETURN jsonb_build_object('state', 'admitted', 'recordingActive',
                meeting_recording_active(v_req.meeting_id),
                -- B3 Task 13, DN3: the same captions rider, both admitted arms.
                'captionsOn', COALESCE((v_meeting.settings ->> 'captionsOn')::boolean, false),
                -- B3 Task 18 retro fix (design finding #4): the same ccIdentity
                -- rider, both admitted arms.
                'ccIdentity', 'cc:' || v_req.meeting_id,
                'grant', jsonb_build_object(
                'room', v_meeting.room_name,
                'identity', 'u:' || v_req.user_id,
                'name', COALESCE(v_name, 'User'),
                'role', COALESCE(v_role, 'member'),
                'canPublish', true, 'canSubscribe', true, 'canPublishData', true,
                'roomAdmin', false, 'hidden', false,
                'external', is_guest_account(v_req.user_id), 'ttlSeconds', v_ttl
            ));
        END IF;
    EXCEPTION
        WHEN SQLSTATE 'BZ329' THEN
            -- the fence's past-window shape IS the meeting-ended shape above
            -- (bare expired, no riders); the persisted 'admitted' row stays
            -- the true historical decision, exactly like that arm.
            RETURN jsonb_build_object('state', 'expired');
    END;
END;
$$;

CREATE OR REPLACE FUNCTION meeting_admit(
    p_user_id bigint, p_request_id bigint
) RETURNS jsonb AS $$
DECLARE
    v_req                     RECORD;
    v_identity                text;
    v_channel_id              bigint;
    v_peek_channel            bigint;
    v_channel_change_seq      bigint;
    v_guest_can_post          boolean;
    v_guest_history_from_join boolean;
    v_is_guest_account        boolean := false;
    v_meeting_id              bigint;
    v_user_id                 bigint;
BEGIN
    SELECT id, meeting_id, display_name, user_id, state, expires_at
      INTO v_req FROM meeting_join_requests WHERE id = p_request_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'join request % is not decidable', p_request_id
            USING ERRCODE='BZ189', HINT='{"type":"unprocessable","detail":"join request not decidable"}';
    END IF;

    PERFORM meeting_require_authority(v_req.meeting_id, p_user_id);

    IF v_req.state <> 'pending' OR v_req.expires_at < clock_timestamp() THEN
        RAISE EXCEPTION 'join request % is not decidable', p_request_id
            USING ERRCODE='BZ189', HINT='{"type":"unprocessable","detail":"join request not decidable"}';
    END IF;

    -- Resolve and lock the provisioned channel before taking a guest-satellite
    -- lock, matching chat_member_add's channel -> guest lock order. The lock
    -- also makes history_floor_seq an atomic boundary against a concurrent
    -- change_seq bump. A huddle bound to a pre-existing channel deliberately
    -- finds no row here and never auto-grants its chat history.
    IF v_req.user_id IS NOT NULL THEN
        SELECT m.chat_channel_id INTO v_peek_channel FROM meetings m
         WHERE m.id = v_req.meeting_id AND m.chat_channel_provisioned;
        IF v_peek_channel IS NOT NULL THEN
            PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || v_req.user_id::text));
            PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_peek_channel::text));
        END IF;
        SELECT c.id, c.change_seq
          INTO v_channel_id, v_channel_change_seq
          FROM meetings m
          JOIN chat_channels c ON c.id = m.chat_channel_id
         WHERE m.id = v_req.meeting_id AND m.chat_channel_provisioned
           AND c.id = v_peek_channel
         FOR NO KEY UPDATE OF c;
        IF v_channel_id IS DISTINCT FROM v_peek_channel THEN
            RAISE EXCEPTION 'meeting channel changed during admission' USING ERRCODE='40001';
        END IF;

        v_is_guest_account := is_guest_account(v_req.user_id);
        IF v_is_guest_account THEN
            PERFORM guest_require_grantable(v_req.user_id);
            IF NOT check_user_app_entitlement(v_req.user_id, 'meet') THEN
                RAISE EXCEPTION 'not available to guest accounts'
                    USING ERRCODE='BZ215', HINT='{"type":"forbidden","detail":"not available to guest accounts"}';
            END IF;
            SELECT s.can_post, s.history_from_join
              INTO v_guest_can_post, v_guest_history_from_join
              FROM guest_chat_policy_snapshot(v_req.user_id) s;
        END IF;
    END IF;

    -- The initial request only supplied lock keys. Re-read the meeting,
    -- authority and pending request before creating either kind of admission.
    v_meeting_id := v_req.meeting_id;
    v_user_id := v_req.user_id;
    PERFORM public.meeting_activity_lock(v_meeting_id);
    PERFORM meeting_require_authority(v_meeting_id, p_user_id);
    PERFORM 1 FROM meetings m
     WHERE m.id = v_meeting_id AND m.state <> 'ended'
       AND (v_user_id IS NULL OR v_channel_id IS NOT DISTINCT FROM
            (CASE WHEN m.chat_channel_provisioned THEN m.chat_channel_id END))
       FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'join request % is not decidable', p_request_id
            USING ERRCODE='BZ189', HINT='{"type":"unprocessable","detail":"join request not decidable"}';
    END IF;
    SELECT id, meeting_id, display_name, user_id INTO v_req
      FROM meeting_join_requests
     WHERE id = p_request_id AND meeting_id = v_meeting_id
       AND user_id IS NOT DISTINCT FROM v_user_id
       AND state = 'pending' AND expires_at >= clock_timestamp() FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'join request % is not decidable', p_request_id
            USING ERRCODE='BZ189', HINT='{"type":"unprocessable","detail":"join request not decidable"}';
    END IF;
    -- B2 §8.2 arm 2 (D4) uses the same meeting row lock as recording start.
    IF v_req.user_id IS NULL AND meeting_recording_active(v_meeting_id) THEN
        RAISE EXCEPTION 'meeting % is being recorded; stop the recording to admit guests', v_meeting_id
            USING ERRCODE='BZ199',
                  HINT='{"type":"forbidden","detail":"stop the recording to admit guests"}';
    END IF;

    v_identity := CASE WHEN v_req.user_id IS NULL THEN 'g:' || v_req.id
                       ELSE 'u:' || v_req.user_id END;

    INSERT INTO meeting_participants (meeting_id, user_id, guest_display_name, identity, role)
      VALUES (v_req.meeting_id, v_req.user_id,
              CASE WHEN v_req.user_id IS NULL THEN v_req.display_name ELSE NULL END,
              v_identity,
              CASE WHEN v_req.user_id IS NULL THEN 'guest' ELSE 'member' END)
      ON CONFLICT (meeting_id, identity) DO UPDATE SET left_at = NULL, banned_at = NULL;

    -- Huddle Slack semantics (V131, pipeline review fix): mirrors
    -- meeting_join.sql's gate — a member-knock admit only auto-adds the
    -- caller to a MEETING-PROVISIONED channel, never a huddle bound to a
    -- pre-existing channel/DM. Audit-chain coverage (pipeline review fix,
    -- F2 completion): an actual insert on the provisioned path is a
    -- member.join act, meeting_join.sql's exact shape — the admitter
    -- (p_user_id) is the actor, the admitted knocker (v_req.user_id) is the
    -- target, the chat_org_default_set genre for an actor-acts-for-another
    -- membership grant.
    IF v_req.user_id IS NOT NULL AND v_channel_id IS NOT NULL THEN
        INSERT INTO chat_channel_members
            (channel_id, user_id, can_post, history_floor_seq)
          VALUES (
            v_channel_id, v_req.user_id,
            CASE WHEN v_is_guest_account THEN v_guest_can_post ELSE NULL END,
            CASE WHEN v_is_guest_account AND v_guest_history_from_join
                 THEN v_channel_change_seq ELSE NULL END
          )
          ON CONFLICT DO NOTHING;

        IF FOUND AND COALESCE((SELECT enabled FROM feature_toggles
                                WHERE key = 'feature.chat_compliance'), FALSE) THEN
            PERFORM chat_access_audit(p_user_id, v_channel_id, 'member.join',
              'member', v_req.user_id, NULL,
              jsonb_build_object('userId', v_req.user_id, 'role', 'member'), NULL, NULL);
        END IF;
    END IF;

    UPDATE meeting_join_requests SET state = 'admitted', decided_by = p_user_id, decided_at = now()
     WHERE id = p_request_id AND meeting_id = v_meeting_id AND state = 'pending';

    -- ordering contract (eng #5): the participant row above already ran
    -- before this call, so an admitted member-knocker is a fan-out target
    -- for this very event. A denied/expired row never reaches this line —
    -- the poll is their sole completion contract.
    PERFORM notify_meet_state(v_req.meeting_id, 'join_request_decided',
                               jsonb_build_object('requestId', p_request_id, 'state', 'admitted'));

    RETURN jsonb_build_object('identity', v_identity);
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_deny(
    p_user_id bigint, p_request_id bigint
) RETURNS void AS $$
DECLARE
    v_req RECORD;
    v_meeting_id bigint;
BEGIN
    SELECT meeting_id INTO v_meeting_id FROM meeting_join_requests WHERE id = p_request_id;
    PERFORM public.meeting_activity_lock(v_meeting_id);
    SELECT id, meeting_id, state, expires_at INTO v_req
      FROM meeting_join_requests WHERE id = p_request_id AND meeting_id = v_meeting_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'join request % is not decidable', p_request_id
            USING ERRCODE='BZ189', HINT='{"type":"unprocessable","detail":"join request not decidable"}';
    END IF;

    PERFORM meeting_require_authority(v_req.meeting_id, p_user_id);

    IF v_req.state <> 'pending' OR v_req.expires_at < clock_timestamp() THEN
        RAISE EXCEPTION 'join request % is not decidable', p_request_id
            USING ERRCODE='BZ189', HINT='{"type":"unprocessable","detail":"join request not decidable"}';
    END IF;

    UPDATE meeting_join_requests SET state = 'denied', decided_by = p_user_id, decided_at = now()
     WHERE id = p_request_id AND meeting_id = v_req.meeting_id AND state = 'pending';
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_requests_expire() RETURNS integer AS $$
DECLARE
    v_meeting_id bigint;
    v_rows integer;
    v_count integer := 0;
BEGIN
    -- Bound the number of transaction locks retained across a backlog.
    FOR v_meeting_id IN
        SELECT DISTINCT meeting_id FROM meeting_join_requests
         WHERE state = 'pending' AND expires_at < now()
         ORDER BY meeting_id
         LIMIT 256
    LOOP
        IF public.meeting_activity_lock(v_meeting_id, true) THEN
            UPDATE meeting_join_requests SET state = 'expired'
             WHERE meeting_id = v_meeting_id AND state = 'pending' AND expires_at < now();
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            v_count := v_count + v_rows;
        END IF;
    END LOOP;
    RETURN v_count;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/meeting_local_capture.sql

CREATE OR REPLACE FUNCTION _meeting_local_lease_lock(
    p_meeting_id bigint, p_recording_id bigint
) RETURNS meeting_local_capture_leases AS $$
DECLARE
    v_lease meeting_local_capture_leases;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    SELECT * INTO v_lease
      FROM meeting_local_capture_leases
     WHERE meeting_id = p_meeting_id AND recording_id = p_recording_id
     ORDER BY generation DESC
       FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no capture lease for recording % on meeting %', p_recording_id, p_meeting_id
            USING ERRCODE='BZ282', HINT='{"type":"notFound"}';
    END IF;
    RETURN v_lease;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_local_capture_lease_acquire(
    p_user_id bigint, p_meeting_id bigint, p_device_id text,
    p_surfaces jsonb, p_producer jsonb,
    p_heartbeat_seconds integer DEFAULT 10
) RETURNS jsonb AS $$
DECLARE
    v_existing   meeting_local_capture_leases;
    v_recording  meeting_semantic_recordings;
    v_rec_id     bigint;
    v_lease      meeting_local_capture_leases;
    v_generation bigint;
    v_seconds    integer := COALESCE(p_heartbeat_seconds, 10);
BEGIN
    IF p_device_id IS NULL OR length(p_device_id) NOT BETWEEN 1 AND 256 THEN
        RAISE EXCEPTION 'device id must be 1..256 characters'
            USING ERRCODE='BZ283', HINT='{"type":"unprocessable","detail":"deviceId"}';
    END IF;
    IF NOT _meeting_local_surfaces_ok(p_surfaces) THEN
        RAISE EXCEPTION 'surfaces must be a non-empty set of microphone/systemAudio'
            USING ERRCODE='BZ283', HINT='{"type":"unprocessable","detail":"surfaces"}';
    END IF;
    IF p_producer IS NULL OR jsonb_typeof(p_producer) <> 'object'
       OR COALESCE(p_producer->>'platform','') = ''
       OR COALESCE(p_producer->>'captureApiVersion','') = '' THEN
        RAISE EXCEPTION 'producer identity must pin platform and captureApiVersion'
            USING ERRCODE='BZ283', HINT='{"type":"unprocessable","detail":"producer"}';
    END IF;
    IF v_seconds NOT BETWEEN 5 AND 60 THEN
        RAISE EXCEPTION 'heartbeat cadence must be 5..60 seconds'
            USING ERRCODE='BZ283', HINT='{"type":"unprocessable","detail":"heartbeatSeconds"}';
    END IF;

    PERFORM public.meeting_activity_lock(p_meeting_id);
    -- Idempotent reattach: the SAME (meeting, owner, device) live lease whose
    -- recording still runs is THE capture authority (crash recovery).
    SELECT * INTO v_existing
      FROM meeting_local_capture_leases
     WHERE meeting_id = p_meeting_id AND device_id = p_device_id
       AND started_by = p_user_id AND lease_state = 'live'
     ORDER BY generation DESC LIMIT 1
       FOR UPDATE;
    IF FOUND THEN
        SELECT * INTO v_recording FROM meeting_semantic_recordings
         WHERE id = v_existing.recording_id AND meeting_id = p_meeting_id FOR UPDATE;
        IF FOUND AND v_recording.rec_state = 'active'
           AND v_recording.capture_mode = 'local_registered' THEN
            RETURN jsonb_build_object(
                'recordingId', v_existing.recording_id,
                'meetingId', v_existing.meeting_id,
                'leaseGeneration', v_existing.generation,
                'expiresAtUnixMs', (EXTRACT(EPOCH FROM v_existing.expires_at) * 1000)::bigint,
                'heartbeatSeconds', v_existing.heartbeat_seconds,
                'reattached', true);
        END IF;
        -- The lease outlived its recording (a foreign stop path): belt it
        -- terminal — the name is the observable fact, never a user claim.
        PERFORM _meeting_local_stop_lease(v_existing, 'recording_ended');
    END IF;

    -- The fence chain rides the M4 start verbatim (its profile records the
    -- honest evidence_pending class for the SERVER-audio qualification
    -- contract; the local producer identity rides the lease row itself).
    v_rec_id := meeting_semantic_recording_start(
        p_user_id, p_meeting_id, 'local_registered',
        jsonb_build_object('class', 'evidence_pending',
                           'producerId', p_producer->>'platform',
                           'producerVersion', p_producer->>'captureApiVersion'));

    SELECT COALESCE(MAX(generation), 0) + 1 INTO v_generation
      FROM meeting_local_capture_leases
     WHERE meeting_id = p_meeting_id AND device_id = p_device_id;

    INSERT INTO meeting_local_capture_leases
         (meeting_id, recording_id, device_id, lease_state, generation,
          surfaces, producer, heartbeat_seconds, expires_at, started_by)
    VALUES (p_meeting_id, v_rec_id, p_device_id, 'live', v_generation,
            p_surfaces, p_producer, v_seconds,
            now() + make_interval(secs => v_seconds * 3), p_user_id)
    RETURNING * INTO v_lease;

    RETURN jsonb_build_object(
        'recordingId', v_lease.recording_id,
        'meetingId', v_lease.meeting_id,
        'leaseGeneration', v_lease.generation,
        'expiresAtUnixMs', (EXTRACT(EPOCH FROM v_lease.expires_at) * 1000)::bigint,
        'heartbeatSeconds', v_lease.heartbeat_seconds,
        'reattached', false);
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_local_capture_lease_heartbeat(
    p_user_id bigint, p_meeting_id bigint, p_recording_id bigint,
    p_lease_generation bigint, p_seq bigint,
    p_capture_state text DEFAULT 'capturing',
    p_disk_free_bytes bigint DEFAULT NULL
) RETURNS jsonb AS $$
DECLARE
    v_lease meeting_local_capture_leases;
    v_ttl   interval;
    v_seen  timestamptz;
BEGIN
    IF p_capture_state NOT IN ('capturing','stopping','stopped') THEN
        RAISE EXCEPTION 'unknown capture state %', p_capture_state
            USING ERRCODE='BZ283', HINT='{"type":"unprocessable","detail":"captureState"}';
    END IF;
    IF p_seq IS NULL OR p_seq < 1 THEN
        RAISE EXCEPTION 'heartbeat sequence numbers from 1'
            USING ERRCODE='BZ283', HINT='{"type":"unprocessable","detail":"seq"}';
    END IF;

    v_lease := _meeting_local_lease_lock(p_meeting_id, p_recording_id);
    IF v_lease.started_by IS DISTINCT FROM p_user_id THEN
        -- A lease is device-private: a stranger gets the indistinguishable
        -- not-found (the semantic read posture), never lease facts.
        RAISE EXCEPTION 'no capture lease for recording % on meeting %', p_recording_id, p_meeting_id
            USING ERRCODE='BZ282', HINT='{"type":"notFound"}';
    END IF;
    IF v_lease.lease_state <> 'live' THEN
        -- Already terminal: the truthful stop fact, not an exception (the
        -- device's stop evaluator consumes exactly this shape). An
        -- expired row carries no stop_reason — its state IS the reason.
        RETURN jsonb_build_object('stop', true,
                                  'stopReason', COALESCE(v_lease.stop_reason, v_lease.lease_state),
                                  'leaseGeneration', v_lease.generation,
                                  'recordingState', 'stopped');
    END IF;
    IF p_lease_generation IS NULL OR p_lease_generation <> v_lease.generation THEN
        RAISE EXCEPTION 'lease generation % is stale (current %)', p_lease_generation, v_lease.generation
            USING ERRCODE='BZ282',
                  HINT='{"type":"conflict","detail":"stale lease generation"}';
    END IF;

    -- Meeting-end belt (the meeting_end same-txn arm is the primary): if
    -- the meeting died without the arm reaching this lease, stop now.
    IF (SELECT state FROM meetings WHERE id = p_meeting_id) <> 'live' THEN
        PERFORM _meeting_local_stop_lease(v_lease, 'meeting_ended');
        RETURN jsonb_build_object('stop', true, 'stopReason', 'meeting_ended',
                                  'leaseGeneration', v_lease.generation,
                                  'recordingState', 'stopped');
    END IF;

    -- Expiry: a live lease past its TTL is dead. Flip + stop + report.
    IF v_lease.expires_at <= clock_timestamp() THEN
        UPDATE meeting_local_capture_leases
           SET lease_state = 'expired', stopped_at = now(), updated_at = now()
         WHERE id = v_lease.id AND meeting_id = p_meeting_id AND started_by = p_user_id;
        UPDATE meeting_semantic_recordings
           SET rec_state = 'stopped', stopped_at = now(), updated_at = now()
         WHERE id = v_lease.recording_id AND meeting_id = p_meeting_id AND rec_state = 'active';
        PERFORM notify_meet_state(p_meeting_id, 'recording_state',
            jsonb_build_object('recordingId', p_recording_id,
                               'state', 'stopped', 'mode', 'semantic',
                               'lease', jsonb_build_object(
                                   'generation', v_lease.generation,
                                   'stopReason', 'expired')));
        RETURN jsonb_build_object('stop', true, 'stopReason', 'expired',
                                  'leaseGeneration', v_lease.generation,
                                  'recordingState', 'stopped');
    END IF;

    -- Monotonic seq: an exact replay of the last frame is the lost-response
    -- retry (refresh kindly); a regression is fabricated history.
    IF v_lease.last_seq IS NOT NULL AND p_seq < v_lease.last_seq THEN
        RAISE EXCEPTION 'heartbeat seq % regresses below committed seq %', p_seq, v_lease.last_seq
            USING ERRCODE='BZ283',
                  HINT='{"type":"conflict","detail":"heartbeat sequence regression"}';
    END IF;

    v_ttl := make_interval(secs => v_lease.heartbeat_seconds * 3);
    -- Device stop and the final frame share the terminal transaction stamp.
    v_seen := CASE WHEN p_capture_state = 'stopped' THEN now() ELSE clock_timestamp() END;
    UPDATE meeting_local_capture_leases
       SET last_seq = p_seq, last_seen_at = v_seen,
           last_disk_free_bytes = p_disk_free_bytes,
           expires_at = v_seen + v_ttl, updated_at = v_seen
     WHERE id = v_lease.id AND meeting_id = p_meeting_id
       AND started_by = p_user_id AND lease_state = 'live';

    -- The final stopped frame: the capture ended cleanly on the device.
    IF p_capture_state = 'stopped' THEN
        PERFORM _meeting_local_stop_lease(v_lease, 'device_stopped');
        RETURN jsonb_build_object('stop', true, 'stopReason', 'device_stopped',
                                  'leaseGeneration', v_lease.generation,
                                  'recordingState', 'stopped');
    END IF;

    RETURN jsonb_build_object('stop', false,
                              'leaseGeneration', v_lease.generation,
                              'seq', p_seq,
                              'expiresAtUnixMs',
                              (EXTRACT(EPOCH FROM (v_seen + v_ttl)) * 1000)::bigint);
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_local_capture_lease_expire(
    p_limit integer DEFAULT 50
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_row     RECORD;
    v_count   integer := 0;
BEGIN
    FOR v_row IN
        SELECT l.id, l.meeting_id, l.recording_id, l.generation
          FROM meeting_local_capture_leases l
         WHERE l.lease_state = 'live' AND l.expires_at <= now()
         ORDER BY l.expires_at, l.id
         LIMIT GREATEST(COALESCE(p_limit, 50), 1)
    LOOP
        IF NOT public.meeting_activity_lock(v_row.meeting_id, true) THEN
            CONTINUE;
        END IF;
        PERFORM 1 FROM meeting_local_capture_leases
         WHERE id = v_row.id AND meeting_id = v_row.meeting_id
           AND lease_state = 'live' AND expires_at <= now()
           FOR UPDATE SKIP LOCKED;
        IF NOT FOUND THEN
            CONTINUE;
        END IF;
        UPDATE meeting_local_capture_leases
           SET lease_state = 'expired', stopped_at = now(), updated_at = now()
         WHERE id = v_row.id AND meeting_id = v_row.meeting_id AND lease_state = 'live';
        UPDATE meeting_semantic_recordings
           SET rec_state = 'stopped', stopped_at = now(), updated_at = now()
         WHERE id = v_row.recording_id AND meeting_id = v_row.meeting_id AND rec_state = 'active';
        PERFORM notify_meet_state(v_row.meeting_id, 'recording_state',
            jsonb_build_object('recordingId', v_row.recording_id,
                               'state', 'stopped', 'mode', 'semantic',
                               'lease', jsonb_build_object(
                                   'generation', v_row.generation,
                                   'stopReason', 'expired')));
        v_count := v_count + 1;
    END LOOP;
    RETURN v_count;
END;
$$;

-- Source: sql/reducers/meeting_mark_participant_left_if_unchanged.sql

CREATE OR REPLACE FUNCTION public.meeting_mark_participant_left_if_unchanged(
    p_meeting_id bigint, p_identity text, p_observed_version text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    UPDATE meeting_participants p
       SET left_at = statement_timestamp()
     WHERE p.meeting_id = p_meeting_id AND p.identity = p_identity
       AND p.role = 'member' AND p.left_at IS NULL AND p.banned_at IS NULL
       AND p.xmin::text = p_observed_version
       AND EXISTS (SELECT 1 FROM meetings m WHERE m.id = p.meeting_id AND m.state = 'live');
    RETURN FOUND;
END;
$$;

-- Source: sql/reducers/meeting_participant_event.sql

CREATE OR REPLACE FUNCTION meeting_participant_event(
    p_room_name uuid, p_event text, p_identity text DEFAULT NULL,
    p_at timestamptz DEFAULT now()
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    v_meeting_id  bigint;
    v_state       text;
    v_breakout_id bigint;
BEGIN
    -- Resolve only the meeting key before the lock. Re-read the binding
    -- and state afterwards, including the parent of a child-room event.
    SELECT id INTO v_meeting_id FROM meetings WHERE room_name = p_room_name;
    IF NOT FOUND THEN
        SELECT meeting_id, id INTO v_meeting_id, v_breakout_id
          FROM meeting_breakouts WHERE room_name = p_room_name;
        IF NOT FOUND THEN
            RETURN;
        END IF;
    END IF;
    PERFORM public.meeting_activity_lock(v_meeting_id);
    SELECT m.state INTO v_state FROM meetings m
     WHERE m.id = v_meeting_id
       AND ((v_breakout_id IS NULL AND m.room_name = p_room_name)
         OR EXISTS (SELECT 1 FROM meeting_breakouts b
                     WHERE b.id = v_breakout_id AND b.meeting_id = m.id
                       AND b.room_name = p_room_name));
    IF NOT FOUND THEN
        RETURN;
    END IF;

    IF p_event = 'participant_joined' THEN
        -- banned_at IS NULL guards against un-kicking a banned participant:
        -- a retried/out-of-order participant_joined (LiveKit retries
        -- webhooks; delivery is unordered and not guaranteed) must never
        -- restore authorization a reducer already revoked (spike §2 finding
        -- 2 — webhooks are facts, never authorization; meeting_member_role
        -- derives role from left_at IS NULL, so clearing it un-kicks the
        -- caller on the control plane). v_state <> 'ended' guards against
        -- resurrecting a ghost participant into a meeting that already
        -- concluded.
        UPDATE meeting_participants
           SET joined_at = COALESCE(joined_at, p_at), left_at = NULL
         WHERE meeting_id = v_meeting_id AND identity = p_identity
           AND banned_at IS NULL AND v_state <> 'ended';
        -- unknown identity, a banned identity, or an ended meeting: silent
        -- no-op; the reconcile sweep self-heals unknown-identity races.

    ELSIF p_event = 'participant_left' THEN
        -- B3 (§4.1, do not "simplify" this back): left_at stamps ONLY when
        -- the leave comes from the room the participant is currently
        -- ASSIGNED to (assignment is reducer truth, updated before the
        -- eviction fires). A leave from any other room is expected move
        -- churn → silent no-op. Both webhook orderings of a move are
        -- pgTAP-pinned (meet_breakouts.pg).
        UPDATE meeting_participants p
           SET left_at = COALESCE(p.left_at, p_at)
         WHERE p.meeting_id = v_meeting_id AND p.identity = p_identity
           AND ((v_breakout_id IS NULL AND p.breakout_id IS NULL)
             OR p.breakout_id = v_breakout_id);

    ELSIF p_event = 'room_started' THEN
        -- a child room going live never flips meeting state.
        UPDATE meetings SET state = 'live'
         WHERE id = v_meeting_id AND state = 'scheduled' AND v_breakout_id IS NULL;
        IF FOUND THEN
            PERFORM notify_meet_state(v_meeting_id, 'meeting_state', jsonb_build_object('state', 'live'));
        END IF;
        -- an already-live or already-ended meeting: no-op (never re-flips
        -- ended back to live).

    ELSIF p_event = 'room_finished' AND v_breakout_id IS NOT NULL THEN
        -- D12 accept-as-close: a child room_finished while its row is still
        -- 'open' is a breakout-close FACT for THAT one row (idempotent,
        -- never a meeting end) — the SFU never self-finishes an open
        -- breakout in practice (D12's pinned generous 86400/86400 params),
        -- but a lost/late webhook or a stray SFU housekeeping finish must
        -- still be absorbed honestly instead of leaving the row stuck open.
        UPDATE meeting_breakouts SET state = 'closed', closed_at = p_at
         WHERE id = v_breakout_id AND meeting_id = v_meeting_id AND state = 'open';
        IF FOUND THEN
            UPDATE meeting_participants SET breakout_id = NULL
             WHERE breakout_id = v_breakout_id AND meeting_id = v_meeting_id;
            PERFORM notify_meet_state(v_meeting_id, 'breakout_closed',
                                       jsonb_build_object('breakoutId', v_breakout_id));
        END IF;
        -- an already-closed child row: silent no-op (idempotent replay).

    ELSIF p_event = 'room_finished' AND v_state <> 'ended' THEN
        PERFORM public.meeting_end_transition(v_meeting_id, NULL, COALESCE(p_at, statement_timestamp()));
    END IF;
    -- an unrecognized p_event (B2's egress_* events, or anything else the
    -- SFU ever adds): silent no-op — Go only forwards the event names it
    -- knows, but a webhook body is untrusted input; never raise on it.
    -- egress_* events ride meeting_recording_event, not this reducer.
END;
$$;

-- Source: sql/reducers/meeting_presentation.sql

CREATE OR REPLACE FUNCTION _meeting_presentation_lock(
    p_meeting_id bigint, p_presentation_id bigint
) RETURNS meeting_presentations AS $$
DECLARE
    v_pres meeting_presentations;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    SELECT * INTO v_pres
      FROM meeting_presentations
     WHERE id = p_presentation_id AND meeting_id = p_meeting_id
       FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'presentation % not found on meeting %', p_presentation_id, p_meeting_id
            USING ERRCODE='BZ272', HINT='{"type":"notFound"}';
    END IF;
    RETURN v_pres;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_presentation_prepare(
    p_user_id bigint, p_meeting_id bigint,
    p_node_id bigint, p_version_id bigint, p_manifest_digest text
) RETURNS bigint AS $$
DECLARE
    v_meeting_state text;
    v_role          text;
    v_participant   bigint;
    v_sha           text;
    v_pres_id       bigint;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    SELECT state INTO v_meeting_state FROM meetings WHERE id = p_meeting_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'meeting % not found', p_meeting_id
            USING ERRCODE='BZ185', HINT='{"type":"notFound"}';
    END IF;
    v_role := meeting_require_authority(p_meeting_id, p_user_id);
    IF v_meeting_state = 'ended' THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;
    IF v_meeting_state <> 'live' THEN
        RAISE EXCEPTION 'meeting % is not live', p_meeting_id
            USING ERRCODE='BZ275', HINT='{"type":"conflict","detail":"meeting is not live"}';
    END IF;
    v_participant := _meeting_presentation_participant_of(p_meeting_id, p_user_id);
    IF v_participant IS NULL THEN
        RAISE EXCEPTION 'presentation authority refused on meeting %', p_meeting_id
            USING ERRCODE='BZ273', HINT='{"type":"forbidden","detail":"no live participant row"}';
    END IF;

    -- Source identity comes from DRIVE, in the same transaction: the node
    -- must be a live file, the version must belong to it, and the actor
    -- must hold Drive's own preview capability (page-only grants later
    -- never re-derive any of this).
    SELECT v.content_sha256 INTO v_sha
      FROM drive_file_versions v
      JOIN drive_nodes n ON n.id = v.file_node_id
     WHERE v.id = p_version_id AND n.id = p_node_id
       AND n.kind = 'file' AND n.deleted_at IS NULL;
    IF v_sha IS NULL THEN
        RAISE EXCEPTION 'drive source %/% not presentable', p_node_id, p_version_id
            USING ERRCODE='BZ272',
                  HINT='{"type":"notFound","detail":"sourceVersionGone"}';
    END IF;
    IF NOT drive_runtime_has_node_capability(p_user_id, p_node_id, 'preview') THEN
        RAISE EXCEPTION 'drive source rights required to present %', p_node_id
            USING ERRCODE='BZ273',
                  HINT='{"type":"forbidden","detail":"no source right on the Drive node"}';
    END IF;

    IF EXISTS (SELECT 1 FROM meeting_presentations
                WHERE meeting_id = p_meeting_id
                  AND status IN ('PREPARING','READY','ACTIVE','DEGRADED')) THEN
        RAISE EXCEPTION 'meeting % already has a live presentation', p_meeting_id
            USING ERRCODE='BZ275',
                  HINT='{"type":"conflict","detail":"a presentation session already exists"}';
    END IF;

    IF p_manifest_digest IS NULL OR p_manifest_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'manifest digest must be a 64-hex digest'
            USING ERRCODE='BZ276',
                  HINT='{"type":"unprocessable","detail":"manifestDigest"}';
    END IF;

    INSERT INTO meeting_presentations
         (meeting_id, drive_node_id, drive_version_id, source_sha256,
          manifest_digest, status, presenter_participant_id, presenter_generation,
          initiated_by, last_actor_user_id)
    VALUES (p_meeting_id, p_node_id, p_version_id, v_sha,
            p_manifest_digest, 'PREPARING', v_participant, 1,
            p_user_id, p_user_id)
    RETURNING id INTO v_pres_id;

    PERFORM notify_meet_state(p_meeting_id, 'presentation_state',
        jsonb_build_object('presentationId', v_pres_id, 'status', 'PREPARING',
                           'checkpointSeq', 0, 'presenterGeneration', 1,
                           'pageIndex', 0, 'manifestGeneration', 1,
                           'driveNodeId', p_node_id, 'driveVersionId', p_version_id));
    RETURN v_pres_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/meeting_recording.sql

CREATE OR REPLACE FUNCTION meeting_recording_start(
    p_user_id bigint, p_meeting_id bigint
) RETURNS bigint AS $$
DECLARE
    v_state  text;
    v_rec_id bigint;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    SELECT state INTO v_state FROM meetings WHERE id = p_meeting_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'meeting % not found', p_meeting_id
            USING ERRCODE='BZ185', HINT='{"type":"notFound"}';
    END IF;
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);
    IF v_state = 'ended' THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;
    IF v_state <> 'live' THEN
        RAISE EXCEPTION 'meeting % is not live', p_meeting_id
            USING ERRCODE='BZ200', HINT='{"type":"conflict","detail":"meeting is not live"}';
    END IF;
    IF meeting_recording_active(p_meeting_id) THEN
        RAISE EXCEPTION 'meeting % is already being recorded', p_meeting_id
            USING ERRCODE='BZ200', HINT='{"type":"conflict","detail":"already recording"}';
    END IF;
    -- §8.2 arm 1 — the ADMISSION fact, not the webhook-fed joined_at: an
    -- admitted-but-not-yet-joined guest must already block start (the review
    -- Critical). left_at is webhook-fed too, but it fails CLOSED — a lost
    -- participant_left blocks start until kick/reconcile clears it (D4's
    -- accepted direction). joined_at is deliberately ABSENT from this WHERE.
    IF EXISTS (SELECT 1 FROM meeting_participants
                WHERE meeting_id = p_meeting_id AND role = 'guest'
                  AND left_at IS NULL AND banned_at IS NULL) THEN
        RAISE EXCEPTION 'guests are admitted to meeting %; recording is blocked', p_meeting_id
            USING ERRCODE='BZ199',
                  HINT='{"type":"forbidden","detail":"kick or wait out admitted guests before recording"}';
    END IF;

    INSERT INTO meeting_recordings (meeting_id, started_by)
      VALUES (p_meeting_id, p_user_id)
      RETURNING id INTO v_rec_id;

    -- The banner fact: pushed from 'requested', BEFORE Go ever calls Egress
    -- (§3.2 — a failed Egress call rolls it back via bind_egress p_ok=false).
    PERFORM notify_meet_state(p_meeting_id, 'recording_state',
        jsonb_build_object('recordingId', v_rec_id, 'state', 'requested'));
    RETURN v_rec_id;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_recording_bind_egress(
    p_recording_id bigint, p_egress_id text, p_staging_key text,
    p_ok boolean, p_error text
) RETURNS void AS $$
DECLARE
    v_rec RECORD;
BEGIN
    SELECT id, meeting_id, state, egress_id INTO v_rec
      FROM meeting_recordings WHERE id = p_recording_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'recording % not found', p_recording_id
            USING ERRCODE='BZ200', HINT='{"type":"conflict","detail":"recording not found"}';
    END IF;
    IF p_ok AND (p_egress_id IS NULL OR p_egress_id = ''
                 OR p_egress_id ~ '^[[:space:]]|[[:space:]]$|[[:cntrl:]]') THEN
        RAISE EXCEPTION 'a successful recording bind requires an egress identifier'
            USING ERRCODE='BZ200', HINT='{"type":"conflict","detail":"invalid egress id"}';
    END IF;
    IF v_rec.state = 'active' AND v_rec.egress_id = p_egress_id THEN
        RETURN;  -- idempotent re-bind
    END IF;
    IF v_rec.state <> 'requested' THEN
        RAISE EXCEPTION 'recording % is not awaiting an egress bind (state %)', p_recording_id, v_rec.state
            USING ERRCODE='BZ200', HINT='{"type":"conflict","detail":"recording is not in requested state"}';
    END IF;

    IF COALESCE(p_ok, false) THEN
        UPDATE meeting_recordings
           SET state = 'active', egress_id = p_egress_id, staging_key = p_staging_key
         WHERE id = p_recording_id AND meeting_id = v_rec.meeting_id AND state = 'requested';
        PERFORM notify_meet_state(v_rec.meeting_id, 'recording_state',
            jsonb_build_object('recordingId', p_recording_id, 'state', 'active'));
    ELSE
        UPDATE meeting_recordings
           SET state = 'failed', stopped_at = now(),
               error = COALESCE(p_error, 'egress start failed')
         WHERE id = p_recording_id AND meeting_id = v_rec.meeting_id AND state = 'requested';
        PERFORM notify_meet_state(v_rec.meeting_id, 'recording_state',
            jsonb_build_object('recordingId', p_recording_id, 'state', 'failed',
                               'error', COALESCE(p_error, 'egress start failed')));
    END IF;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_recording_stop(
    p_user_id bigint, p_meeting_id bigint
) RETURNS jsonb AS $$
DECLARE
    v_rec RECORD;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);
    SELECT id, egress_id INTO v_rec
      FROM meeting_recordings
     WHERE meeting_id = p_meeting_id AND state = 'active'
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no active recording on meeting %', p_meeting_id
            USING ERRCODE='BZ200', HINT='{"type":"conflict","detail":"no active recording"}';
    END IF;

    UPDATE meeting_recordings SET state = 'stopping' WHERE id = v_rec.id;
    -- Truthful lifecycle (design D-1): the row IS 'stopping', so that is what
    -- the push says — clients keep the banner ON for requested|active|stopping
    -- (copy may switch to a "stopping" line). 'stopped' is pushed only when
    -- the fact lands (the egress_ended → pending_ingest arm below), so the
    -- push rail and the envelope predicate (meeting_recording_active counts
    -- 'stopping') can never disagree: no window where the in-room banner is
    -- dark while a joiner's envelope still says active.
    PERFORM notify_meet_state(p_meeting_id, 'recording_state',
        jsonb_build_object('recordingId', v_rec.id, 'state', 'stopping'));
    RETURN jsonb_build_object('recordingId', v_rec.id, 'egressId', v_rec.egress_id);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/meeting_semantic_recording.sql

CREATE OR REPLACE FUNCTION meeting_semantic_recording_start(
    p_user_id bigint, p_meeting_id bigint,
    p_capture_mode text DEFAULT 'server_audio',
    p_profile jsonb DEFAULT NULL
) RETURNS bigint AS $$
DECLARE
    v_state   text;
    v_rec_id  bigint;
    v_class   text;
    v_local   boolean;
BEGIN
    IF p_capture_mode NOT IN ('server_audio','local_registered','b2_companion_index') THEN
        RAISE EXCEPTION 'unknown capture mode %', p_capture_mode
            USING ERRCODE='BZ276',
                  HINT='{"type":"unprocessable","detail":"captureMode"}';
    END IF;
    PERFORM _meeting_semantic_profile_shape(p_profile);
    v_class := COALESCE(p_profile->>'class', 'evidence_pending');
    v_local := p_capture_mode = 'local_registered';

    PERFORM public.meeting_activity_lock(p_meeting_id);
    SELECT state INTO v_state FROM meetings WHERE id = p_meeting_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'meeting % not found', p_meeting_id
            USING ERRCODE='BZ185', HINT='{"type":"notFound"}';
    END IF;
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);
    IF v_state = 'ended' THEN
        RAISE EXCEPTION 'meeting % has ended', p_meeting_id
            USING ERRCODE='BZ190', HINT='{"type":"conflict","detail":"meeting has ended"}';
    END IF;
    IF v_state <> 'live' THEN
        RAISE EXCEPTION 'meeting % is not live', p_meeting_id
            USING ERRCODE='BZ200', HINT='{"type":"conflict","detail":"meeting is not live"}';
    END IF;

    -- Single primary mode + one live semantic recording per meeting: the
    -- shared predicate covers BOTH directions (it counts live B2 rows and
    -- live semantic rows), so this one check is the whole invariant.
    IF meeting_recording_active(p_meeting_id) THEN
        RAISE EXCEPTION 'meeting % already has a primary recording in flight', p_meeting_id
            USING ERRCODE='BZ278',
                  HINT='{"type":"conflict","detail":"single-primary-recording-mode"}';
    END IF;

    -- BZ199 arm (same-txn, admission-fact based — the meeting_recording_start
    -- shape verbatim; recording consent extends to every mode).
    IF EXISTS (SELECT 1 FROM meeting_participants
                WHERE meeting_id = p_meeting_id AND role = 'guest'
                  AND left_at IS NULL AND banned_at IS NULL) THEN
        RAISE EXCEPTION 'guests are admitted to meeting %; recording is blocked', p_meeting_id
            USING ERRCODE='BZ199',
                  HINT='{"type":"forbidden","detail":"kick or wait out admitted guests before recording"}';
    END IF;

    INSERT INTO meeting_semantic_recordings
         (meeting_id, capture_mode, rec_state, package_state,
          profile_class, producer_id, producer_version, container, codec,
          profile_evidence, policy_mode, local_only, started_by)
    VALUES (p_meeting_id, p_capture_mode, 'active', 'ACTIVE',
            v_class,
            COALESCE(p_profile->>'producerId', ''),
            COALESCE(p_profile->>'producerVersion', ''),
            COALESCE(p_profile->>'container', ''),
            COALESCE(p_profile->>'codec', ''),
            COALESCE(p_profile->>'evidenceRef', ''),
            'server_only',
            v_local, p_user_id)
    RETURNING id INTO v_rec_id;

    -- policy_mode snapshot: the admin policy SOURCE lands with the public
    -- recording contract (evidence-gated, plan "Recording policy"); until
    -- that exists the snapshot records the only posture this slice admits
    -- (server_only semantics) rather than reading a policy that isn't there.
    PERFORM _meeting_semantic_seed_children(v_rec_id, p_capture_mode = 'server_audio');

    -- The banner fact: server state ahead of any capture (§3.2 discipline,
    -- extended to the semantic mode). mode:'semantic' lets the client
    -- label the banner while the show/hide behavior stays the shared one.
    PERFORM notify_meet_state(p_meeting_id, 'recording_state',
        jsonb_build_object('recordingId', v_rec_id, 'state', 'requested',
                           'mode', 'semantic', 'captureMode', p_capture_mode));
    RETURN v_rec_id;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION meeting_semantic_recording_stop(
    p_user_id bigint, p_meeting_id bigint
) RETURNS jsonb AS $$
DECLARE
    v_rec meeting_semantic_recordings;
BEGIN
    PERFORM public.meeting_activity_lock(p_meeting_id);
    PERFORM meeting_require_authority(p_meeting_id, p_user_id);
    SELECT * INTO v_rec
      FROM meeting_semantic_recordings
     WHERE meeting_id = p_meeting_id AND rec_state = 'active'
       FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no active semantic recording on meeting %', p_meeting_id
            USING ERRCODE='BZ278',
                  HINT='{"type":"conflict","detail":"no active semantic recording"}';
    END IF;
    UPDATE meeting_semantic_recordings
       SET rec_state = 'stopped', stopped_at = now(), updated_at = now()
     WHERE id = v_rec.id;
    PERFORM notify_meet_state(p_meeting_id, 'recording_state',
        jsonb_build_object('recordingId', v_rec.id, 'state', 'stopped',
                           'mode', 'semantic'));
    RETURN jsonb_build_object('recordingId', v_rec.id);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/queue_read.sql

CREATE OR REPLACE VIEW public.queue_status_normalized AS
  SELECT
    'journal'::TEXT                         AS queue,
    jq.id::TEXT                             AS id,
    jq.status                               AS status,
    CASE jq.status
      WHEN 'pending'   THEN 'active'
      WHEN 'deferred'  THEN 'active'
      WHEN 'failed'    THEN 'failed'
      WHEN 'dead'      THEN 'dead'
      WHEN 'delivered' THEN 'done'
      ELSE 'active'
    END                                     AS normalized,
    jq.attempt_count                        AS attempt_count,
    jq.next_attempt_at                      AS next_attempt_at,
    jq.last_error                           AS last_error,
    jq.queued_at                            AS queued_at,
    jq.message_id                           AS label
  FROM public.journal_queue jq
  UNION ALL
  SELECT
    'outbound'::TEXT,
    oq.id::TEXT,
    oq.status,
    CASE oq.status
      WHEN 'pending'   THEN 'active'
      WHEN 'sending'   THEN 'active'
      WHEN 'deferred'  THEN 'active'
      WHEN 'bounced'   THEN 'failed'
      WHEN 'uncertain' THEN 'dead'
      WHEN 'delivered' THEN 'done'
      ELSE 'active'
    END,
    oq.attempt_count,
    oq.next_attempt_at,
    oq.last_error,
    oq.queued_at,
    oq.message_id
  FROM public.outbound_queue oq
  UNION ALL
  SELECT
    'scheduled'::TEXT,
    sa.id::TEXT,
    sa.status,
    CASE sa.status
      WHEN 'pending'    THEN 'active'
      WHEN 'enqueued'   THEN 'active'
      WHEN 'processing' THEN 'active'
      WHEN 'failed'     THEN 'failed'
      WHEN 'done'       THEN 'done'
      ELSE 'active'
    END,
    sa.attempts,
    NULL::TIMESTAMPTZ,
    sa.last_error,
    sa.created_at,
    sa.action_kind
  FROM public.scheduled_actions sa
  UNION ALL
  SELECT
    'bulk_role'::TEXT,
    brj.id::TEXT,
    brj.status,
    CASE brj.status
      WHEN 'queued'  THEN 'active'
      WHEN 'running' THEN 'active'
      WHEN 'done'    THEN 'done'
      WHEN 'error'   THEN 'failed'
      ELSE 'active'
    END,
    0,                                                               -- attempt_count (n/a)
    NULL::TIMESTAMPTZ,                                               -- next_attempt_at (n/a)
    brj.error,                                                       -- last_error
    brj.created_at,                                                  -- queued_at
    brj.op || ' role #' || brj.role_id || ' ×' || brj.total        -- label
  FROM public.bulk_role_jobs brj;

CREATE OR REPLACE FUNCTION public.get_queue_summary(p_queue TEXT)
RETURNS TABLE(active INT, failed INT, dead INT, done INT, total INT)
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF p_queue NOT IN ('journal', 'outbound', 'scheduled', 'bulk_role') THEN
    RAISE EXCEPTION 'get_queue_summary: unknown queue %', p_queue USING ERRCODE='BZ051';
  END IF;
  RETURN QUERY
    SELECT
      COUNT(*) FILTER (WHERE n.normalized = 'active')::INT,
      COUNT(*) FILTER (WHERE n.normalized = 'failed')::INT,
      COUNT(*) FILTER (WHERE n.normalized = 'dead')::INT,
      COUNT(*) FILTER (WHERE n.normalized = 'done')::INT,
      COUNT(*)::INT
    FROM public.queue_status_normalized n
    WHERE n.queue = p_queue;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION public.list_queue(
  p_queue  TEXT,
  p_status TEXT,
  p_limit  INT DEFAULT 50,
  p_offset INT DEFAULT 0
) RETURNS TABLE(item JSONB)
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF p_queue NOT IN ('journal', 'outbound', 'scheduled', 'bulk_role') THEN
    RAISE EXCEPTION 'list_queue: unknown queue %', p_queue USING ERRCODE='BZ051';
  END IF;
  RETURN QUERY
    SELECT jsonb_build_object(
        'id', n.id,
        'queue', n.queue,
        'status', n.status,
        'normalized', n.normalized,
        'label', n.label,
        'attemptCount', n.attempt_count,
        'nextAttemptAt', n.next_attempt_at,
        'lastError', n.last_error,
        'queuedAt', n.queued_at
      )
    FROM public.queue_status_normalized n
    WHERE n.queue = p_queue
      AND (
        p_status IS NULL OR p_status = '' OR p_status = 'all'
        OR (p_status = 'attention' AND n.normalized IN ('failed', 'dead'))
        OR n.normalized = p_status
      )
    ORDER BY
      -- attention view: dead (0) before failed (1), then oldest queued_at first.
      CASE WHEN p_status = 'attention' AND n.normalized = 'dead' THEN 0
           WHEN p_status = 'attention' AND n.normalized = 'failed' THEN 1
           ELSE 0 END ASC,
      CASE WHEN p_status = 'attention' THEN n.queued_at END ASC NULLS LAST,
      -- every other view: newest first.
      n.queued_at DESC NULLS LAST
    LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)
    OFFSET GREATEST(COALESCE(p_offset, 0), 0);
END;
$$ LANGUAGE plpgsql STABLE;

-- Source: sql/reducers/retention.sql

CREATE OR REPLACE FUNCTION enforce_retention(p_batch_size INT DEFAULT 1000) RETURNS INT
SET search_path = pg_catalog, public AS $$
DECLARE
  v_row             RECORD;
  v_removed         RECORD;
  v_refs            TEXT[] := ARRAY[]::TEXT[];
  v_new_email_state BIGINT;
  v_deleted         INT := 0;
BEGIN
  -- Canonical #481 lock order: pre-lock all distinct affected mailboxes in
  -- deterministic ascending order before deleting retention tags / messages.
  PERFORM 1
    FROM mailboxes
   WHERE id IN (
     SELECT m.mailbox_id
       FROM message_retention_tags t
       JOIN retention_policies p ON p.id = t.policy_id
       JOIN messages m ON m.id = t.message_id AND m.received_at = t.received_at
       JOIN mailboxes mb ON mb.id = m.mailbox_id
      WHERE t.expires_at IS NOT NULL
        AND t.expires_at <= now()
        AND p.action = 'delete'
        AND NOT m.held
        AND NOT mb.litigation_hold
      ORDER BY t.expires_at, t.message_id, t.received_at
      LIMIT p_batch_size
   )
   ORDER BY id
   FOR UPDATE;

  FOR v_row IN
    SELECT * FROM (
      SELECT t.message_id, t.received_at, p.action,
             m.message_id AS rfc_msgid, m.from_addr, m.mailbox_id,
             m.imap_uid, m.folder_id,
             (SELECT mt.tag_id FROM message_tags mt
               WHERE mt.message_id = m.id AND mt.received_at = m.received_at AND mt.is_primary = TRUE
               LIMIT 1) AS primary_tag_id
      FROM message_retention_tags t
      JOIN retention_policies p ON p.id = t.policy_id
      JOIN messages m ON m.id = t.message_id AND m.received_at = t.received_at
      JOIN mailboxes mb ON mb.id = m.mailbox_id
      WHERE t.expires_at IS NOT NULL
        AND t.expires_at <= now()
        AND p.action = 'delete'
        AND NOT m.held
        AND NOT mb.litigation_hold
      ORDER BY t.expires_at, t.message_id, t.received_at
      LIMIT p_batch_size
    ) batch
    ORDER BY batch.mailbox_id, batch.message_id, batch.received_at
  LOOP
    BEGIN
      PERFORM 1 FROM mailboxes WHERE id = v_row.mailbox_id FOR UPDATE;

      DELETE FROM message_retention_tags
      WHERE message_id = v_row.message_id AND received_at = v_row.received_at;

      DELETE FROM messages
      WHERE id = v_row.message_id AND received_at = v_row.received_at
        AND mailbox_id = v_row.mailbox_id
      RETURNING is_deleted, size_bytes, raw_ref INTO v_removed;
      IF NOT FOUND THEN
        CONTINUE;
      END IF;

      PERFORM trace(v_row.rfc_msgid, 'expired', v_row.from_addr, '',
        NULL, jsonb_build_object('policy_action', 'delete',
                                 'mailbox_id', v_row.mailbox_id));

      -- Soft deletion already released quota. Advance JMAP with a precise 'destroyed'
      -- journal entry carrying (collection_id, imap_uid) so both JMAP Email/changes
      -- and IMAP QRESYNC VANISHED observe retention deletes incrementally (#554).
      -- The message_tags ON DELETE CASCADE counter trigger (trg_message_tags_counters)
      -- already decrements tags.total_count/unread_count for this message.
      UPDATE mailboxes
      SET used_bytes         = CASE WHEN v_removed.is_deleted THEN used_bytes
                                    ELSE GREATEST(0, used_bytes - v_removed.size_bytes) END,
          jmap_mailbox_state = jmap_mailbox_state + 1,
          jmap_email_state   = jmap_email_state + 1
      WHERE id = v_row.mailbox_id
      RETURNING jmap_email_state INTO v_new_email_state;
      PERFORM append_email_change(
        v_row.mailbox_id, v_new_email_state, v_row.message_id, 'destroyed',
        COALESCE(v_row.primary_tag_id, v_row.folder_id), v_row.imap_uid
      );

    EXCEPTION WHEN SQLSTATE 'BZ015' THEN
      -- ONLY the litigation-hold trigger (trg_messages_hold_check raises BZ015) is a
      -- "skip this row, keep going" outcome. Catching WHEN OTHERS silently miscounted
      -- every other failure (OOM, constraint/permission error, replication lag) as a
      -- litigation hold and reported apparent success. Let any non-BZ015 exception
      -- propagate so the enforcer fails loudly instead of lying. (Mirrors
      -- content_purge_messages, which had this exact hazard and was narrowed first.)
      CONTINUE;
    END;

    v_deleted := v_deleted + 1;
    -- Only SMTP delivery and submission keys belong here. Leave bare hashes
    -- to mark-and-sweep and keep inline MIME out of the batch and queue.
    IF octet_length(v_removed.raw_ref) <= 72
       AND v_removed.raw_ref COLLATE "C" ~ '^(inbound|blobs)/[0-9a-f]{64}$' THEN
      v_refs := array_append(v_refs, v_removed.raw_ref);
    END IF;
  END LOOP;

  -- As in V007, check all mailboxes after the last deletion. The object
  -- worker rechecks live roots and holds under the per-key lock.
  IF cardinality(v_refs) > 0 THEN
    INSERT INTO public.orphaned_message_blobs(raw_ref)
    SELECT DISTINCT r.ref FROM unnest(v_refs) AS r(ref)
    WHERE NOT EXISTS (SELECT 1 FROM public.messages m WHERE m.raw_ref = r.ref)
    ORDER BY r.ref
    ON CONFLICT DO NOTHING;
  END IF;

  RETURN v_deleted;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_apply_action.sql

CREATE OR REPLACE FUNCTION public.rule_apply_action(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_action      JSONB,
  p_rule_id     BIGINT,
  p_organize_only BOOLEAN
) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_type      TEXT := p_action->>'type';
  v_params    JSONB := p_action->'params';
  v_folder_id      BIGINT;
  v_forward_to     TEXT;
  v_smtp_transfer  JSONB;
  v_was_primary    BOOLEAN;
  v_location_count BIGINT;
  v_muted_tag_id   BIGINT;
  v_muted_added    BOOLEAN := FALSE;
  v_email_state    BIGINT;
BEGIN
  -- Retro sweep (organize_only) must NOT re-fire send-time actions: forward_to /
  -- redirect / bcc queue or mutate the outbound recipient set, add_header /
  -- append_footer inject into outbound MIME — replaying any of them over
  -- historical mail would mass re-send. Organize actions (move_to / flag /
  -- mark_read / categorize / archive / mute_thread / delete / discard) reshape only
  -- the local mailbox and still run. Single root-cause guard in the shared reducer
  -- (all callers route through here), not a fork.
  IF p_organize_only AND v_type IN ('forward_to','redirect','bcc','append_footer','add_header') THEN
    RETURN FALSE;
  END IF;

  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

  CASE v_type

    WHEN 'move_to' THEN
      SELECT id INTO v_folder_id FROM tags
      WHERE mailbox_id = p_mailbox_id
        AND name = COALESCE(NULLIF(v_params->>'folder', ''), NULLIF(v_params->>'role', ''))
      LIMIT 1;
      IF v_folder_id IS NULL THEN
        RETURN FALSE;
      END IF;
      PERFORM transition_message_location(
        p_message_id, p_received_at,
        (SELECT name FROM tags WHERE id = v_folder_id AND mailbox_id = p_mailbox_id),
        p_mailbox_id, 'rule');

    WHEN 'archive', 'mute_thread' THEN
      -- Check target tag existence before locking/removing the location tag so a
      -- missing Muted tag fails closed without partial archival.
      IF v_type = 'mute_thread' THEN
        SELECT id INTO v_muted_tag_id FROM tags
        WHERE mailbox_id = p_mailbox_id AND name = 'Muted';
        IF v_muted_tag_id IS NULL THEN
          RETURN FALSE;
        END IF;
      END IF;

      -- The shared KEY SHARE above remains compatible with a second archiver.
      -- Serialize membership changes before locking the exact message.
      PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR NO KEY UPDATE;
      PERFORM 1 FROM messages
       WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id
       FOR NO KEY UPDATE;
      IF NOT FOUND THEN
        RETURN FALSE;
      END IF;

      WITH removed AS (
        DELETE FROM message_tags mt USING tags t, messages m
         WHERE mt.tag_id = t.id AND t.mailbox_id = p_mailbox_id AND t.exclusive_group = 'location'
           AND m.id = p_message_id AND m.received_at = p_received_at AND m.mailbox_id = p_mailbox_id
           AND mt.message_id = m.id AND mt.received_at = m.received_at
        RETURNING mt.tag_id, mt.is_primary
      )
      SELECT count(*), min(tag_id), bool_or(is_primary)
        INTO v_location_count, v_folder_id, v_was_primary FROM removed;
      IF v_location_count > 1 THEN
        RAISE EXCEPTION 'message % carries % location tags (expected <=1)', p_message_id, v_location_count
          USING ERRCODE = 'BZ035',
                HINT = jsonb_build_object('type', 'location_invariant_violation',
                                          'message_id', p_message_id, 'count', v_location_count)::text;
      END IF;

      IF v_type = 'mute_thread' THEN
        -- Skip INSERT when Muted already exists under the mailbox lock so the
        -- BEFORE INSERT UID trigger never creates an orphan UID ledger row.
        IF NOT EXISTS (
          SELECT 1 FROM message_tags mt
           WHERE mt.message_id = p_message_id
             AND mt.received_at = p_received_at
             AND mt.tag_id = v_muted_tag_id
        ) THEN
          INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
          VALUES (p_message_id, p_received_at, v_muted_tag_id, 'rule', FALSE)
          ON CONFLICT (message_id, received_at, tag_id) DO NOTHING;
          v_muted_added := FOUND;
        END IF;
        IF v_location_count = 0 AND NOT v_muted_added THEN
          RETURN TRUE;
        END IF;
      ELSIF v_location_count = 0 THEN
        RETURN TRUE;
      END IF;

      -- Match Email/set's choice among surviving labels without reallocating
      -- their IMAP membership UIDs or replacing snooze and provenance fields.
      IF v_was_primary THEN
        UPDATE message_tags mt SET is_primary = TRUE
         WHERE (mt.message_id, mt.received_at, mt.tag_id) = (
           SELECT s.message_id, s.received_at, s.tag_id
             FROM message_tags s
             JOIN tags t ON t.id = s.tag_id AND t.mailbox_id = p_mailbox_id
             JOIN messages m ON m.id = s.message_id AND m.received_at = s.received_at
            WHERE m.id = p_message_id AND m.received_at = p_received_at AND m.mailbox_id = p_mailbox_id
            ORDER BY s.is_primary DESC, s.tag_id LIMIT 1
         ) AND NOT mt.is_primary;
      END IF;
      v_email_state := notify_state_change(
        p_mailbox_id, COALESCE(v_folder_id, v_muted_tag_id), p_message_id, 'updated');
      IF v_folder_id IS NOT NULL AND v_muted_added AND v_email_state IS NOT NULL THEN
        UPDATE tags
           SET imap_modseq = GREATEST(COALESCE(imap_modseq, 0), GREATEST(v_email_state, 0) + 1)
         WHERE id = v_muted_tag_id
           AND mailbox_id = p_mailbox_id;
      END IF;

    WHEN 'flag' THEN
      UPDATE messages SET is_flagged = TRUE
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;
      -- Mailbox-wide change (no single tag) → bump email state and push.
      PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    WHEN 'mark_read' THEN
      DECLARE
        v_already_read BOOL;
      BEGIN
        SELECT is_read INTO v_already_read FROM messages
        WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
        UPDATE messages SET is_read = TRUE
        WHERE id = p_message_id AND received_at = p_received_at
          AND mailbox_id = p_mailbox_id;
        -- Adjust tag unread counts for all tags on this message. The per-tag
        -- jmap_state bump here is the counter side (orthogonal to the
        -- mailbox-level email-state bump done by notify_state_change below).
        IF NOT v_already_read THEN
          UPDATE tags SET
            unread_count = GREATEST(0, unread_count - 1),
            jmap_state = jmap_state + 1
          WHERE mailbox_id = p_mailbox_id AND id IN (
            SELECT tag_id FROM message_tags
            WHERE message_id = p_message_id AND received_at = p_received_at
          );
        END IF;
      END;
      -- Mailbox-wide change (read flag) → bump email state and push.
      PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    WHEN 'categorize' THEN
      UPDATE messages SET
        categories = array_append(categories, v_params->>'category')
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND NOT (v_params->>'category' = ANY(categories));
      -- Mailbox-wide change → bump email state and push only if row changed.
      IF FOUND THEN
        PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');
      END IF;

    WHEN 'delete' THEN
      -- Move to Trash + notify consolidated into the single location seam (it
      -- resolves the Trash tag id and emits the one notify_state_change).
      PERFORM transition_message_location(p_message_id, p_received_at, 'Trash', p_mailbox_id, 'rule');

    WHEN 'discard' THEN
      IF NOT (SELECT litigation_hold FROM mailboxes WHERE id = p_mailbox_id) THEN
        BEGIN
          PERFORM delete_draft_message(p_message_id, p_received_at, p_mailbox_id);
        EXCEPTION WHEN SQLSTATE 'BZ015' THEN
          -- A hold can veto deletion after tag removal. Roll back only the
          -- discard so an accepted forward survives, as for a mailbox hold.
          RETURN FALSE;
        END;
      ELSE
        RETURN FALSE;
      END IF;

    WHEN 'forward_to' THEN
      v_forward_to := v_params->>'address';
      IF NOT rule_forwarding_address_valid(v_params->'address') THEN
        RAISE invalid_parameter_value USING MESSAGE = 'invalid forwarding recipient';
      END IF;

      -- Rules run before the surviving-copy list is recorded. Only a new
      -- matching object in this dispatch can inherit the transfer requirement.
      IF current_setting('app.smtp_submission_phase',true) IN ('dispatch','replay')
         AND NULLIF(current_setting('app.smtp_vacation_creates',true),'') IS NULL
         AND p_received_at=transaction_timestamp() AND public.rls_caller_is_privileged() THEN
        v_smtp_transfer := NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb;
        IF v_smtp_transfer IS NOT NULL THEN
          PERFORM public.smtp_submission_assert_target(m.domain_id,m.id)
            FROM public.mailboxes m WHERE m.id=p_mailbox_id;
        END IF;
      END IF;

      -- Queue a copy for forwarding via the outbound SMTP pipeline.
      -- LINK-PROTECT rail (security correctness): the stored raw_ref body of an
      -- inbound message has had external URLs rewritten to the RECIPIENT's
      -- /link-protect?token=… redirects, which (a) are broken for the forward
      -- target and (b) leak the recipient mailbox_id + message_id encoded in the
      -- HMAC token. forward_unwrap_links=TRUE makes SMTP egress un-rewrite those
      -- tokens back to the original URLs before signing/transmission, so the
      -- forwarded copy never re-emits the recipient's protected redirects.
      INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status, forward_unwrap_links,
                                  requires_binarymime)
      SELECT message_id,
             'noreply-forward@' || COALESCE(
               (SELECT name FROM domains WHERE is_primary = TRUE LIMIT 1),
               (SELECT name FROM domains WHERE is_local = TRUE LIMIT 1),
               'localhost'
             ),
             ARRAY[v_forward_to],
             raw_ref,
             'pending',
             TRUE,
             CASE WHEN v_smtp_transfer IS NULL THEN false ELSE
               v_smtp_transfer = jsonb_build_object(
                 'xid',pg_current_xact_id_if_assigned()::text,'raw_ref',raw_ref,
                 'message_id',message_id,'requires_binarymime',true,
                 'rule_target',jsonb_build_array(p_mailbox_id,p_message_id,p_received_at)) END
      FROM messages
      WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id
        AND raw_ref ~ '[^[:space:]]';
      IF NOT FOUND THEN
        RAISE no_data_found USING MESSAGE = 'forwarding source message or raw data unavailable';
      END IF;

    WHEN 'add_header' THEN
      -- Stored as metadata; Go SMTP layer injects into outbound messages.
      UPDATE messages SET spam_headers =
        coalesce(spam_headers,'{}') || jsonb_build_object(
          'X-Rule-' || p_rule_id::TEXT, v_params->>'value')
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;

    WHEN 'bcc' THEN
      -- Silent copy: appended to bcc_addrs — never a visible header (that's the
      -- definition of BCC). Mirrors the existing per-identity auto-BCC in
      -- send.sql (the "Auto-BCC" step); send() re-reads bcc_addrs from this row
      -- right after apply_rules() so a rule-added BCC reaches the real outbound
      -- recipient set (SMTP envelope RCPT TO / local deliver() fan-out), not
      -- just this row. Deduped so a stacked/repeated bcc action targeting the
      -- same address doesn't add it twice.
      UPDATE messages SET bcc_addrs =
        COALESCE(bcc_addrs, '[]'::JSONB) || jsonb_build_array(
          jsonb_build_object('email', lower(v_params->>'address')))
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND NOT COALESCE(bcc_addrs, '[]'::JSONB) @> jsonb_build_array(
          jsonb_build_object('email', lower(v_params->>'address')));

    WHEN 'append_footer' THEN
      -- Disclaimer/footer append. Idempotent (skips if the exact text is
      -- already present, so stacked footer actions append once) — same guard
      -- style as the identity-signature append in send.sql. Reaches the Sent
      -- copy, any local recipient's stored copy, and JMAP body rendering
      -- (message_to_jmap_email reads body_text/body_html directly). KNOWN
      -- CEILING (ponytail): this does NOT rewrite the wire raw_ref MIME blob,
      -- so an externally-SMTP-relayed recipient's own mail client (or this
      -- server's IMAP FETCH, which serves raw_ref verbatim) will not see it —
      -- the same pre-existing gap the identity-signature append already has.
      -- Upgrade path if wire-level disclaimer injection becomes a real need:
      -- Go-side raw_ref MIME rewrite in the outbound worker, mirroring the
      -- existing link-protect-unwrap/DKIM-sign step (internal/smtp/outbound.go).
      -- SP1: skipped entirely on the encrypted-at-rest path (crypto_type =
      -- 'smime-encrypted') — body_text/body_html are NULL by design there
      -- (raw_ref carries the ciphertext); appending would inject a cleartext
      -- footer into a column that must stay NULL.
      UPDATE messages SET
        body_text = CASE
          WHEN COALESCE(body_text,'') LIKE '%' || (v_params->>'text') || '%' THEN body_text
          ELSE COALESCE(body_text,'') || E'\n\n' || (v_params->>'text')
        END,
        body_html = CASE
          WHEN body_html IS NULL THEN NULL
          WHEN body_html LIKE '%' || replace(v_params->>'text', E'\n', '<br>') || '%' THEN body_html
          ELSE body_html || '<br><br>' || replace(v_params->>'text', E'\n', '<br>')
        END
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id
        AND crypto_type IS DISTINCT FROM 'smime-encrypted';
      RETURN FOUND;

    WHEN 'redirect' THEN
      -- Exchange-parity semantics: REDIRECT REPLACES the recipient set (to/cc/
      -- bcc all become just the redirect target) — the original addressee is
      -- never notified (no bounce, no forward-marker; their copy is simply
      -- never queued/delivered). This differs deliberately from forward_to,
      -- which ADDS a copy alongside normal delivery. send() re-reads to/cc/
      -- bcc_addrs from this row right after apply_rules() so the replacement
      -- reaches the real outbound recipient set.
      -- Loop protection: no new primitive is needed. Unlike distribution-group
      -- expansion (deliver()'s p_depth recursion guard, capped at 10), redirect
      -- fires once per send() call and does not re-invoke apply_rules against
      -- the new target — there is nothing here that can recurse within a
      -- single send.
      UPDATE messages SET
        to_addrs = jsonb_build_array(jsonb_build_object('email', lower(v_params->>'address'))),
        cc_addrs = '[]'::JSONB,
        bcc_addrs = '[]'::JSONB
      WHERE id = p_message_id AND received_at = p_received_at
        AND mailbox_id = p_mailbox_id;

    ELSE
      RAISE WARNING 'rule_engine: unknown action type % for rule_id=%', p_action, p_rule_id;
      RETURN FALSE;
  END CASE;
  RETURN TRUE;
END;
$$;

-- Source: sql/reducers/rule_replay_eligible.sql

CREATE OR REPLACE FUNCTION public.rule_replay_eligible(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_is_draft boolean, p_scheduled_at timestamptz, p_submission_handed_off boolean,
    p_require_sent boolean DEFAULT false
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p_submission_handed_off IS NOT NULL THEN
        RETURN p_submission_handed_off;
    END IF;
    IF NOT p_is_draft AND p_scheduled_at IS NULL AND NOT p_require_sent THEN
        RETURN true;
    END IF;

    -- V322 and older: completion alone could also mean a dedup no-op.
    -- Require the worker's actual handoff for this exact scheduled copy.
    RETURN EXISTS (
        SELECT 1 FROM public.scheduled_actions a
        JOIN public.scheduled_action_log l ON l.action_id = a.id
         WHERE a.mailbox_id = p_mailbox_id AND a.action_kind = 'send' AND a.status = 'done'
           AND length(a.payload->>'message_id') <= 19 AND a.payload->>'message_id' = p_message_id::text
           AND CASE WHEN pg_input_is_valid(a.payload->>'received_at','timestamptz')
                    THEN (a.payload->>'received_at')::timestamptz END = p_received_at
           AND l.from_status = 'processing' AND l.to_status = 'done'
           AND l.outcome = 'done' AND l.note = 'sent'
    ) OR EXISTS (
        SELECT 1 FROM public.outbound_queue q
        JOIN public.messages m ON m.mailbox_id = q.mailbox_id
            AND m.id = q.message_pk AND m.message_id = q.message_id
         WHERE q.mailbox_id = p_mailbox_id AND q.message_pk = p_message_id
           AND m.received_at = p_received_at
           AND NOT EXISTS (
               SELECT 1 FROM public.messages c WHERE c.mailbox_id = p_mailbox_id
                 AND c.id = p_message_id AND c.message_id = q.message_id AND c.received_at <> p_received_at
           )
           AND (q.status IN ('pending','sending','delivered','uncertain') OR q.attempt_count > 0)
    );
END;
$$;

-- Source: sql/reducers/rust_mailsec_queue.sql

CREATE OR REPLACE FUNCTION public.rust_mailsec_queue_retry(p_id bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 UPDATE public.outbound_queue SET status = 'pending', next_attempt_at = now()
  WHERE id = p_id AND status IN ('deferred','pending')
    AND coalesce(last_error,'') NOT IN ('reset by startup_recovery after crash','failed to mark delivered')
    AND coalesce(last_error,'') NOT LIKE 'failed to mark delivered:%';
 RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION public.rust_mailsec_queue_bounce(p_id bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
 -- Keep the existing BZ012 for a delivered item and the idempotent
 -- repeated bounce. An in-flight or unknown delivery can never be bounced.
 UPDATE public.outbound_queue SET status = 'bounced', delivered_at = now()
  WHERE id = p_id AND status IN ('pending','deferred','bounced','delivered')
    AND coalesce(last_error,'') NOT IN ('reset by startup_recovery after crash','failed to mark delivered')
    AND coalesce(last_error,'') NOT LIKE 'failed to mark delivered:%';
 RETURN FOUND;
END;
$$;

-- Source: sql/reducers/rust_smtp_inbound_security.sql

CREATE OR REPLACE FUNCTION public.rust_smtp_inbound_security_v2(
  p_params jsonb,
  p_envelope_from text,
  p_envelope_to text,
  p_moderation boolean,
  p_condemned text
) RETURNS TABLE(
  message_id bigint,
  subject_user_id bigint,
  subject_mailbox_id bigint,
  publication_enrolled boolean,
  outcome text,
  received_at timestamptz,
  delivery_evidence jsonb
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_group_id bigint;
  v_sender_domain text;
  v_external boolean := true;
  v_verdict text;
  v_result record;
  v_copy record;
  v_received_at timestamptz;
  v_reason text;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='SMTP worker required';
  END IF;
  IF nullif(p_envelope_to,'') IS NULL OR p_params->>'p_rcpt_addr' IS DISTINCT FROM p_envelope_to THEN
    RAISE EXCEPTION 'SMTP recipient mismatch' USING ERRCODE='BZ301';
  END IF;
  IF p_moderation THEN
    SELECT dg.id INTO v_group_id
      FROM distribution_groups dg
      JOIN mailboxes mb ON mb.id=dg.mailbox_id
      LEFT JOIN aliases a ON a.mailbox_id=mb.id
     WHERE mailbox_lifecycle_delivery_mode(mb.id)<>'rejecting'
       AND (lower(mb.email)=lower(p_envelope_to) OR lower(a.email)=lower(p_envelope_to))
     LIMIT 1;
    IF v_group_id IS NOT NULL THEN
      IF position('@' IN p_envelope_from)>0 THEN
        v_sender_domain := reverse(split_part(reverse(p_envelope_from),'@',1));
        IF v_sender_domain<>'' THEN
          SELECT NOT EXISTS(SELECT 1 FROM domains d WHERE d.is_local=TRUE AND lower(d.name)=lower(v_sender_domain)) INTO v_external;
        END IF;
      END IF;
      SELECT group_moderation_check(v_group_id,v_external) INTO v_verdict;
      IF v_verdict='reject' THEN
        RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false,'rejected'::text,
          NULL::timestamptz,jsonb_build_object('group_id',v_group_id,'envelope_to',p_envelope_to,'leaves','[]'::jsonb);
        RETURN;
      ELSIF v_verdict='hold' THEN
        IF coalesce(p_condemned,'')<>'' THEN
          RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false,'deferred'::text,
            NULL::timestamptz,jsonb_build_object('group_id',v_group_id,'envelope_to',p_envelope_to,'leaves','[]'::jsonb);
          RETURN;
        END IF;
        PERFORM group_moderation_hold(v_group_id,p_envelope_from,p_params->>'p_raw_ref',
          jsonb_build_object('mail_from',p_envelope_from,'rcpt_to',p_envelope_to),p_params);
        RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false,'held'::text,
          NULL::timestamptz,jsonb_build_object('group_id',v_group_id,'envelope_to',p_envelope_to,'leaves','[]'::jsonb);
        RETURN;
      END IF;
    END IF;
  END IF;

  -- A condemned message will be quarantined after delivery. Suppress
  -- backscatter before any member can generate a response.
  IF coalesce(p_condemned,'')<>'' THEN
    p_params := p_params || '{"p_suppress_vacation":true}'::jsonb;
  END IF;
  SELECT * INTO STRICT v_result FROM public.smtp_inbound_deliver_v2(p_params,p_envelope_from,p_envelope_to);
  IF p_moderation AND (v_result.delivery_evidence->>'group_id')::bigint IS DISTINCT FROM v_group_id THEN
    RAISE serialization_failure USING MESSAGE='Moderated delivery target changed';
  END IF;
  IF coalesce(p_condemned,'')<>'' AND v_result.outcome IN ('delivered','expanded') THEN
    v_reason := CASE p_condemned
      WHEN 'ClamAV:unavailable' THEN 'Malware scan unavailable — quarantined fail-closed (message never verified clean)'
      WHEN 'MIME:unparseable' THEN 'MIME structure failed safe parsing — quarantined fail-closed (body never link-protect rewritten)'
      ELSE 'Virus detected: '||p_condemned END;
    -- A discarded direct copy never enters this loop. A discarded member
    -- cannot accidentally quarantine a sibling with the same MIME identity.
    FOR v_copy IN
      SELECT l.* FROM jsonb_to_recordset(v_result.delivery_evidence->'leaves')
        AS l(outcome text, subject_mailbox_id bigint, message_id bigint, received_at timestamptz)
       ORDER BY l.subject_mailbox_id,l.message_id,l.received_at
    LOOP
      CONTINUE WHEN v_copy.outcome='discarded';
      -- quarantine_message resolves by mailbox and ID. Fail on ambiguity
      -- across partitions or if the resolved locator differs from our insert.
      SELECT m.received_at INTO STRICT v_received_at FROM public.messages m
       WHERE m.mailbox_id=v_copy.subject_mailbox_id AND m.id=v_copy.message_id;
      IF v_copy.outcome IS DISTINCT FROM 'delivered' OR v_received_at IS DISTINCT FROM v_copy.received_at THEN
        RAISE EXCEPTION 'Invalid SMTP quarantine locator' USING ERRCODE='BZ074';
      END IF;
      PERFORM public.quarantine_message(v_copy.message_id,v_copy.subject_mailbox_id,v_reason,'virus',p_condemned);
    END LOOP;
  END IF;
  RETURN QUERY SELECT v_result.message_id,v_result.subject_user_id,
    v_result.subject_mailbox_id,v_result.publication_enrolled,v_result.outcome,
    v_result.received_at,v_result.delivery_evidence;
END $$;

-- Source: sql/reducers/send.sql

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
  v_sent_bytes    BIGINT;
  v_sent_exists   BOOLEAN := TRUE;
  v_smtp          boolean := NULLIF(current_setting('app.smtp_submission_phase',true),'') IS NOT NULL;
  v_transfer jsonb := CASE
    WHEN v_smtp AND p_user_id IS NOT NULL AND public.rls_caller_is_privileged() THEN
      NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb END;
  v_requires_binarymime boolean := v_transfer IS NOT NULL AND v_transfer =
    jsonb_build_object('xid',pg_current_xact_id_if_assigned()::text,'raw_ref',p_raw_ref,
                       'message_id',p_message_id,'requires_binarymime',true);
  -- Only worker-generated vacation sends enter the scoped evidence collector.
  -- From remains the verified mailbox address for the message itself.
  v_vacation      boolean := p_user_id IS NULL AND
                             current_setting('app.smtp_vacation_creates',true) IS NOT DISTINCT FROM '[]';
  v_envelope_from text;
  v_delivery      jsonb;
  v_creates       jsonb := '[]';
  v_sent_at       timestamptz;
  v_discard_rule_id bigint;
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
  IF v_smtp THEN
    IF p_user_id IS NOT NULL THEN
      PERFORM public.mail_submit_identity(p_user_id,p_mailbox_id,p_from_addr,NULL,true);
    ELSE
      -- A nested vacation send has no actor and must reuse the reservation.
      PERFORM public.smtp_submission_assert_target(
        (SELECT domain_id FROM public.mailboxes WHERE id=p_mailbox_id AND email=p_from_addr),
        p_mailbox_id);
    END IF;
  ELSE
    IF p_user_id IS NOT NULL THEN
      PERFORM 1 FROM public.users WHERE id=p_user_id AND enabled FOR SHARE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'User unavailable' USING ERRCODE='BZ002';
      END IF;
    END IF;
    PERFORM 1 FROM mailboxes mb WHERE mb.id=p_mailbox_id
       OR (mb.user_id=p_user_id AND mb.is_primary) ORDER BY mb.id FOR UPDATE;
  END IF;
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
  v_envelope_from := CASE WHEN v_vacation THEN '' ELSE p_from_addr END;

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
  IF p_size_bytes IS NULL OR p_size_bytes < 0 THEN
    RAISE EXCEPTION 'Invalid message size' USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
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

  IF v_smtp AND v_parent_id IS NOT NULL THEN
    PERFORM 1 FROM public.messages m WHERE m.mailbox_id=p_mailbox_id
      AND m.id=v_parent_id AND m.received_at=v_parent_at AND NOT m.is_deleted
      ORDER BY m.mailbox_id,m.id,m.received_at FOR UPDATE NOWAIT;
    IF NOT FOUND THEN
      RAISE serialization_failure USING MESSAGE='SMTP reply parent changed';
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
                'suppress_vacation', current_setting('app.skip_vacation',true) IS NOT DISTINCT FROM 'true',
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
              ) || CASE WHEN v_smtp THEN jsonb_build_object('requires_binarymime',v_requires_binarymime)
                        ELSE '{}'::jsonb END,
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
      IF NOT p_is_encrypted AND NOT v_vacation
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
  RETURNING id, size_bytes, received_at INTO v_message_id, v_sent_bytes, v_sent_at;

  -- 4a. Add Sent tag (trigger handles location exclusivity and counters)
  PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Sent', p_mailbox_id, 'send', TRUE);

  -- 5. Run outbound admin transport rules (DLP, disclaimers, BCC archive).
  -- Runs AFTER the Sent insert but within the same transaction. A DLP RAISE
  -- EXCEPTION rolls back the entire submission (Sent insert + quota bump +
  -- queue insert) — the user never sees a sent copy that never actually went out.
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    -- Identical submissions in one transaction also share received_at.
    -- Bind only this new Sent row while its rules run, even on discard.
    IF v_requires_binarymime THEN
      PERFORM set_config('app.smtp_submission_transfer',(v_transfer || jsonb_build_object(
        'rule_target',jsonb_build_array(p_mailbox_id,v_message_id,v_sent_at)))::text,true);
    END IF;
    v_discard_rule_id := public.apply_rules_result(
      v_message_id, v_sent_at, p_mailbox_id, 'outbound', FALSE, NULL, NULL, NULL);
    IF v_requires_binarymime THEN
      PERFORM set_config('app.smtp_submission_transfer',v_transfer::text,true);
    END IF;
    PERFORM set_config('statement_timeout', COALESCE(NULLIF(v_prev_timeout, ''), '0'), true);

    -- 5.2 Re-read rule-mutated recipient/body columns. apply_action has no
    -- return channel back into this function's locals — a bcc/append_footer/
    -- redirect rule action (rule_engine.sql) UPDATEs the Sent-copy `messages`
    -- row directly. The recipient/content resolution below (steps 6-8) must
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
    IF NOT FOUND THEN
      -- A discard action removed the copy before it consumed storage.
      v_sent_exists := FALSE;
      v_sent_bytes := 0;
    END IF;
  END IF;

  IF v_smtp OR v_vacation THEN
    IF v_sent_exists IS DISTINCT FROM (v_discard_rule_id IS NULL) THEN
      RAISE serialization_failure USING MESSAGE='SMTP Sent result and message presence disagree';
    END IF;
    IF v_sent_exists AND v_vacation THEN
      v_creates := jsonb_build_array(jsonb_build_object(
        'mailbox_id',p_mailbox_id,'message_id',v_message_id,'received_at',v_sent_at));
    END IF;
    IF v_sent_exists AND v_smtp THEN
      PERFORM set_config('app.smtp_submission_creates',
        (current_setting('app.smtp_submission_creates')::jsonb || jsonb_build_object(
          'mailbox_id',p_mailbox_id,'message_id',v_message_id,'received_at',v_sent_at))::text,true);
    END IF;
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

  -- 5b. Charge once before local delivery. The quota trigger evaluates the
  -- send and storage thresholds against the same projected mailbox usage.
  UPDATE public.mailboxes
     SET used_bytes = used_bytes + v_sent_bytes,
         sending_sent_today = sending_sent_today + 1
   WHERE id = p_mailbox_id AND enabled
     AND user_id IS NOT DISTINCT FROM v_mailbox.user_id
     AND v_sent_bytes BETWEEN 0 AND quota_bytes - used_bytes;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Destination quota exceeded'
      USING ERRCODE = 'BZ004', HINT = jsonb_build_object('type', 'sending_quota_exceeded', 'mailbox_id', p_mailbox_id)::TEXT;
  END IF;

  -- 5c. Tag retention.
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true' AND v_sent_exists THEN
    PERFORM tag_retention(v_message_id, now()::TIMESTAMPTZ, p_mailbox_id);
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

  -- The journal stores one envelope_to per row. Use the same post-rule
  -- recipients as delivery, including Bcc-only submissions.
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    PERFORM public.journal_if_policy_matches(
      p_message_id, v_envelope_from, r.addr, p_raw_ref, v_mailbox.domain_id, 'outbound'
    ) FROM unnest(v_rcpts) AS r(addr);
  END IF;

  -- 7. Deliver locally with an explicit verified reverse path.
  --    We build a separate array of external recipients for the outbound queue.
  DECLARE
    v_external_rcpts TEXT[] := ARRAY[]::TEXT[];
    v_local_delivered BOOLEAN := FALSE;
  BEGIN
    FOREACH v_rcpt IN ARRAY v_rcpts
    LOOP
      v_domain := split_part(v_rcpt, '@', 2);
      SELECT EXISTS(SELECT 1 FROM domains WHERE lower(name) = lower(v_domain) AND is_local)
      INTO v_is_local;

      IF v_is_local THEN
        -- p_body_text/p_body_html are passed as the CLEARTEXT for the recipient's
        -- in-deliver scanning; deliver() nulls them for storage when p_is_encrypted.
        v_delivery := public.mail_deliver_attributed_v3(NULL,NULL,p_raw_ref,p_message_id,
          p_from_addr, (SELECT display_name FROM users WHERE id = p_user_id),
          v_rcpt,
          p_to_addrs, p_cc_addrs, '[]'::JSONB,
          p_subject, p_in_reply_to, p_references_hdr,
          p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, now(),
          'pass',NULL,NULL,0::real,NULL,NULL,NULL,false,NULL,false,0,NULL,NULL,NULL,NULL,NULL,
          p_is_encrypted,p_source_message_id,p_source_received_at,p_mailbox_id,NULL,
          CASE WHEN p_user_id IS NOT NULL THEN v_envelope_from END);
        -- A group can expand to zero or more delivered and discarded copies.
        v_local_delivered := v_local_delivered
          OR v_delivery @> '{"outcome":"delivered"}'::jsonb
          OR v_delivery @> '{"leaves":[{"outcome":"delivered"}]}'::jsonb;
        IF v_vacation THEN
          SELECT v_creates || COALESCE(jsonb_agg(jsonb_build_object(
            'mailbox_id',leaf->'subject_mailbox_id','message_id',leaf->'message_id',
            'received_at',leaf->'received_at')),'[]'::jsonb) INTO v_creates
          FROM jsonb_array_elements(COALESCE(v_delivery->'leaves',jsonb_build_array(v_delivery))) leaf
          WHERE leaf->>'outcome'='delivered';
        END IF;
        PERFORM set_config('statement_timeout', COALESCE(NULLIF(v_prev_timeout, ''), '0'), true);
      ELSE
        v_external_rcpts := array_append(v_external_rcpts, v_rcpt);
      END IF;
    END LOOP;

    -- 8. Queue only external recipients for outbound SMTP delivery
    IF array_length(v_external_rcpts, 1) > 0 THEN
      IF p_send_at IS NULL OR p_send_at <= now() THEN
        INSERT INTO outbound_queue_hot
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk,
           requires_binarymime)
        VALUES
          (p_message_id, v_envelope_from, v_external_rcpts, p_raw_ref, 'pending', now(), p_mailbox_id, v_message_id,
           v_requires_binarymime);
      ELSE
        INSERT INTO outbound_queue
          (message_id, from_addr, rcpt_addrs, raw_ref, status, next_attempt_at, mailbox_id, message_pk,
           requires_binarymime)
        VALUES
          (p_message_id, v_envelope_from, v_external_rcpts, p_raw_ref, 'deferred', p_send_at, p_mailbox_id, v_message_id,
           v_requires_binarymime);
      END IF;
    END IF;
    -- 9. Undo cannot retract a local copy, even while SMTP is deferred.
    -- A local-only send still has no undoable queue row.
    IF cardinality(v_rcpts) > 0 AND
       (p_send_at IS NULL OR p_send_at <= now() OR cardinality(v_external_rcpts) = 0
        OR v_local_delivered) THEN
      UPDATE public.messages SET submission_handed_off = true
       WHERE mailbox_id = p_mailbox_id AND id = v_message_id AND received_at = now();
      IF v_parent_id IS NOT NULL THEN
        PERFORM public.rule_rescue(p_mailbox_id, v_parent_id, v_parent_at, 'reply', p_user_id);
      END IF;
    END IF;
  END;

  -- 10. Notify clients: precise 'created' journal row for the Sent copy
  --     (offline #3, T8) + tag state bump + push on tag:{mailbox_id}.
  IF v_sent_exists THEN
    PERFORM notify_state_change(p_mailbox_id, v_sent_folder, v_message_id, 'created');
  END IF;
  IF v_vacation THEN
    PERFORM set_config('app.smtp_vacation_creates',v_creates::text,true);
  END IF;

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
  v_smtp boolean := NULLIF(current_setting('app.smtp_submission_phase',true),'') IS NOT NULL;
  v_requires_binarymime boolean := CASE
    WHEN v_smtp AND p_user_id IS NOT NULL AND public.rls_caller_is_privileged() THEN
      NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb IS NOT DISTINCT FROM
        jsonb_build_object('xid',pg_current_xact_id_if_assigned()::text,'raw_ref',p_raw_ref,
                           'message_id',p_message_id,'requires_binarymime',true)
    ELSE false END;
  v_smtp_plan jsonb;
  v_smtp_envelope jsonb;
  v_sender_alias jsonb;
  v_auto_bcc text;
  v_approved_payload jsonb;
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
  IF v_smtp AND v_delegated THEN
    v_smtp_plan := NULLIF(current_setting('app.smtp_submission_reservation',true),'')::jsonb;
    v_smtp_envelope := NULLIF(current_setting('app.webhook_envelope_rcpts',true),'')::jsonb;
    v_sender_alias := v_smtp_plan->'sender_alias';
    -- Custom settings cannot supply a copy destination. Recheck the
    -- selected alias and its route under the complete reservation.
    IF jsonb_typeof(v_sender_alias) IS DISTINCT FROM 'object'
       OR v_smtp_plan IS DISTINCT FROM public.smtp_submission_plan(
            p_user_id,p_mailbox_id,p_from_addr,p_mode,v_smtp_plan->'envelope')
       OR (NOT v_approved AND v_smtp_envelope IS DISTINCT FROM v_smtp_plan->'envelope') THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission routing changed';
    END IF;
    IF v_approved THEN
      -- This is the same immutable row locked by the deciding worker.
      -- No pre-upgrade hold can establish which sender alias was selected
      -- or whether it had a blind destination when the request was made.
      SELECT a.payload INTO v_approved_payload FROM public.approval_requests a
       WHERE a.id=NULLIF(current_setting('app.mail_approval_request_id',true),'')::bigint
         AND a.consumer_type='mail.external_send' AND a.status='approved'
         AND a.requester_user_id=p_user_id AND a.payload->>'p_mailbox_id'=p_mailbox_id::text
         AND a.payload->>'p_webhook_origin'='smtp_submission'
         AND a.payload->'p_webhook_envelope_rcpts'=v_smtp_envelope
         AND a.payload->'authority'=v_identity AND a.payload->'evidence'=p_context;
      IF NOT FOUND OR p_context->'sender_alias' IS DISTINCT FROM v_sender_alias
         OR p_context->'to_addrs' IS DISTINCT FROM p_to_addrs
         OR p_context->'cc_addrs' IS DISTINCT FROM p_cc_addrs
         OR p_context->'bcc_addrs' IS DISTINCT FROM p_bcc_addrs THEN
        RAISE EXCEPTION 'Sender copy authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_dlp_attachments := NULLIF(v_approved_payload->'dlp_attachments','null'::jsonb);
    END IF;
    -- Preserve visibility when an explicit RCPT already covers the copy.
    -- Configured copies use the routing expansion budget, never a client
    -- RCPT slot or an extra externally visible publication ordinal.
    v_auto_bcc := v_sender_alias->>'target';
    IF EXISTS (SELECT FROM jsonb_array_elements(v_smtp_plan->'recipients') r WHERE r->>'email'=v_auto_bcc) THEN
      v_auto_bcc := NULL;
    END IF;
    IF v_approved AND v_auto_bcc IS NOT NULL AND
       (p_context#>'{effective,bcc_addrs}' @> jsonb_build_array(jsonb_build_object('email',v_auto_bcc))) IS NOT TRUE THEN
      RAISE EXCEPTION 'Sender copy was not approved' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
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
  -- The worker pins the personal selector at submission. A future
  -- approval reuses it even if the same address now has a new alias ID.
  -- Keep this display metadata outside the authority compared at dispatch.
  IF v_future AND NOT v_delegated AND NOT v_smtp
     AND current_setting('app.webhook_origin',true) = 'jmap_submission'
     AND p_context->'authority' = v_identity
     AND jsonb_typeof(p_context->'jmap_identity_id') = 'string' THEN
    v_evidence := v_evidence || jsonb_build_object('jmap_identity_id',p_context->'jmap_identity_id');
  END IF;
  IF v_sender_alias IS NOT NULL THEN
    v_evidence := v_evidence || jsonb_build_object('sender_alias',v_sender_alias);
  END IF;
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
  -- Even an unencrypted owner approval must still name the reviewed draft.
  IF v_approved AND p_source_message_id IS NOT NULL AND (
       v_evidence->>'source_fingerprint' IS NULL
       OR v_evidence->>'source_fingerprint' IS DISTINCT FROM p_context->>'source_fingerprint') THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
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
  -- Keep the explicit, bounded lists for approval reservation. The selected
  -- copy participates in transport, policy and the immutable effective list.
  IF v_auto_bcc IS NOT NULL THEN
    v_snapshot := jsonb_set(v_snapshot,'{bcc_addrs}',
      (v_snapshot->'bcc_addrs') || jsonb_build_array(jsonb_build_object('email',v_auto_bcc)));
  END IF;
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
  IF v_smtp THEN
    IF v_requires_binarymime AND v_snapshot->>'raw_ref' IS DISTINCT FROM v_original_raw THEN
      RAISE serialization_failure USING MESSAGE='Prepared SMTP binary object changed';
    END IF;
    -- Effective recipients on older encrypted holds may lack optional lists.
    v_snapshot := v_snapshot || jsonb_build_object(
      'to_addrs',COALESCE(NULLIF(v_snapshot->'to_addrs','null'::jsonb),'[]'::jsonb),
      'cc_addrs',COALESCE(NULLIF(v_snapshot->'cc_addrs','null'::jsonb),'[]'::jsonb),
      'bcc_addrs',COALESCE(NULLIF(v_snapshot->'bcc_addrs','null'::jsonb),'[]'::jsonb));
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
  -- Transport may have changed the recipients. Recompute SMTP keys with
  -- the same local-domain rule as reservation, including approval replay.
  -- Keep malformed addresses intact for the validation below.
  WITH addresses AS (
    SELECT btrim(r->>'email') AS email,n
      FROM jsonb_array_elements(p_to_addrs||p_cc_addrs||p_bcc_addrs) WITH ORDINALITY t(r,n)
  ), recipients AS (
    SELECT CASE WHEN NOT v_smtp OR d.is_local THEN lower(a.email)
                ELSE left(a.email,-length(split_part(a.email,'@',-1)))||lower(split_part(a.email,'@',-1))
           END AS addr,min(n) AS ord
      FROM addresses a LEFT JOIN public.domains d
        ON v_smtp AND d.is_local AND lower(d.name)=lower(split_part(a.email,'@',-1))
     GROUP BY 1
  )
  SELECT array_agg(addr ORDER BY ord) INTO v_rcpts FROM recipients;
  IF COALESCE(cardinality(v_rcpts),0)=0 OR EXISTS (SELECT 1 FROM unnest(v_rcpts) addr
      WHERE addr IS NULL OR (addr !~ '^[^@[:space:]]+@[^@[:space:]]+$'
        AND (NOT v_smtp OR public.rule_forwarding_address_valid(to_jsonb(addr)) IS NOT TRUE))) THEN
    RAISE EXCEPTION 'Invalid recipients' USING ERRCODE='BZ301';
  END IF;
  IF v_policy IS DISTINCT FROM public.mail_policy_fingerprint(p_mailbox_id) THEN
    IF v_smtp THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission policy changed';
    END IF;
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
      -- A configured copy must neither bypass review of its own domain
      -- nor displace the review of a client recipient. Choose one winning
      -- policy by priority across those destinations. Other submissions
      -- retain their existing first-domain selection.
      WITH external_domains AS (
        SELECT DISTINCT split_part(addr,'@',-1) AS name
          FROM (
            SELECT jsonb_array_elements(p_to_addrs||p_cc_addrs||p_bcc_addrs)->>'email' AS addr
            UNION ALL SELECT jsonb_array_elements_text(v_snapshot->'forward')
          ) r
         WHERE r.addr IS NOT NULL AND NOT EXISTS (
           SELECT FROM public.domains d WHERE d.is_local AND lower(d.name)=lower(split_part(r.addr,'@',-1)))
         ORDER BY 1 LIMIT CASE WHEN v_sender_alias->>'target' IS NULL THEN 1 END
      )
      SELECT d.name,m.* INTO v_match
        FROM external_domains d
        CROSS JOIN LATERAL public.approval_match_policies('mail.external_send',
          jsonb_build_object('external',true,'recipient_domain',d.name)) m
        LEFT JOIN public.approval_policies ap ON ap.id=m.winner_policy_id AND ap.consumer_type='mail.external_send'
       ORDER BY m.required DESC,ap.priority,d.name LIMIT 1;
      IF FOUND THEN
        v_ext_domain := v_match.name;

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
                'suppress_vacation', current_setting('app.skip_vacation',true) IS NOT DISTINCT FROM 'true',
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
              ) || CASE WHEN v_smtp THEN jsonb_build_object('requires_binarymime',v_requires_binarymime)
                        ELSE '{}'::jsonb END,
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
    DELETE FROM public.message_tags mt USING public.tags t
      WHERE mt.message_id=v_id AND mt.received_at=p_source_received_at
        AND mt.tag_id=t.id AND t.mailbox_id=p_mailbox_id
        AND t.exclusive_group='snooze';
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
    IF v_smtp THEN
      -- Both copies use the handoff timestamp. Neither canonical choice
      -- alone proves which independent Sent messages were created.
      PERFORM set_config('app.smtp_submission_creates',
        (current_setting('app.smtp_submission_creates')::jsonb ||
          (SELECT jsonb_agg(jsonb_build_object('mailbox_id',c.mailbox_id,
             'message_id',c.message_id,'received_at',v_at) ORDER BY c.mailbox_id)
           FROM (VALUES (p_mailbox_id,(v_result->>'shared_message_id')::bigint),
                        ((v_identity->>'personal_mailbox_id')::bigint,
                         (v_result->>'delegate_message_id')::bigint)) c(mailbox_id,message_id)
           WHERE c.message_id IS NOT NULL))::text,true);
    END IF;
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
    -- Transport forwards are queued separately from the normal delivery loop.
    PERFORM public.journal_if_policy_matches(p_message_id,v_identity->>'wire_from',r.addr,
      v_snapshot->>'raw_ref',v_mailbox.domain_id,'outbound')
    FROM (
      SELECT unnest(v_rcpts) AS addr
      UNION ALL
      SELECT jsonb_array_elements_text(v_snapshot->'forward')
    ) r;
  END IF;
  FOREACH v_rcpt IN ARRAY v_rcpts LOOP
    v_ordinal := v_ordinal+1;
    IF EXISTS(SELECT 1 FROM public.domains WHERE lower(name)=split_part(v_rcpt,'@',-1) AND is_local) THEN
      PERFORM public.mail_deliver_attributed_v3(NULL,NULL,v_snapshot->>'raw_ref',p_message_id,
        v_identity->>'wire_from',v_identity->>'wire_from_name',v_rcpt,p_to_addrs,p_cc_addrs,'[]',
        p_subject,p_in_reply_to,p_references_hdr,v_snapshot->>'body_text',p_body_html,
        p_size_bytes,p_has_attachments,v_at,'pass',NULL,NULL,0::real,NULL,NULL,NULL,false,NULL,
        false,0,NULL,NULL,NULL,NULL,NULL,p_is_encrypted,COALESCE(p_source_message_id,v_id),
        COALESCE(p_source_received_at,v_at),CASE WHEN p_source_message_id IS NULL THEN v_dest ELSE p_mailbox_id END,
        v_identity->>'sender_addr',v_identity->>'envelope_from');
      PERFORM set_config('statement_timeout',COALESCE(NULLIF(v_prev_timeout,''),'0'),true);
    ELSE
      v_external := array_append(v_external,v_rcpt);
    END IF;
    IF NOT (v_smtp AND v_delegated) AND v_origin IN ('jmap_submission','scheduled_send','approval_replay','smtp_submission') THEN
      IF v_delegated THEN
        PERFORM public.webhook_mail_committed_publish(p_mailbox_id,v_dest,v_id,v_at,
          (v_result->>'handoff_id')::uuid,'mail.sent',v_origin,v_identity->>'envelope_from',v_rcpt,v_ordinal);
      ELSE
        PERFORM public.webhook_mail_committed_publish(v_id,'mail.sent',v_origin,v_identity->>'envelope_from',v_rcpt,v_ordinal);
      END IF;
    END IF;
  END LOOP;
  IF v_smtp AND v_delegated THEN
    -- Publish the authenticated envelope, including its original ordinals,
    -- as the owner wrapper does. Do not disclose an alias archive address.
    PERFORM public.webhook_mail_committed_publish(p_mailbox_id,v_dest,v_id,v_at,
      (v_result->>'handoff_id')::uuid,'mail.sent',v_origin,v_identity->>'envelope_from',r.addr,r.n::integer)
    FROM jsonb_array_elements_text(v_smtp_envelope) WITH ORDINALITY r(addr,n);
  END IF;
  IF cardinality(v_external)>0 THEN
    INSERT INTO public.outbound_queue_hot(message_id,from_addr,rcpt_addrs,raw_ref,status,next_attempt_at,
      mailbox_id,message_pk,dedup_key,requires_binarymime)
    VALUES(p_message_id,v_identity->>'envelope_from',v_external,v_snapshot->>'raw_ref',
      'pending',now(),v_dest,v_id,p_context->>'dedup_key',v_requires_binarymime);
  END IF;
  INSERT INTO public.outbound_queue(message_id,from_addr,rcpt_addrs,raw_ref,status,forward_unwrap_links,
    requires_binarymime)
    SELECT p_message_id,v_identity->>'envelope_from',ARRAY[value],v_snapshot->>'raw_ref','pending',true,
      v_requires_binarymime
      FROM jsonb_array_elements_text(v_snapshot->'forward');
  IF v_delegated AND (v_fire OR (v_approved AND p_context->>'submit_only'='true')) THEN
    IF v_mailbox.litigation_hold THEN
      -- The shared Sent copy is committed with this handoff. Soft-delete the
      -- source so recoverable_item_capture preserves it in Deletions.
      UPDATE public.messages SET is_deleted=true,deleted_at=v_at,scheduled_at=NULL
        WHERE mailbox_id=p_mailbox_id AND id=v_source.id AND received_at=v_source.received_at
          AND NOT held AND NOT is_deleted;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Submission conflicts with hold' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      DELETE FROM public.message_tags mt USING public.tags t
        WHERE mt.message_id=v_source.id AND mt.received_at=v_source.received_at
          AND mt.tag_id=t.id AND t.mailbox_id=p_mailbox_id;
      PERFORM public.notify_state_change(p_mailbox_id,NULL,v_source.id,'destroyed');
    ELSE
      PERFORM public.delete_draft_message(v_source.id,v_source.received_at,p_mailbox_id,true);
    END IF;
  ELSIF NOT v_delegated AND v_source.reply_parent_id IS NOT NULL AND NULLIF(v_source.in_reply_to,'') IS NOT NULL THEN
    PERFORM public.rule_rescue(p_mailbox_id,parent.id,parent.received_at,'reply',p_user_id)
      FROM public.verified_reply_parent(p_mailbox_id,v_source.reply_parent_id,
        v_source.reply_parent_received_at,v_source.in_reply_to) parent;
  END IF;
  IF v_policy IS DISTINCT FROM public.mail_policy_fingerprint(p_mailbox_id) THEN
    IF v_smtp THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission policy changed';
    END IF;
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  RETURN v_id;
END;
$$;

-- Source: sql/reducers/smtp_inbound_deliver.sql

CREATE OR REPLACE FUNCTION public.deliver_internal_v3(
  p_params jsonb, p_rcpt_addr text, p_held_group bigint, p_reverse_path text
)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  IF nullif(p_rcpt_addr,'') IS NULL OR p_params->>'p_rcpt_addr' IS DISTINCT FROM p_rcpt_addr THEN
    RAISE EXCEPTION 'SMTP recipient mismatch' USING ERRCODE='BZ301';
  END IF;
  RETURN public.mail_deliver_attributed_v3(p_held_group, NULL,
    p_params->>'p_raw_ref',
    p_params->>'p_message_id',
    p_params->>'p_from_addr',
    p_params->>'p_from_name',
    p_rcpt_addr,
    p_params->'p_to_addrs',
    p_params->'p_cc_addrs',
    p_params->'p_bcc_addrs',
    p_params->>'p_subject',
    p_params->>'p_in_reply_to',
    p_params->>'p_references_hdr',
    p_params->>'p_body_text',
    p_params->>'p_body_html',
    (p_params->>'p_size_bytes')::bigint,
    (p_params->>'p_has_attachments')::boolean,
    (p_params->>'p_sent_at')::timestamptz,
    p_params->>'p_spf_result',
    p_params->>'p_dkim_result',
    p_params->>'p_dmarc_result',
    (p_params->>'p_spam_score')::real,
    p_params->'p_spam_headers',
    p_params->>'p_vote_response',
    p_params->>'p_crypto_type',
    (p_params->>'p_is_external')::boolean,
    p_params->>'p_sender_display_name',
    (p_params->>'p_is_name_spoof')::boolean,
    0,
    p_params->>'p_list_id',
    p_params->>'p_smime_status',
    p_params->>'p_smime_signer_email',
    p_params->>'p_smime_signer_cn',
    p_params->>'p_smime_issuer_cn',
    FALSE, NULL, NULL, NULL, NULL,
    -- Only a checked manual submission may answer. Legacy holds without
    -- the verdict can still be delivered, with automatic replies suppressed.
    CASE WHEN p_params->'p_suppress_vacation'='false'::jsonb THEN p_reverse_path END);
END $$;

CREATE OR REPLACE FUNCTION public.deliver_internal_v2(p_params jsonb, p_rcpt_addr text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN public.deliver_internal_v3(p_params,p_rcpt_addr,NULL,NULL);
END $$;

CREATE OR REPLACE FUNCTION public.smtp_inbound_deliver_v2(
  p_params jsonb, p_envelope_from text, p_envelope_to text
) RETURNS TABLE(
  message_id bigint, subject_user_id bigint, subject_mailbox_id bigint,
  publication_enrolled boolean, outcome text, received_at timestamptz, delivery_evidence jsonb
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_leaf jsonb;
  v_publication record;
  v_survivor record;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='SMTP worker required';
  END IF;
  -- The reverse path is the separate SMTP argument. Ignore any claimed
  -- sender, reverse path or precomputed evidence in the metadata object.
  delivery_evidence := public.deliver_internal_v3(p_params,p_envelope_to,NULL,p_envelope_from);
  outcome := delivery_evidence->>'outcome';
  publication_enrolled := false;
  IF outcome = 'expanded' THEN
    RETURN NEXT;
    RETURN;
  END IF;
  IF outcome IS NULL OR outcome NOT IN ('delivered','discarded') THEN
    RAISE EXCEPTION 'Missing SMTP delivery outcome' USING ERRCODE='BZ301';
  END IF;
  v_leaf := delivery_evidence;
  delivery_evidence := jsonb_build_object('outcome',outcome,'envelope_to',p_envelope_to,
                                          'leaves',jsonb_build_array(v_leaf));
  subject_user_id := (v_leaf->>'subject_user_id')::bigint;
  subject_mailbox_id := (v_leaf->>'subject_mailbox_id')::bigint;
  IF outcome = 'discarded' THEN
    -- Only the authenticated rule result carries the destroyed locator.
    -- The surviving locator stays NULL, even for a user-owned proxy target.
    IF v_leaf#>>'{discard,rule_id}' IS NULL OR v_leaf#>>'{discard,message_id}' IS NULL
       OR v_leaf#>>'{discard,received_at}' IS NULL OR subject_mailbox_id IS NULL THEN
      RAISE EXCEPTION 'Missing SMTP discard evidence' USING ERRCODE='BZ301';
    END IF;
    RETURN NEXT;
    RETURN;
  END IF;

  message_id := (v_leaf->>'message_id')::bigint;
  received_at := (v_leaf->>'received_at')::timestamptz;
  -- The existing webhook helper looks up a message by ID. A duplicate
  -- across partitions in the same mailbox would make its result ambiguous.
  SELECT m.received_at, m.size_bytes INTO STRICT v_survivor
    FROM public.messages m
   WHERE m.id=smtp_inbound_deliver_v2.message_id
     AND m.mailbox_id=smtp_inbound_deliver_v2.subject_mailbox_id;
  IF v_survivor.received_at IS DISTINCT FROM received_at THEN
    RAISE EXCEPTION 'SMTP delivery locator mismatch' USING ERRCODE='BZ301';
  END IF;
  IF COALESCE(current_setting('app.skip_audit', true), '') <> 'true' THEN
    INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
    VALUES (subject_mailbox_id, NULL, 'message_delivered', message_id,
            jsonb_build_object('from',p_envelope_from,'rcpt',p_envelope_to,'size_bytes',v_survivor.size_bytes));
  END IF;

  SELECT * INTO STRICT v_publication FROM public.webhook_mail_committed_publish(
    message_id,'mail.received','smtp_inbound',p_envelope_from,p_envelope_to,1);
  -- Ownerless mailboxes deliberately have no webhook subject. For a user,
  -- verify even ON CONFLICT returned the correct publication and payload.
  IF v_publication.subject_mailbox_id IS DISTINCT FROM subject_mailbox_id
     OR v_publication.subject_user_id IS DISTINCT FROM subject_user_id
     OR v_publication.publication_enrolled IS DISTINCT FROM (subject_user_id IS NOT NULL)
     OR (subject_user_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM public.webhook_publications w
        WHERE w.event_id='mail-received-' || smtp_inbound_deliver_v2.message_id::text
          AND w.subject_user_id=smtp_inbound_deliver_v2.subject_user_id
          AND w.subject_mailbox_id=smtp_inbound_deliver_v2.subject_mailbox_id
          AND w.audience='mailbox' AND w.event_type='mail.received'
          AND w.payload=jsonb_build_object('from',p_envelope_from,'to',p_envelope_to)
     )) THEN
    RAISE EXCEPTION 'SMTP publication mismatch' USING ERRCODE='BZ301';
  END IF;
  publication_enrolled := v_publication.publication_enrolled;
  RETURN NEXT;
END $$;

-- Source: sql/reducers/smtp_outbound_claim.sql

CREATE OR REPLACE FUNCTION public.smtp_outbound_claim(
  p_queue_id bigint, p_mailbox_id bigint, p_attempt integer, p_version text
) RETURNS TABLE(raw_ref text, claim text)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_queue record;
BEGIN
  PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  -- A restored legacy row can surface after the upgrade quarantine. Its
  -- diagnostic is the remaining evidence of possible remote acceptance.
  UPDATE public.outbound_queue q SET status = CASE
       WHEN q.last_error IN ('reset by startup_recovery after crash','failed to mark delivered')
         OR q.last_error LIKE 'failed to mark delivered:%' THEN 'uncertain'
       ELSE 'sending' END
   WHERE q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND q.attempt_count = p_attempt AND q.xmin::text = p_version
     AND q.status IN ('pending','deferred') AND q.next_attempt_at <= now()
   RETURNING q.raw_ref, q.mailbox_id, q.attempt_count, q.status,
             cardinality(q.rcpt_addrs) AS recipients INTO v_queue;
  IF NOT FOUND THEN RETURN; END IF;
  IF v_queue.status = 'uncertain' THEN RETURN; END IF;
  IF v_queue.status <> 'sending' OR v_queue.attempt_count <> p_attempt OR
     v_queue.mailbox_id IS DISTINCT FROM p_mailbox_id THEN
    RAISE EXCEPTION 'Invalid SMTP claim transition'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;

  RETURN QUERY
    INSERT INTO public.smtp_outbound_claims AS c
      (queue_id, mailbox_id, attempt, lease_until, accepted)
    VALUES (p_queue_id, v_queue.mailbox_id, v_queue.attempt_count,
            clock_timestamp() + interval '5 minutes',
            array_fill(false, ARRAY[v_queue.recipients]))
    RETURNING v_queue.raw_ref, c.token::text;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing SMTP claim'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
END $$;

-- Source: sql/reducers/smtp_outbound_progress.sql

CREATE OR REPLACE FUNCTION public.smtp_outbound_progress(
  p_queue_id bigint, p_mailbox_id bigint, p_attempt integer, p_claim text,
  p_action text, p_position integer, p_host text
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_size integer;
  v_accepted boolean[];
  v_in_flight integer;
  v_first_host text;
  v_lease_until timestamptz;
BEGIN
  SELECT cardinality(q.rcpt_addrs) INTO v_size
    FROM public.outbound_queue q
   WHERE q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND q.status = 'sending' AND q.attempt_count = p_attempt
   FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;

  SELECT c.accepted, c.in_flight, c.first_host, c.lease_until
    INTO v_accepted, v_in_flight, v_first_host, v_lease_until
    FROM public.smtp_outbound_claims c
   WHERE c.queue_id = p_queue_id AND c.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND c.attempt = p_attempt AND c.token::text = p_claim
   FOR UPDATE;
  IF NOT FOUND OR v_lease_until <= clock_timestamp() OR
     cardinality(v_accepted) <> v_size THEN RETURN false; END IF;

  IF p_action = 'renew' THEN
    IF p_position IS NOT NULL OR p_host IS NOT NULL THEN RETURN false; END IF;
  ELSIF p_position IS NULL OR p_position NOT BETWEEN 1 AND v_size OR
        v_accepted[p_position] IS DISTINCT FROM false THEN
    RETURN false;
  ELSIF p_action = 'begin' AND v_in_flight IS NULL AND p_host IS NULL THEN
    v_in_flight := p_position;
  ELSIF p_action = 'accepted' AND v_in_flight = p_position AND coalesce(p_host,'') <> '' THEN
    v_accepted[p_position] := true;
    v_first_host := coalesce(v_first_host, p_host);
    v_in_flight := NULL;
  ELSIF p_action IN ('refused','unsent') AND v_in_flight = p_position AND p_host IS NULL THEN
    v_in_flight := NULL;
  ELSE
    RETURN false;
  END IF;

  -- A function-level SET would be restored before COMMIT. Keep the WAL
  -- flush request through the enclosing transaction, including autocommit.
  PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  UPDATE public.smtp_outbound_claims c
     SET lease_until = clock_timestamp() + interval '5 minutes',
         in_flight = v_in_flight, accepted = v_accepted, first_host = v_first_host
   WHERE c.queue_id = p_queue_id AND c.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND c.attempt = p_attempt AND c.token::text = p_claim AND c.lease_until > clock_timestamp();
  RETURN FOUND;
END $$;

-- Source: sql/reducers/smtp_outbound_settle.sql

CREATE OR REPLACE FUNCTION public.smtp_outbound_settle(
  p_queue_id bigint,
  p_mailbox_id bigint,
  p_attempt integer,
  p_claim text,
  p_accepted boolean[],
  p_first_host text,
  p_error text
) RETURNS uuid LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_queue record;
  v_operation uuid;
  v_attempt integer;
  v_total integer;
  v_delivered integer;
  v_first text;
  v_remaining text[];
  v_status text;
  v_accepted boolean[];
  v_first_host text;
  v_in_flight integer;
  v_error text := p_error;
BEGIN
  -- Only a failure before the claim exists may use the selected xmin.
  -- A sending row always needs the live, independently generated token.
  SELECT q.status, q.rcpt_addrs, q.message_id, q.from_addr
    INTO v_queue FROM public.outbound_queue q
   WHERE q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND q.attempt_count = p_attempt
     AND (q.status = 'sending' OR
          (q.status IN ('pending', 'deferred') AND q.next_attempt_at <= now()
           AND coalesce(q.last_error,'') NOT IN ('reset by startup_recovery after crash','failed to mark delivered')
           AND coalesce(q.last_error,'') NOT LIKE 'failed to mark delivered:%'
           AND q.xmin::text = p_claim AND NOT (true = ANY(p_accepted))))
   FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF v_queue.status = 'sending' THEN
    SELECT c.accepted, c.first_host, c.in_flight
      INTO v_accepted, v_first_host, v_in_flight
      FROM public.smtp_outbound_claims c
     WHERE c.queue_id = p_queue_id AND c.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
       AND c.attempt = p_attempt AND c.token::text = p_claim
       AND c.lease_until > clock_timestamp()
     FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
  END IF;

  v_total := cardinality(v_queue.rcpt_addrs);
  IF cardinality(p_accepted) IS DISTINCT FROM v_total OR
     (v_total > 0 AND (array_ndims(p_accepted) <> 1 OR array_lower(p_accepted,1) <> 1)) THEN
    RAISE EXCEPTION 'Invalid SMTP settlement shape'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
  IF array_position(p_accepted,NULL) IS NOT NULL OR
     ((true = ANY(p_accepted)) <> (coalesce(p_first_host,'') <> '')) OR
     ((v_total = 0 OR false = ANY(p_accepted)) <> (coalesce(p_error,'') <> '')) OR
     (v_queue.status = 'sending' AND
      (p_accepted IS DISTINCT FROM v_accepted OR p_first_host IS DISTINCT FROM v_first_host)) THEN
    RAISE EXCEPTION 'Invalid SMTP settlement'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;

  SELECT count(*) FILTER (WHERE accepted),
         (array_agg(address ORDER BY ordinal) FILTER (WHERE accepted))[1],
         array_agg(address ORDER BY ordinal) FILTER (WHERE NOT accepted)
    INTO v_delivered, v_first, v_remaining
    FROM unnest(v_queue.rcpt_addrs, p_accepted) WITH ORDINALITY AS r(address, accepted, ordinal);
  v_attempt := p_attempt + 1;
  v_status := CASE WHEN v_in_flight IS NOT NULL THEN 'uncertain'
                   WHEN v_delivered > 0 AND v_delivered = v_total THEN 'delivered'
                   WHEN v_attempt >= 20 THEN 'bounced' ELSE 'deferred' END;
  IF v_status = 'uncertain' THEN
    -- Identify the ambiguous position in the *remaining* ordered vector.
    -- Never report a bounce or schedule replay of this envelope.
    v_error := format('SMTP delivery uncertain at remaining recipient %s. Manual reconciliation required.',
        v_in_flight - cardinality(array_positions(v_accepted[1:v_in_flight], true)));
  END IF;

  PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  IF v_queue.status = 'sending' THEN
    DELETE FROM public.smtp_outbound_claims c
     WHERE c.queue_id = p_queue_id AND c.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
       AND c.attempt = p_attempt AND c.token::text = p_claim AND c.lease_until > clock_timestamp();
    IF NOT FOUND THEN RETURN NULL; END IF;
  END IF;

  UPDATE public.outbound_queue q
     SET status = v_status, attempt_count = v_attempt,
         rcpt_addrs = coalesce(v_remaining, q.rcpt_addrs),
         delivered_at = CASE WHEN v_status = 'delivered' THEN now() END,
         last_error = v_error,
         next_attempt_at = CASE WHEN v_status IN ('delivered','uncertain') THEN q.next_attempt_at
           ELSE now() + make_interval(mins => CASE WHEN v_attempt >= 10 THEN 1440
                     WHEN v_attempt >= 5 THEN 240 WHEN v_attempt >= 2 THEN 15 ELSE 1 END) END
   WHERE q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
     AND q.status = v_queue.status AND q.attempt_count = p_attempt;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing SMTP queue transition'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;

  IF v_status = 'bounced' AND coalesce(v_remaining[1],'') <> '' THEN
    INSERT INTO public.message_trace(message_id, event, from_addr, rcpt_addr, details)
    VALUES (v_queue.message_id, 'bounced', v_queue.from_addr, v_remaining[1],
            jsonb_build_object('error', p_error));
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Missing SMTP bounce trace'
        USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
    END IF;
  END IF;

  IF v_delivered = 0 THEN RETURN NULL; END IF;

  INSERT INTO public.message_trace(message_id, event, from_addr, rcpt_addr, remote_host, details)
  VALUES (v_queue.message_id, 'delivered', v_queue.from_addr, v_first, p_first_host,
          jsonb_build_object('delivered', v_delivered, 'total', v_total));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing SMTP delivery trace'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
  v_operation := substr(encode(sha256(convert_to(
      format('setjoin-smtp-outbound:%s:%s:%s', p_queue_id, v_attempt, p_claim),
      'UTF8')), 'hex'), 1, 32)::uuid;
  INSERT INTO public.rust_operation_receipts(operation_id, family, command)
  VALUES (v_operation, 'smtp', 'outbound');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Missing SMTP settlement receipt'
      USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
  END IF;
  RETURN v_operation;
END $$;

-- Source: sql/reducers/smtp_outbound_recover.sql

CREATE OR REPLACE FUNCTION public.smtp_outbound_recover(
  p_queue_id bigint, p_mailbox_id bigint, p_attempt integer, p_claim text
) RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_sweep boolean := p_queue_id IS NULL;
  v_queue record;
  v_claim record;
  v_recovered integer := 0;
  v_operation uuid;
BEGIN
  IF v_sweep AND (p_mailbox_id IS NOT NULL OR p_attempt IS NOT NULL OR p_claim IS NOT NULL) THEN
    RETURN 0;
  END IF;
  PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  FOR v_queue IN
    SELECT q.id, q.mailbox_id, q.attempt_count, q.status, q.last_error
      FROM public.outbound_queue q
      LEFT JOIN public.smtp_outbound_claims c ON c.queue_id = q.id
     WHERE (q.status = 'sending' AND
             ((v_sweep AND (c.queue_id IS NULL OR c.lease_until <= statement_timestamp()))
              OR (q.id = p_queue_id AND q.mailbox_id IS NOT DISTINCT FROM p_mailbox_id
                  AND q.attempt_count = p_attempt AND c.token::text = p_claim)))
        OR (v_sweep AND q.status IN ('pending','deferred')
            AND (q.last_error IN ('reset by startup_recovery after crash','failed to mark delivered')
                 OR q.last_error LIKE 'failed to mark delivered:%'))
     ORDER BY q.queued_at, q.id LIMIT 32
     FOR UPDATE OF q SKIP LOCKED
  LOOP
    IF v_queue.status <> 'sending' THEN
      -- An older gateway may already have reset or deferred an accepted
      -- envelope. Keep its diagnostic, attempt and original retry timestamp.
      UPDATE public.outbound_queue q SET status = 'uncertain'
       WHERE q.id = v_queue.id AND q.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
         AND q.status = v_queue.status AND q.attempt_count = v_queue.attempt_count
         AND q.last_error IS NOT DISTINCT FROM v_queue.last_error;
      IF FOUND THEN v_recovered := v_recovered + 1; END IF;
      CONTINUE;
    END IF;
    -- A renewal can commit between the candidate scan and the queue lock.
    -- Re-read the lease under that lock, in the same order as the sender.
    SELECT c.mailbox_id, c.attempt, c.token, c.lease_until, c.accepted, c.first_host, c.in_flight
      INTO v_claim FROM public.smtp_outbound_claims c WHERE c.queue_id = v_queue.id
      FOR UPDATE;
    IF NOT v_sweep AND (NOT FOUND OR v_claim.token::text IS DISTINCT FROM p_claim OR
                        v_claim.lease_until <= clock_timestamp() OR
                        v_claim.mailbox_id IS DISTINCT FROM p_mailbox_id OR
                        v_claim.attempt IS DISTINCT FROM p_attempt) THEN
      CONTINUE;
    END IF;
    IF v_sweep AND FOUND AND v_claim.lease_until > clock_timestamp() THEN CONTINUE; END IF;

    IF NOT FOUND OR v_claim.mailbox_id IS DISTINCT FROM v_queue.mailbox_id OR
       v_claim.attempt IS DISTINCT FROM v_queue.attempt_count THEN
      -- A pre-upgrade sender left no evidence about the last DATA reply.
      -- A changed mailbox or attempt also invalidates the old authority.
      UPDATE public.outbound_queue q
         SET status = 'uncertain',
             last_error = coalesce(nullif(q.last_error,''),
               'SMTP delivery uncertain without a matching claim. Manual reconciliation required.')
       WHERE q.id = v_queue.id AND q.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
         AND q.attempt_count = v_queue.attempt_count AND q.status = 'sending';
      IF FOUND THEN v_recovered := v_recovered + 1; END IF;
      CONTINUE;
    END IF;

    IF v_claim.in_flight IS NULL AND NOT (true = ANY(v_claim.accepted)) THEN
      -- A pre-transfer cancellation has spent no delivery attempt.
      DELETE FROM public.smtp_outbound_claims c
       WHERE c.queue_id = v_queue.id AND c.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
         AND c.token = v_claim.token AND c.attempt = v_queue.attempt_count;
      IF NOT FOUND THEN CONTINUE; END IF;
      UPDATE public.outbound_queue q
         SET status = 'pending', next_attempt_at = now(),
             last_error = 'SMTP claim released before acceptance'
       WHERE q.id = v_queue.id AND q.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
         AND q.attempt_count = v_queue.attempt_count AND q.status = 'sending';
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Missing SMTP recovery transition'
          USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
      END IF;
    ELSE
      -- The expired lease can only be consumed inside this locked transaction.
      -- Never publish a renewed token to the old sender.
      IF v_sweep THEN
        UPDATE public.smtp_outbound_claims c
           SET lease_until = clock_timestamp() + interval '5 minutes'
         WHERE c.queue_id = v_queue.id AND c.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
           AND c.token = v_claim.token AND c.attempt = v_queue.attempt_count
           AND c.lease_until <= clock_timestamp();
        IF NOT FOUND THEN CONTINUE; END IF;
      END IF;
      v_operation := public.smtp_outbound_settle(
        v_queue.id, v_queue.mailbox_id, v_queue.attempt_count, v_claim.token::text,
        v_claim.accepted, v_claim.first_host,
        CASE WHEN false = ANY(v_claim.accepted) THEN 'SMTP worker interrupted during delivery' END);
      IF (true = ANY(v_claim.accepted) AND v_operation IS NULL) OR EXISTS (
        SELECT 1 FROM public.smtp_outbound_claims c
         WHERE c.queue_id = v_queue.id AND c.mailbox_id IS NOT DISTINCT FROM v_queue.mailbox_id
           AND c.token = v_claim.token AND c.attempt = v_queue.attempt_count
      ) THEN
        RAISE EXCEPTION 'Incomplete SMTP recovery'
          USING ERRCODE = 'BZ301', HINT = '{"type":"invalidArguments"}';
      END IF;
    END IF;
    v_recovered := v_recovered + 1;
  END LOOP;
  RETURN v_recovered;
END $$;

-- Source: sql/reducers/smtp_submission_reserve.sql

CREATE OR REPLACE FUNCTION public.smtp_submission_plan(
  p_user_id bigint, p_mailbox_id bigint, p_selector text, p_mode text, p_envelope jsonb
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_identity jsonb;
  v_policy text;
  v_recipients jsonb;
  v_sender_mailbox bigint;
  v_alias jsonb;
  v_auto_bcc text;
  v_auto_route jsonb;
  v_routes jsonb;
  v_targets jsonb;
  v_bad boolean;
  v_vacation boolean := current_setting('app.skip_vacation',true) IS DISTINCT FROM 'true';
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE insufficient_privilege USING MESSAGE='SMTP worker required';
  END IF;
  IF jsonb_typeof(p_envelope) IS DISTINCT FROM 'array' OR p_envelope='[]' THEN
    RAISE EXCEPTION 'Invalid envelope' USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;
  IF octet_length(p_selector)>4096 OR jsonb_array_length(p_envelope)>1000 OR EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_envelope) r(addr)
    WHERE jsonb_typeof(addr)<>'string' OR octet_length(addr #>> '{}')>4096
       OR btrim(addr #>> '{}') !~ '^[^@[:space:][:cntrl:]]+@[^@[:space:][:cntrl:]]+$'
  ) THEN
    RAISE EXCEPTION 'Invalid recipients' USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,p_selector,p_mode,false);
  SELECT public.mail_sent_policy(m,v_identity->>'mode') INTO STRICT v_policy
    FROM public.mailboxes m WHERE m.id=p_mailbox_id;

  -- RFC 5321 section 2.4. Only a local domain authorizes treating its
  -- mailbox names as case-insensitive. Both wrappers use these same keys
  -- for matching visible headers. Keep every original ordinal separately.
  WITH addresses AS (
    SELECT btrim(value) AS addr,n FROM jsonb_array_elements_text(p_envelope) WITH ORDINALITY r(value,n)
  ), recipients AS (
    SELECT CASE WHEN d.is_local THEN lower(addr)
                ELSE split_part(addr,'@',1)||'@'||lower(split_part(addr,'@',2)) END AS email,
           d.is_local IS TRUE AS is_local,min(n) AS ord
      FROM addresses LEFT JOIN public.domains d ON d.is_local AND lower(d.name)=lower(split_part(addr,'@',2))
     GROUP BY 1,2
  )
  SELECT jsonb_agg(to_jsonb(r) ORDER BY ord) INTO v_recipients FROM recipients r;

  -- The shared From on behalf of a delegate is not the selected identity.
  -- Resolve the selector only on the mailbox authorized for this mode.
  -- A missing alias and an alias without a copy policy are distinct facts.
  v_sender_mailbox := CASE WHEN v_identity->>'mode'='send_on_behalf'
    THEN (v_identity->>'personal_mailbox_id')::bigint ELSE p_mailbox_id END;
  IF v_identity->>'mode'<>'owner' THEN
    SELECT jsonb_build_object('mailbox_id',v_sender_mailbox,'selector',v_identity->>'authorized_from',
             'id',a.id,'email',a.email,'domain_id',a.domain_id),NULLIF(a.bcc_send,'')
      INTO v_alias,v_auto_bcc
      FROM (VALUES (v_sender_mailbox)) s(id)
      LEFT JOIN public.aliases a ON a.mailbox_id=s.id AND lower(a.email)=v_identity->>'authorized_from';
    IF v_auto_bcc IS NOT NULL THEN
      IF public.rule_forwarding_address_valid(to_jsonb(v_auto_bcc)) IS NOT TRUE THEN
        RAISE EXCEPTION 'Invalid sender copy recipient' USING ERRCODE='BZ005';
      END IF;
      IF EXISTS (SELECT FROM public.domains d WHERE d.is_local AND lower(d.name)=lower(split_part(v_auto_bcc,'@',-1))) THEN
        v_auto_bcc := lower(v_auto_bcc);
      ELSE
        v_auto_bcc := left(v_auto_bcc,-length(split_part(v_auto_bcc,'@',-1)))||lower(split_part(v_auto_bcc,'@',-1));
      END IF;
    END IF;
  END IF;

  -- Validate configured destinations using the same predicate as the
  -- transport evaluator. A forward_to creates a queue entry only.
  IF current_setting('app.skip_rules',true) IS DISTINCT FROM 'true' THEN
    IF (SELECT COALESCE(sum(n),0) FROM (
      SELECT greatest(1,jsonb_array_length(r.actions)) AS n FROM public.rules r
       WHERE r.enabled AND r.is_transport_rule AND r.run_on IN ('server','both')
       LIMIT 4097
    ) active)>4096 THEN
      RAISE serialization_failure USING MESSAGE='Unsupported SMTP routing expansion';
    END IF;
    IF EXISTS (
      SELECT FROM public.rules r CROSS JOIN LATERAL jsonb_array_elements(r.actions) a
       WHERE r.enabled AND r.is_transport_rule AND r.run_on IN ('server','both')
         AND a->>'type' IN ('bcc','redirect','forward_to')
         AND public.rule_forwarding_address_valid(a#>'{params,address}') IS NOT TRUE
    ) THEN
      RAISE EXCEPTION 'Invalid transport recipient' USING ERRCODE='BZ005';
    END IF;
  END IF;

  -- Conditions depend on MIME and previous actions. Reserve every possible
  -- transport destination, leaving actual condition evaluation to send().
  -- forward_to only queues a copy. Group members are delivered by primary
  -- address even when their domain would not pass the send-side local test.
  WITH RECURSIVE transport AS MATERIALIZED (
    SELECT DISTINCT lower(btrim(a#>>'{params,address}')) AS addr
      FROM public.rules r CROSS JOIN LATERAL jsonb_array_elements(r.actions) a
     WHERE current_setting('app.skip_rules',true) IS DISTINCT FROM 'true'
       AND r.enabled AND r.is_transport_rule AND r.run_on IN ('server','both')
       AND a->>'type' IN ('bcc','redirect')
  ), walk(mailbox_id,addr,sender,member,depth,vacation,domain_id,is_local,alias_id,via_group) AS (
    -- The seed represents submission, not delivery to the sending mailbox.
    SELECT p_mailbox_id, NULL::text, lower(v_identity->>'wire_from'), NULL::bigint,
           -1, false, NULL::bigint, NULL::boolean, NULL::bigint, NULL::bigint
    UNION ALL
    SELECT CASE WHEN e.member IS NOT NULL OR d.is_local THEN
             COALESCE(a.mailbox_id,b.id,CASE WHEN public.mailbox_lifecycle_delivery_mode(
               d.catch_all_mailbox_id)<>'rejecting' THEN d.catch_all_mailbox_id END) END,
           e.addr,e.sender,e.member,e.depth,e.vacation,d.id,d.is_local,a.id,e.via_group
      FROM walk w JOIN public.mailboxes m ON m.id=w.mailbox_id
      LEFT JOIN public.distribution_groups g ON g.mailbox_id=m.id AND w.depth>=0
      CROSS JOIN LATERAL (
        SELECT child.email AS addr,w.sender,child.id AS member,w.depth+1 AS depth,
               w.vacation,g.id AS via_group
          FROM public.expand_group(g.id) x JOIN public.mailboxes child ON child.id=x.mailbox_id
         WHERE g.id IS NOT NULL AND w.depth<=10
        UNION ALL
        SELECT dest.addr,CASE WHEN w.depth=-1 THEN w.sender ELSE lower(m.email) END,
               NULL::bigint,0,w.depth>=0,NULL::bigint
          FROM LATERAL (
            SELECT value->>'email' AS addr FROM jsonb_array_elements(v_recipients) WHERE w.depth=-1
            UNION SELECT v_auto_bcc WHERE w.depth=-1 AND v_auto_bcc IS NOT NULL
            -- A delegated From can name a shared mailbox. The reply goes
            -- to the authorized envelope, including a personal alias.
            UNION SELECT lower(v_identity->>'envelope_from') WHERE w.depth>=0
            UNION SELECT CASE WHEN public.rule_forwarding_address_valid(to_jsonb(al.bcc_send))
                              THEN lower(al.bcc_send) END
              FROM public.aliases al WHERE al.mailbox_id=m.id
              AND (w.depth>=0 OR v_identity->>'mode'='owner')
              AND lower(al.email)=lower(CASE WHEN w.depth=-1 THEN p_selector ELSE m.email END)
              AND NULLIF(al.bcc_send,'') IS NOT NULL
            UNION SELECT t.addr FROM transport t
          ) dest
         WHERE w.depth=-1 OR (g.id IS NULL AND v_vacation AND NOT w.vacation
           AND EXISTS (SELECT 1 FROM public.vacation_settings v WHERE v.mailbox_id=m.id
             AND v.enabled AND (v.start_date IS NULL OR v.start_date<=CURRENT_DATE)
             AND (v.end_date IS NULL OR v.end_date>=CURRENT_DATE)))
      ) e
      LEFT JOIN public.domains d ON lower(d.name)=lower(split_part(e.addr,'@',-1))
      LEFT JOIN public.aliases a ON lower(a.email)=lower(e.addr)
        AND public.mailbox_lifecycle_delivery_mode(a.mailbox_id)<>'rejecting'
      LEFT JOIN public.mailboxes b ON lower(b.email)=lower(e.addr)
        AND public.mailbox_lifecycle_delivery_mode(b.id)<>'rejecting'
  ), bounded AS (
    -- Bound paths as well as unique destinations (overlapping groups).
    SELECT * FROM walk WHERE depth>=0 LIMIT 4097
  )
  SELECT COALESCE(jsonb_agg(route ORDER BY route),'[]'::jsonb),count(*)>4096 OR bool_or(invalid)
    INTO v_routes,v_bad
    FROM (SELECT jsonb_build_object('addr',addr,'sender',sender,'mailbox_id',mailbox_id,
                   'domain_id',domain_id,'is_local',is_local,'alias_id',alias_id,'group_id',via_group,
                   'member',member,'vacation',vacation) AS route,
                 depth>10 OR addr IS NULL OR
                 (member IS NOT NULL AND mailbox_id IS NOT NULL AND member<>mailbox_id) AS invalid
            FROM bounded) paths;
  IF v_bad IS DISTINCT FROM false THEN
    RAISE serialization_failure USING MESSAGE='Unsupported SMTP routing expansion';
  END IF;

  IF v_alias IS NOT NULL THEN
    -- A local archive alias may itself be reassigned between hold and
    -- release. Bind its resolved destination as well as its spelling.
    IF v_auto_bcc IS NOT NULL THEN
      SELECT r INTO v_auto_route FROM jsonb_array_elements(v_routes) r
        WHERE r->>'addr'=v_auto_bcc AND r->>'member' IS NULL AND r->>'vacation'='false';
      -- A disabled archive must not silently turn into delivery to the
      -- domain's catch-all. Ordinary RCPT routing remains unchanged.
      IF v_auto_route IS NULL OR (v_auto_route->>'is_local'='true' AND (
          v_auto_route->>'mailbox_id' IS NULL
          OR EXISTS (SELECT FROM public.mailboxes m WHERE lower(m.email)=v_auto_bcc
             AND public.mailbox_lifecycle_delivery_mode(m.id)='rejecting')
          OR EXISTS (SELECT FROM public.aliases a WHERE lower(a.email)=v_auto_bcc
             AND public.mailbox_lifecycle_delivery_mode(a.mailbox_id)='rejecting'))) THEN
        RAISE EXCEPTION 'Sender copy recipient unavailable' USING ERRCODE='BZ007';
      END IF;
    END IF;
    v_alias := v_alias || jsonb_build_object('target',v_auto_bcc,'route',v_auto_route);
  END IF;

  WITH ids AS (
    SELECT p_mailbox_id AS id
    UNION SELECT id FROM public.mailboxes WHERE user_id=p_user_id AND is_primary
    UNION SELECT (r->>'mailbox_id')::bigint FROM jsonb_array_elements(v_routes) r
    UNION SELECT (r->>'member')::bigint FROM jsonb_array_elements(v_routes) r
  )
  SELECT jsonb_agg(jsonb_build_object('mailbox_id',m.id,'tenant_id',m.domain_id,
           'user_id',m.user_id,'email',m.email,'group_id',g.id,
           'auto_bcc',(SELECT COALESCE(jsonb_agg(jsonb_build_array(a.id,a.bcc_send) ORDER BY a.id),'[]'::jsonb)
             FROM public.aliases a WHERE a.mailbox_id=m.id AND NULLIF(a.bcc_send,'') IS NOT NULL
               AND (lower(a.email)=lower(m.email) OR (m.id=v_sender_mailbox AND lower(a.email)=lower(p_selector)))),
           'delivery',public.mailbox_lifecycle_delivery_mode(m.id)) ORDER BY m.id),
         bool_or(m.id<=0 OR m.domain_id<=0 OR m.user_id<=0)
    INTO v_targets,v_bad
    FROM ids JOIN public.mailboxes m ON m.id=ids.id
    LEFT JOIN public.distribution_groups g ON g.mailbox_id=m.id;
  IF v_bad OR v_targets IS NULL OR p_user_id<=0 THEN
    RAISE serialization_failure USING MESSAGE='Invalid SMTP mailbox binding';
  END IF;
  RETURN jsonb_build_object('authority',v_identity,'sent_policy',v_policy,
    'policy',public.mail_policy_fingerprint(p_mailbox_id),'envelope',p_envelope,
    'recipients',v_recipients,'sender_alias',v_alias,'targets',v_targets,'routes',v_routes);
END;
$$;

CREATE OR REPLACE FUNCTION public.smtp_submission_assert_target(p_tenant_id bigint,p_mailbox_id bigint)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_key bigint := hashtextextended('ews-cutover:'||p_tenant_id||':'||p_mailbox_id,0);
  v_plan jsonb := NULLIF(current_setting('app.smtp_submission_reservation',true),'')::jsonb;
BEGIN
  -- A custom setting is not a capability. Require both the live binding and
  -- the backend's exclusive single-bigint lock, as in ews_target_write_append.
  IF NOT public.rls_caller_is_privileged() OR v_plan IS NULL OR pg_current_xact_id_if_assigned() IS NULL
     OR current_setting('app.smtp_submission_xid',true) IS DISTINCT FROM pg_current_xact_id_if_assigned()::text
     OR NOT EXISTS (
       SELECT 1 FROM public.mailboxes m LEFT JOIN public.distribution_groups g ON g.mailbox_id=m.id
        WHERE m.id=p_mailbox_id AND m.domain_id=p_tenant_id
          AND v_plan->'targets' @> jsonb_build_array(jsonb_build_object(
            'mailbox_id',m.id,'tenant_id',m.domain_id,'user_id',m.user_id,'email',m.email,'group_id',g.id))
     ) OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_locks l
        WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.granted
          AND l.mode='ExclusiveLock' AND l.objsubid=1
          AND l.classid::bigint=((v_key >> 32) & 4294967295)
          AND l.objid::bigint=(v_key & 4294967295)
     ) THEN
    RAISE serialization_failure USING MESSAGE='Unreserved SMTP submission target';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.smtp_submission_reserve(
  p_user_id bigint, p_mailbox_id bigint, p_selector text, p_mode text, p_envelope jsonb, p_raw_ref text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_phase text := NULLIF(current_setting('app.smtp_submission_phase',true),'');
  v_prior jsonb := NULLIF(current_setting('app.smtp_submission_reservation',true),'')::jsonb;
  v_plan jsonb;
  v_ids bigint[];
  v_users bigint[];
  v_key bigint;
  v_held_keys bigint[];
  v_count bigint;
  v_runs bigint[];
  v_sources bigint[];
  v_heads bigint[];
  v_versions jsonb;
  v_lock_ms integer;
  v_verified text := NULLIF(current_setting('app.smtp_submission_verified',true),'');
  v_staged text := NULLIF(current_setting('app.smtp_submission_transfer',true),'');
  v_transfer jsonb;
  v_try boolean := v_phase IS NOT DISTINCT FROM 'replay' OR v_prior IS NOT NULL OR
    COALESCE(current_setting('app.smtp_submission_xid',true)=pg_current_xact_id_if_assigned()::text,false);
BEGIN
  IF NULLIF(p_raw_ref,'') IS NULL OR octet_length(p_raw_ref)>157286400 THEN
    RAISE EXCEPTION 'Missing submission reference' USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
  END IF;
  BEGIN
    v_plan := public.smtp_submission_plan(p_user_id,p_mailbox_id,p_selector,p_mode,p_envelope);
  EXCEPTION WHEN SQLSTATE 'BZ002' OR SQLSTATE 'BZ003' THEN
    IF v_prior IS NULL THEN RAISE; END IF;
    RAISE serialization_failure USING MESSAGE='SMTP submission authority changed';
  END;
  IF v_prior IS NOT NULL AND (v_plan IS DISTINCT FROM v_prior OR pg_current_xact_id_if_assigned() IS NULL OR
       current_setting('app.smtp_submission_xid',true) IS DISTINCT FROM pg_current_xact_id_if_assigned()::text OR
       current_setting('app.smtp_submission_raw_key',true) IS DISTINCT FROM public.blob_gc_lock_key(p_raw_ref)::text) THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission reservation changed';
  END IF;
  -- Only a second entry through a worker wrapper can consume a staged
  -- transfer. Bind the exact post-rewrite object as well as the lock key.
  -- The wrapper checks the Message-ID before either send overload runs.
  IF v_staged IS NOT NULL THEN
    IF v_prior IS NULL OR v_phase IS DISTINCT FROM 'dispatch'
       OR NOT pg_input_is_valid(v_staged,'jsonb') THEN
      RAISE serialization_failure USING MESSAGE='Unexpected SMTP transfer metadata';
    END IF;
    v_transfer := v_staged::jsonb;
    IF jsonb_typeof(v_transfer->'requires_binarymime') IS DISTINCT FROM 'boolean'
       OR NULLIF(v_transfer->>'message_id','') IS NULL
       OR v_transfer IS DISTINCT FROM jsonb_build_object(
         'xid',pg_current_xact_id()::text,'authority',v_plan->'authority','envelope',p_envelope,
         'raw_ref',p_raw_ref,'message_id',v_transfer->>'message_id',
         'requires_binarymime',v_transfer->'requires_binarymime') THEN
      RAISE serialization_failure USING MESSAGE='SMTP transfer metadata changed';
    END IF;
  END IF;
  SELECT array_agg((t->>'mailbox_id')::bigint ORDER BY (t->>'mailbox_id')::bigint)
    INTO v_ids FROM jsonb_array_elements(v_plan->'targets') t;
  SELECT array_agg(id ORDER BY id) INTO v_users FROM (
    SELECT p_user_id AS id
    UNION SELECT (t->>'user_id')::bigint FROM jsonb_array_elements(v_plan->'targets') t
  ) u WHERE id IS NOT NULL;

  -- Direct workers can have lock_timeout disabled. Bound their first
  -- admission without widening a stricter WorkerTx deadline.
  IF NOT v_try THEN
    SELECT setting::integer INTO STRICT v_lock_ms FROM pg_catalog.pg_settings WHERE name='lock_timeout';
    IF v_lock_ms=0 OR v_lock_ms>3000 THEN
      PERFORM set_config('lock_timeout','3s',true);
    END IF;
  END IF;
  IF current_setting('synchronous_commit')='off' THEN
    PERFORM set_config('synchronous_commit','on',true);
  END IF;

  -- Ranks 2 and 3. Sort signed keys, not their input strings. Re-entry
  -- and replay (already holding an approval row) must never block.
  IF v_prior IS NOT NULL THEN
    SELECT ARRAY(SELECT (l.classid::bigint << 32) | l.objid::bigint
      FROM pg_catalog.pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory'
        AND l.granted AND l.mode='ExclusiveLock' AND l.objsubid=1) INTO v_held_keys;
  END IF;
  -- A vacation response is inline MIME and has no object-store key.
  v_key := public.blob_gc_lock_key(p_raw_ref);
  IF NOT v_try THEN
    PERFORM pg_advisory_xact_lock_shared(v_key);
  ELSIF NOT pg_try_advisory_xact_lock_shared(v_key) THEN
    RAISE lock_not_available USING MESSAGE='SMTP publication busy';
  END IF;
  FOR v_key IN
    SELECT DISTINCT hashtextextended('ews-cutover:'||(t->>'tenant_id')||':'||(t->>'mailbox_id'),0) AS k
      FROM jsonb_array_elements(v_plan->'targets') t ORDER BY k
  LOOP
    IF v_prior IS NOT NULL AND NOT (v_key=ANY(v_held_keys)) THEN
      RAISE serialization_failure USING MESSAGE='Lost SMTP cutover reservation';
    END IF;
    IF NOT v_try THEN
      PERFORM pg_advisory_xact_lock(v_key);
    ELSIF NOT pg_try_advisory_xact_lock(v_key) THEN
      RAISE lock_not_available USING MESSAGE='SMTP cutover reservation busy';
    END IF;
  END LOOP;

  -- Ranks 4 through 6. Do not take a weaker sender lock and upgrade
  -- after fan-out. A conflicting lifecycle or routing writer defers us.
  IF v_try THEN
    PERFORM 1 FROM public.users u WHERE u.id=ANY(v_users) ORDER BY u.id FOR UPDATE NOWAIT;
  ELSE
    PERFORM 1 FROM public.users u WHERE u.id=ANY(v_users) ORDER BY u.id FOR UPDATE;
  END IF;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count<>cardinality(v_users) THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission holder disappeared';
  END IF;
  IF v_try THEN
    PERFORM 1 FROM public.mailboxes m WHERE m.id=ANY(v_ids) ORDER BY m.id FOR UPDATE NOWAIT;
  ELSE
    PERFORM 1 FROM public.mailboxes m WHERE m.id=ANY(v_ids) ORDER BY m.id FOR UPDATE;
  END IF;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count<>cardinality(v_ids) THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission mailbox disappeared';
  END IF;
  IF v_try THEN
    PERFORM 1 FROM public.mailbox_lifecycle WHERE mailbox_id=ANY(v_ids)
      ORDER BY mailbox_id FOR SHARE NOWAIT;
    PERFORM 1 FROM public.mailbox_delegates WHERE mailbox_id=p_mailbox_id AND user_id=p_user_id
      ORDER BY mailbox_id,user_id,permission FOR SHARE NOWAIT;
    PERFORM 1 FROM public.aliases WHERE mailbox_id=ANY(v_ids) ORDER BY id FOR SHARE NOWAIT;
    PERFORM 1 FROM public.domains WHERE catch_all_mailbox_id=ANY(v_ids)
      OR id IN (SELECT (r->>'domain_id')::bigint FROM jsonb_array_elements(v_plan->'routes') r)
      ORDER BY id FOR SHARE NOWAIT;
    PERFORM 1 FROM public.distribution_groups WHERE mailbox_id=ANY(v_ids) ORDER BY id FOR UPDATE NOWAIT;
    PERFORM 1 FROM public.distribution_group_members gm JOIN public.distribution_groups g ON g.id=gm.group_id
      WHERE g.mailbox_id=ANY(v_ids) ORDER BY gm.group_id,gm.mailbox_id FOR SHARE OF gm NOWAIT;
    PERFORM 1 FROM public.vacation_settings WHERE mailbox_id=ANY(v_ids) ORDER BY mailbox_id FOR SHARE NOWAIT;
    PERFORM 1 FROM public.rules WHERE enabled AND is_transport_rule AND run_on IN ('server','both')
      ORDER BY id FOR SHARE NOWAIT;
  ELSE
    PERFORM 1 FROM public.mailbox_lifecycle WHERE mailbox_id=ANY(v_ids)
      ORDER BY mailbox_id FOR SHARE;
    PERFORM 1 FROM public.mailbox_delegates WHERE mailbox_id=p_mailbox_id AND user_id=p_user_id
      ORDER BY mailbox_id,user_id,permission FOR SHARE;
    PERFORM 1 FROM public.aliases WHERE mailbox_id=ANY(v_ids) ORDER BY id FOR SHARE;
    PERFORM 1 FROM public.domains WHERE catch_all_mailbox_id=ANY(v_ids)
      OR id IN (SELECT (r->>'domain_id')::bigint FROM jsonb_array_elements(v_plan->'routes') r)
      ORDER BY id FOR SHARE;
    PERFORM 1 FROM public.distribution_groups WHERE mailbox_id=ANY(v_ids) ORDER BY id FOR UPDATE;
    PERFORM 1 FROM public.distribution_group_members gm JOIN public.distribution_groups g ON g.id=gm.group_id
      WHERE g.mailbox_id=ANY(v_ids) ORDER BY gm.group_id,gm.mailbox_id FOR SHARE OF gm;
    PERFORM 1 FROM public.vacation_settings WHERE mailbox_id=ANY(v_ids) ORDER BY mailbox_id FOR SHARE;
    PERFORM 1 FROM public.rules WHERE enabled AND is_transport_rule AND run_on IN ('server','both')
      ORDER BY id FOR SHARE;
  END IF;
  BEGIN
    IF public.smtp_submission_plan(p_user_id,p_mailbox_id,p_selector,p_mode,p_envelope)
       IS DISTINCT FROM v_plan THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission routing changed';
    END IF;
  EXCEPTION WHEN SQLSTATE 'BZ002' OR SQLSTATE 'BZ003' THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission authority changed';
  END;

  -- The first call returns to Rust for signature, history and window
  -- verification. On wrapper entry check both histories under ranks 7/8.
  -- The worker echoes {run_id: lowercase version hex} for each latest
  -- restored head in app.smtp_submission_verified. Consume it exactly once.
  IF v_verified IS NOT NULL AND (v_prior IS NULL OR v_phase IS DISTINCT FROM 'dispatch') THEN
    RAISE serialization_failure USING MESSAGE='Unexpected SMTP submission verification';
  END IF;
  IF v_phase IS NOT NULL THEN
    IF v_try THEN
      SELECT ARRAY(SELECT j.id FROM public.migration_jobs j
        WHERE j.target_mailbox_id=ANY(v_ids) AND j.progress ? 'ewsFenceV2'
        ORDER BY j.id FOR UPDATE NOWAIT) INTO v_runs;
      SELECT ARRAY(SELECT i.job_id FROM public.migration_source_instances i
        WHERE i.job_id=ANY(v_runs) AND i.source_type='ews'
        ORDER BY i.job_id,i.id FOR UPDATE NOWAIT) INTO v_sources;
      SELECT ARRAY(SELECT h.run_id FROM public.ews_cutover_heads h
        WHERE h.mailbox_id=ANY(v_ids) ORDER BY h.run_id FOR UPDATE NOWAIT) INTO v_heads;
    ELSE
      SELECT ARRAY(SELECT j.id FROM public.migration_jobs j
        WHERE j.target_mailbox_id=ANY(v_ids) AND j.progress ? 'ewsFenceV2'
        ORDER BY j.id FOR UPDATE) INTO v_runs;
      SELECT ARRAY(SELECT i.job_id FROM public.migration_source_instances i
        WHERE i.job_id=ANY(v_runs) AND i.source_type='ews'
        ORDER BY i.job_id,i.id FOR UPDATE) INTO v_sources;
      SELECT ARRAY(SELECT h.run_id FROM public.ews_cutover_heads h
        WHERE h.mailbox_id=ANY(v_ids) ORDER BY h.run_id FOR UPDATE) INTO v_heads;
    END IF;
    IF v_runs<>v_heads OR v_runs<>v_sources OR
       (cardinality(v_heads)>0 AND (v_prior IS NULL OR v_phase<>'dispatch')) THEN
      RAISE serialization_failure USING MESSAGE='SMTP submission requires EWS verification';
    END IF;
    IF cardinality(v_heads)=0 AND v_verified IS NOT NULL THEN
      RAISE serialization_failure USING MESSAGE='Unexpected SMTP submission verification';
    END IF;
    IF cardinality(v_heads)>0 THEN
      IF v_verified IS NULL OR NOT pg_input_is_valid(v_verified,'jsonb') THEN
        RAISE serialization_failure USING MESSAGE='Unverified SMTP submission fence';
      END IF;
      -- Sequence zero is the signed cutover anchor, with a real digest.
      -- The next Create must still fit the unsigned 32-bit journal.
      SELECT jsonb_object_agg(h.run_id,encode(h.version_sha256,'hex')) INTO v_versions
        FROM (SELECT DISTINCT ON (mailbox_id) * FROM public.ews_cutover_heads
              WHERE run_id=ANY(v_heads) ORDER BY mailbox_id,run_id DESC) h
        JOIN public.migration_jobs j ON j.id=h.run_id
        JOIN public.mailboxes m ON m.id=h.mailbox_id AND m.domain_id=h.tenant_id AND m.user_id=h.holder_id
       WHERE j.target_mailbox_id=m.id AND j.user_id=m.user_id AND j.source_type='ews' AND j.status='completed'
         AND octet_length(h.signed_evidence)>0 AND h.journal_sequence BETWEEN 0 AND 4294967294
         AND h.journal_sha256 IS NOT NULL
         AND j.progress#>'{ewsFenceV2,checkpoint,head,sequence}'=to_jsonb(h.journal_sequence)
         AND public.ews_fence_bytes(j.progress#>'{ewsFenceV2,checkpoint,head,sha256}',32)=h.journal_sha256
         AND j.progress#>>'{ewsFenceV2,checkpoint,cutover_at_unix}' IS NOT NULL
         AND j.progress#>>'{ewsFenceV2,checkpoint,frozen_at_unix}' IS NULL
         AND j.progress#>>'{ewsFenceV2,checkpoint,rolled_back_at_unix}' IS NULL
         AND public.ews_fence_bytes(j.progress#>'{ewsFenceV2,version,sha256}',32)=h.version_sha256;
      IF v_versions IS NULL OR v_versions IS DISTINCT FROM v_verified::jsonb OR
         EXISTS (SELECT 1 FROM public.ews_cutover_heads h WHERE h.run_id=ANY(v_heads)
                 GROUP BY h.mailbox_id HAVING NOT (v_versions ? max(h.run_id)::text)) THEN
        RAISE serialization_failure USING MESSAGE='Unverified SMTP submission fence';
      END IF;
    END IF;
  END IF;
  IF v_lock_ms=0 OR v_lock_ms>3000 THEN
    PERFORM set_config('lock_timeout',v_lock_ms::text,true);
  END IF;
  IF v_transfer IS NOT NULL THEN
    -- An active transfer lacks the two reservation fields and can never
    -- serve as the staged input to another dispatch, even in the same XID.
    PERFORM set_config('app.smtp_submission_transfer',
      (v_transfer - 'authority' - 'envelope')::text,true);
  END IF;
  PERFORM set_config('app.smtp_submission_verified','',true);
  PERFORM set_config('app.smtp_submission_xid',pg_current_xact_id()::text,true);
  PERFORM set_config('app.smtp_submission_raw_key',public.blob_gc_lock_key(p_raw_ref)::text,true);
  PERFORM set_config('app.smtp_submission_reservation',v_plan::text,true);
  PERFORM set_config('app.smtp_submission_creates','[]',true);
  RETURN v_plan;
END;
$$;

-- Source: sql/reducers/smtp_submission_send.sql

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
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET app.smtp_submission_phase = 'dispatch' AS $$
DECLARE
  v_plan jsonb;
  v_transfer jsonb;
  v_message_id bigint;
  v_to jsonb;
  v_cc jsonb;
  v_bcc jsonb;
  v_recipient text;
  v_ordinal bigint;
  v_publication record;
  v_subject_user_id bigint;
  v_subject_mailbox_id bigint;
  v_enrolled boolean := false;
BEGIN
  -- NULL retains the short overload's existing owner/delegation selection.
  v_plan := public.smtp_submission_reserve(
    p_user_id,p_mailbox_id,p_from_addr,NULL,p_envelope_rcpts,p_raw_ref);
  v_transfer := NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb;
  IF v_transfer IS NOT NULL AND v_transfer->>'message_id' IS DISTINCT FROM p_message_id THEN
    RAISE serialization_failure USING MESSAGE='SMTP transfer Message-ID changed';
  END IF;

  -- Only RCPT TO authorizes delivery. Keep the first local spelling and
  -- use headers for display names and visibility, preferring To over Cc.
  WITH headers AS (
    SELECT btrim(item->>'email') AS email, priority, item, n
    FROM (VALUES (1,p_to_addrs),(2,p_cc_addrs),(3,p_bcc_addrs)) AS h(priority,addrs)
    CROSS JOIN LATERAL jsonb_array_elements(
      CASE WHEN jsonb_typeof(addrs) = 'array' THEN addrs ELSE '[]'::jsonb END
    ) WITH ORDINALITY AS a(item,n)
  ), resolved AS (
    SELECT DISTINCT ON (r.ord) r.ord, COALESCE(h.priority,3) AS priority,
           COALESCE(h.item,'{}'::jsonb) || jsonb_build_object('email',
             CASE WHEN r.is_local THEN btrim(p_envelope_rcpts->>(r.ord-1)) ELSE r.email END) AS recipient
    FROM jsonb_to_recordset(v_plan->'recipients') r(email text,is_local boolean,ord integer)
    LEFT JOIN headers h ON lower(h.email)=lower(r.email)
      AND (r.is_local OR split_part(h.email,'@',1)=split_part(r.email,'@',1))
    ORDER BY r.ord,h.priority,h.n
  )
  SELECT COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER (WHERE priority=1),'[]'),
         COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER (WHERE priority=2),'[]'),
         COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER (WHERE priority=3),'[]')
    INTO v_to,v_cc,v_bcc FROM resolved;

  PERFORM set_config('app.webhook_origin','smtp_submission',true);
  PERFORM set_config('app.webhook_envelope_rcpts',p_envelope_rcpts::text,true);
  v_message_id := public.send(
    p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_from_addr,
    v_to,v_cc,v_bcc,p_subject,p_in_reply_to,p_references_hdr,
    p_body_text,p_body_html,p_size_bytes,p_has_attachments,p_send_at);
  PERFORM set_config('app.smtp_submission_transfer','',true);

  IF public.smtp_submission_plan(p_user_id,p_mailbox_id,p_from_addr,NULL,p_envelope_rcpts)
     IS DISTINCT FROM v_plan THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission routing changed';
  END IF;
  PERFORM set_config('app.smtp_submission_reservation','',true);
  IF v_message_id IS NULL THEN
    RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false;
    RETURN;
  END IF;

  SELECT s.user_id INTO STRICT v_subject_user_id
    FROM public.account_scope(p_mailbox_id) s;
  IF v_subject_user_id IS DISTINCT FROM p_user_id THEN
    -- The extended dispatch has already published against the submitting mailbox.
    RETURN QUERY SELECT v_message_id,v_subject_user_id,p_mailbox_id,v_subject_user_id IS NOT NULL;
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

-- Source: sql/reducers/smtp_submit_resolved.sql

CREATE OR REPLACE FUNCTION public.smtp_submit_resolved(
  p_user_id bigint, p_mailbox_id bigint, p_raw_ref text, p_message_id text, p_selector text,
  p_to jsonb, p_cc jsonb, p_subject text, p_in_reply_to text, p_references text,
  p_body_text text, p_body_html text, p_size bigint, p_has_attachments boolean,
  p_envelope jsonb, p_mode text, p_header_from text, p_actor_email text, p_mail_grant text
) RETURNS TABLE(message_id bigint, subject_user_id bigint, subject_mailbox_id bigint, publication_enrolled boolean) LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET app.smtp_submission_phase = 'dispatch' AS $$
DECLARE
  v_plan jsonb;
  v_transfer jsonb;
  v_identity jsonb;
  v_sent bigint;
  v_to jsonb;
  v_cc jsonb;
  v_bcc jsonb;
BEGIN
  v_plan := public.smtp_submission_reserve(
    p_user_id,p_mailbox_id,p_selector,p_mode,p_envelope,p_raw_ref);
  v_transfer := NULLIF(current_setting('app.smtp_submission_transfer',true),'')::jsonb;
  IF v_transfer IS NOT NULL AND v_transfer->>'message_id' IS DISTINCT FROM p_message_id THEN
    RAISE serialization_failure USING MESSAGE='SMTP transfer Message-ID changed';
  END IF;
  v_identity := public.mail_submit_identity(p_user_id,p_mailbox_id,p_selector,p_mode,true);
  IF p_mode IS NULL OR p_mode NOT IN ('send_as','send_on_behalf')
      OR lower(v_identity->>'wire_from') IS DISTINCT FROM lower(p_header_from)
      OR (p_mode='send_as' AND v_identity->>'grant_instance' IS DISTINCT FROM p_mail_grant)
      OR (p_mode='send_on_behalf' AND v_identity->>'sender_addr' IS DISTINCT FROM p_actor_email) THEN
    RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
  END IF;
  -- SMTP RCPT TO is authoritative. Preserve recipient display names only for
  -- addresses that were actually present on the corresponding visible header.
  WITH headers AS (
    SELECT btrim(item->>'email') AS email,priority,item,n
    FROM (VALUES (1,p_to),(2,p_cc)) AS h(priority,addrs)
    CROSS JOIN LATERAL jsonb_array_elements(
      COALESCE(NULLIF(addrs,'null'::jsonb),'[]'::jsonb)
    ) WITH ORDINALITY AS a(item,n)
  ), resolved AS (
    SELECT DISTINCT ON (r.ord) r.ord,COALESCE(h.priority,3) AS priority,
           CASE WHEN r.is_local AND h.item IS NOT NULL THEN h.item
                ELSE COALESCE(h.item,'{}'::jsonb)||jsonb_build_object('email',r.email) END AS recipient
      FROM jsonb_to_recordset(v_plan->'recipients') r(email text,is_local boolean,ord integer)
      LEFT JOIN headers h ON lower(h.email)=lower(r.email)
        AND (r.is_local OR split_part(h.email,'@',1)=split_part(r.email,'@',1))
     ORDER BY r.ord,h.priority,h.n
  )
  SELECT COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER(WHERE priority=1),'[]'::jsonb),
         COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER(WHERE priority=2),'[]'::jsonb),
         COALESCE(jsonb_agg(recipient ORDER BY ord) FILTER(WHERE priority=3),'[]'::jsonb)
    INTO v_to,v_cc,v_bcc FROM resolved;
  PERFORM set_config('app.webhook_origin','smtp_submission',true);
  PERFORM set_config('app.webhook_envelope_rcpts',p_envelope::text,true);
  v_sent := public.send(p_user_id,p_mailbox_id,p_raw_ref,p_message_id,p_selector,
    v_to,v_cc,v_bcc,p_subject,p_in_reply_to,p_references,p_body_text,p_body_html,
    p_size,p_has_attachments,NULL,false,false,NULL,NULL,p_mode,jsonb_build_object('authority',v_identity,
      'prepared_wire',encode(sha256(convert_to(p_raw_ref,'UTF8')),'hex')));
  PERFORM set_config('app.smtp_submission_transfer','',true);
  IF public.smtp_submission_plan(p_user_id,p_mailbox_id,p_selector,p_mode,p_envelope)
     IS DISTINCT FROM v_plan THEN
    RAISE serialization_failure USING MESSAGE='SMTP submission routing changed';
  END IF;
  PERFORM set_config('app.smtp_submission_reservation','',true);
  IF v_sent IS NULL THEN
    RETURN QUERY SELECT NULL::bigint,NULL::bigint,NULL::bigint,false;
  ELSE
    RETURN QUERY SELECT v_sent,mb.user_id,mb.id,mb.user_id IS NOT NULL
      FROM public.mailboxes mb WHERE mb.id=p_mailbox_id;
  END IF;
END;
$$;

-- Source: sql/reducers/startup_recovery.sql

CREATE OR REPLACE FUNCTION public.startup_recovery() RETURNS JSONB
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_reset_queue    INT := 0;
  v_repaired_counts INT := 0;
  v_row_count      INT;
  v_summary        JSONB;
BEGIN
  -- 1. The periodic worker runs the same bounded recovery. Queue age
  --    says nothing about who owns a delivery or whether it reached the MX.
  v_reset_queue := public.smtp_outbound_recover(NULL, NULL, NULL, NULL);

  -- 2. Sessions table is unlogged so it was already cleared on restart — nothing to do.

  -- 3. (folder counter recompute removed in V077 — folders.*_count are dropped;
  --    the live counters are the tag counters repaired in step 3b below.)

  -- 3b. Each retained membership counts, including secondary labels and
  --     IMAP \Deleted marks. JMAP tombstones have no memberships. Quota
  --     below counts only live messages, regardless of their labels.
  WITH tag_recount AS (
    SELECT t0.id AS tag_id, t0.mailbox_id,
           COUNT(m.id) AS total,
           COUNT(m.id) FILTER (WHERE NOT m.is_read) AS unread,
           COALESCE(SUM(m.size_bytes), 0) AS sz
    FROM tags t0
    LEFT JOIN message_tags mt ON mt.tag_id = t0.id
    LEFT JOIN messages m ON m.mailbox_id = t0.mailbox_id
      AND m.id = mt.message_id AND m.received_at = mt.received_at
    GROUP BY t0.id, t0.mailbox_id
  )
  UPDATE tags t
  SET total_count  = r.total,
      unread_count = r.unread,
      size_bytes   = r.sz
  FROM tag_recount r
  WHERE t.id = r.tag_id AND t.mailbox_id = r.mailbox_id
    AND (t.total_count != r.total OR t.unread_count != r.unread OR t.size_bytes != r.sz);
  GET DIAGNOSTICS v_row_count = ROW_COUNT;
  v_repaired_counts := v_row_count;

  -- 4. Recompute mailbox used_bytes from each live message exactly once. A
  --    message can carry multiple tags, so summing tag counters overcharges
  --    labelled messages. Include empty mailboxes so stale quota reaches zero.
  WITH message_sums AS (
    SELECT mb0.id AS mailbox_id,
           COALESCE(SUM(m.size_bytes) FILTER (WHERE NOT m.is_deleted), 0) AS sz
    FROM mailboxes mb0
    LEFT JOIN messages m ON m.mailbox_id = mb0.id
    GROUP BY mb0.id
  )
  UPDATE mailboxes mb
  SET used_bytes = ms.sz
  FROM message_sums ms
  WHERE mb.id = ms.mailbox_id AND mb.used_bytes != ms.sz;

  -- 5. Reset any journal_queue items stuck in 'failed' or 'pending' with high
  --    attempt count so drain_journal_queue can retry them.
  UPDATE journal_queue SET status = 'pending', attempt_count = 0
  WHERE status = 'failed' AND attempt_count >= 3;

  -- 6. Build summary
  v_summary := jsonb_build_object(
    'reset_outbound_queue',   v_reset_queue,
    'repaired_folder_counts', v_repaired_counts,
    'recovered_at',           now()
  );

  -- 7. Record in crash_events if anything was actually fixed
  IF v_reset_queue > 0 OR v_repaired_counts > 0 THEN
    INSERT INTO crash_events (
      component, severity, description, recovery_action, recovered_at
    ) VALUES (
      'postgresql',
      'warn',
      'Startup recovery detected inconsistent state (likely caused by unclean shutdown)',
      v_summary::TEXT,
      now()
    );
  END IF;

  RETURN v_summary;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/task_list_tasks.sql

CREATE OR REPLACE FUNCTION task_list_task_set(
  p_user_id  BIGINT,
  p_list_id  BIGINT,
  p_creates  JSONB DEFAULT NULL,
  p_updates  JSONB DEFAULT NULL,
  p_destroys JSONB DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_mailbox_id    BIGINT;
  v_old_state     BIGINT;
  v_new_state     BIGINT;
  v_created       JSONB := '{}'::JSONB;
  v_notCreated    JSONB := '{}'::JSONB;
  v_updated       JSONB := '[]'::JSONB;
  v_notUpdated    JSONB := '{}'::JSONB;
  v_destroyed     JSONB := '[]'::JSONB;
  v_notDestroyed  JSONB := '{}'::JSONB;
  v_key           TEXT;
  v_constraint    TEXT;
  v_client_key    TEXT;
  v_obj           JSONB;
  v_patch         JSONB;
  v_id            BIGINT;
  v_email         TEXT;
  v_assignee_id   BIGINT;
  v_assignee_set  BOOLEAN;
  v_row           public.tasks%ROWTYPE;
  v_prev_status   TEXT;
  v_prev_assignee BIGINT;
  v_prev_due     TIMESTAMPTZ;
  v_prev_reminder TIMESTAMPTZ;
  v_new_id        BIGINT;
  v_anchor        TIMESTAMPTZ;
  v_next          TIMESTAMPTZ;
  v_delta         INTERVAL;
  v_rr_count      INT;
  v_new_rrule     TEXT;
  v_user_ids      BIGINT[];
  v_mailbox_ids   BIGINT[];
BEGIN
  SELECT state_seq INTO v_old_state FROM public.task_lists
  WHERE id = p_list_id AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  -- Canonical lock order: users (sorted) -> mailboxes (sorted) -> task_lists -> tasks (sorted).
  SELECT array_agg(DISTINCT u_id ORDER BY u_id) INTO v_user_ids
  FROM (
    SELECT p_user_id AS u_id WHERE p_user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(COALESCE(p_creates, '{}'::JSONB)) e(k, obj)
      CROSS JOIN LATERAL public.resolve_identity(NULLIF(btrim(e.obj->>'assigneeEmail'), '')) ri
     WHERE NULLIF(btrim(e.obj->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
    UNION
    SELECT ri.user_id AS u_id
      FROM jsonb_each(COALESCE(p_updates, '{}'::JSONB)) e(k, patch)
      CROSS JOIN LATERAL public.resolve_identity(NULLIF(btrim(e.patch->>'assigneeEmail'), '')) ri
     WHERE (e.patch ? 'assigneeEmail')
       AND NULLIF(btrim(e.patch->>'assigneeEmail'), '') IS NOT NULL
       AND ri.user_id IS NOT NULL
  ) u;

  IF v_user_ids IS NOT NULL THEN
    PERFORM 1 FROM public.users WHERE id = ANY(v_user_ids) ORDER BY id FOR KEY SHARE;
  END IF;

  SELECT array_agg(DISTINCT mb_id ORDER BY mb_id) INTO v_mailbox_ids
  FROM (
    SELECT mb.id AS mb_id
      FROM public.mailboxes mb
     WHERE v_user_ids IS NOT NULL
       AND mb.user_id = ANY(v_user_ids)
       AND mb.is_primary
    UNION
    SELECT t.mailbox_id AS mb_id
      FROM public.tasks t
     WHERE t.list_id = p_list_id
       AND (
         (p_updates IS NOT NULL AND t.id IN (
           SELECT k::BIGINT FROM jsonb_object_keys(p_updates) AS k WHERE k ~ '^[0-9]+$'
         ))
         OR (p_destroys IS NOT NULL AND t.id IN (
           SELECT d::BIGINT FROM jsonb_array_elements_text(p_destroys) AS d WHERE d ~ '^[0-9]+$'
         ))
       )
  ) m;

  IF v_mailbox_ids IS NOT NULL THEN
    PERFORM 1 FROM public.mailboxes WHERE id = ANY(v_mailbox_ids) ORDER BY id FOR NO KEY UPDATE;
  END IF;

  SELECT state_seq INTO v_old_state FROM public.task_lists
  WHERE id = p_list_id AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL
  FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  -- ── create ────────────────────────────────────────────────────────────
  IF p_creates IS NOT NULL THEN
    SELECT id INTO v_mailbox_id FROM public.mailboxes WHERE user_id = p_user_id AND is_primary;

    FOR v_client_key, v_obj IN SELECT * FROM jsonb_each(p_creates)
    LOOP
      BEGIN
        IF v_mailbox_id IS NULL THEN
          RAISE EXCEPTION 'caller has no primary mailbox'
            USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"no primary mailbox"}';
        END IF;

        v_email := NULLIF(btrim(v_obj->>'assigneeEmail'), '');
        v_assignee_id := NULL;
        IF v_email IS NOT NULL THEN
          SELECT user_id INTO v_assignee_id FROM public.resolve_identity(v_email);
          IF v_assignee_id IS NULL OR public.task_list_role(p_list_id, v_assignee_id) IS NULL THEN
            RAISE EXCEPTION 'assigneeEmail % is not a member of this list', v_email
              USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"assignee is not a list member"}';
          END IF;
        END IF;

        v_key := NULL;
        IF v_obj->>'linkedMessageId' IS NOT NULL OR v_obj->>'linkedMessageReceivedAt' IS NOT NULL THEN
          v_key := public.task_message_key(v_mailbox_id, (v_obj->>'linkedMessageId')::BIGINT,
                                    (v_obj->>'linkedMessageReceivedAt')::TIMESTAMPTZ);
          IF v_key IS NULL THEN
            v_notCreated := v_notCreated || jsonb_build_object(v_client_key, jsonb_build_object('type','notFound'));
            CONTINUE;
          END IF;
        END IF;
        INSERT INTO public.tasks (
          mailbox_id, list_id, parent_id, title, description, status, priority,
          start_at, due_at, reminder_at, assignee_user_id,
          source_dedup_key, linked_message_id, linked_message_received_at, linked_event_id,
          categories, rrule, sort_order, checklist, jmap_state
        )
        SELECT v_mailbox_id, p_list_id,
          (SELECT id FROM public.tasks WHERE id = (v_obj->>'parentId')::BIGINT AND list_id = p_list_id),
          COALESCE(v_obj->>'title', 'Untitled Task'),
          v_obj->>'description',
          COALESCE(v_obj->>'status', 'needs-action'),
          COALESCE((v_obj->>'priority')::INT, 0),
          (v_obj->>'startAt')::TIMESTAMPTZ,
          (v_obj->>'dueAt')::TIMESTAMPTZ,
          (v_obj->>'reminderAt')::TIMESTAMPTZ,
          v_assignee_id,
          v_key, (v_obj->>'linkedMessageId')::BIGINT,
          (v_obj->>'linkedMessageReceivedAt')::TIMESTAMPTZ,
          (SELECT ce.id FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id
            WHERE ce.id = (v_obj->>'linkedEventId')::BIGINT AND c.mailbox_id = v_mailbox_id),
          COALESCE(array(SELECT jsonb_array_elements_text(v_obj->'categories')), '{}'),
          v_obj->>'recurrenceRule',
          -- Board order is PER-LIST (the plan's "board order is per-list" call).
          COALESCE((v_obj->>'sortOrder')::DOUBLE PRECISION,
                   (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM public.tasks WHERE list_id = p_list_id)),
          public.task_checklist_normalize(v_obj->'checklist'),
          -- Per-row jmap_state stays scoped to the creator's MAILBOX (not the
          -- list) — trg_journal_task (V095) journals this write under
          -- v_mailbox_id automatically, keeping the creator's own personal
          -- Task/changes cursor truthful even though the row is list-owned.
          (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM public.tasks WHERE mailbox_id = v_mailbox_id)
        WHERE public.task_list_role(p_list_id, p_user_id) IS NOT NULL
        RETURNING id INTO v_id;

        IF NOT FOUND THEN
          v_notCreated := v_notCreated || jsonb_build_object(v_client_key,
            jsonb_build_object('type', 'notFound', 'description', 'task list not found'));
          CONTINUE;
        END IF;
        PERFORM public.notify_task_list_state(p_list_id, 'task_created', v_id);

        IF v_assignee_id IS NOT NULL AND v_assignee_id IS DISTINCT FROM p_user_id THEN
          BEGIN
            PERFORM public.notify_task_assignee(v_mailbox_id, v_id, v_assignee_id, v_obj->>'title');
          EXCEPTION WHEN OTHERS THEN
            NULL; -- ponytail: best-effort notification, not load-bearing for the create
          END;
        END IF;

        v_created := v_created || jsonb_build_object(v_client_key, jsonb_build_object('id', v_id::TEXT));
      EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
        IF v_constraint <> 'tasks_mailbox_source_dedup_uidx' THEN RAISE; END IF;
        v_notCreated := v_notCreated || jsonb_build_object(v_client_key, jsonb_build_object('type','alreadyExists'));
      WHEN OTHERS THEN
        v_notCreated := v_notCreated || jsonb_build_object(
          v_client_key, jsonb_build_object('type', 'invalidArguments', 'description', 'creation failed'));
      END;
    END LOOP;
  END IF;

  -- ── update ────────────────────────────────────────────────────────────
  IF p_updates IS NOT NULL THEN
    FOR v_id, v_patch IN SELECT k::BIGINT, v FROM jsonb_each(p_updates) AS t(k, v) ORDER BY k::BIGINT
    LOOP
      BEGIN
        v_assignee_set := v_patch ? 'assigneeEmail';
        v_assignee_id  := NULL;
        IF v_assignee_set THEN
          v_email := NULLIF(btrim(v_patch->>'assigneeEmail'), '');
          IF v_email IS NOT NULL THEN
            SELECT user_id INTO v_assignee_id FROM public.resolve_identity(v_email);
            IF v_assignee_id IS NULL OR public.task_list_role(p_list_id, v_assignee_id) IS NULL THEN
              RAISE EXCEPTION 'assigneeEmail % is not a member of this list', v_email
                USING ERRCODE = 'BZ133', HINT = '{"type":"invalidArguments","detail":"assignee is not a list member"}';
            END IF;
          END IF;
        END IF;

        SELECT status, assignee_user_id, due_at, reminder_at
        INTO v_prev_status, v_prev_assignee, v_prev_due, v_prev_reminder
        FROM public.tasks WHERE id = v_id AND list_id = p_list_id
          AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL FOR UPDATE;

        UPDATE public.tasks SET
          title = COALESCE(v_patch->>'title', title),
          description = COALESCE(v_patch->>'description', description),
          status = COALESCE(v_patch->>'status', status),
          priority = COALESCE((v_patch->>'priority')::INT, priority),
          start_at = CASE WHEN v_patch ? 'startAt' THEN (v_patch->>'startAt')::TIMESTAMPTZ ELSE start_at END,
          due_at = CASE WHEN v_patch ? 'dueAt' THEN (v_patch->>'dueAt')::TIMESTAMPTZ ELSE due_at END,
          reminder_at = CASE WHEN v_patch ? 'reminderAt' THEN (v_patch->>'reminderAt')::TIMESTAMPTZ ELSE reminder_at END,
          completed_at = CASE
            WHEN v_patch->>'status' = 'completed' AND status != 'completed' AND NOT v_patch ? 'completedAt' THEN now()
            WHEN v_patch ? 'completedAt' THEN (v_patch->>'completedAt')::TIMESTAMPTZ
            WHEN v_patch ? 'status' AND v_patch->>'status' != 'completed' AND status = 'completed' THEN NULL
            ELSE completed_at
          END,
          assignee_user_id = CASE WHEN v_assignee_set THEN v_assignee_id ELSE assignee_user_id END,
          parent_id = CASE
            WHEN v_patch ? 'parentId' THEN
              (SELECT id FROM public.tasks WHERE id = NULLIF(v_patch->>'parentId', '')::BIGINT
                 AND list_id = p_list_id AND id <> v_id)
            ELSE parent_id
          END,
          categories = CASE WHEN v_patch ? 'categories'
            THEN ARRAY(SELECT jsonb_array_elements_text(v_patch->'categories')) ELSE categories END,
          rrule = COALESCE(v_patch->>'recurrenceRule', rrule),
          sort_order = COALESCE((v_patch->>'sortOrder')::DOUBLE PRECISION, sort_order),
          checklist = CASE WHEN v_patch ? 'checklist'
            THEN public.task_checklist_normalize(v_patch->'checklist') ELSE checklist END,
          updated_at = now(),
          jmap_state = jmap_state + 1
        WHERE id = v_id AND list_id = p_list_id
          AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL
        RETURNING * INTO v_row;

        IF FOUND THEN
          PERFORM public.notify_task_list_state(p_list_id, 'task_updated', v_id);

          IF v_row.status IS DISTINCT FROM v_prev_status THEN
            INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'status_change',
                    jsonb_build_object('old', v_prev_status, 'new', v_row.status));
          END IF;
          IF v_row.assignee_user_id IS DISTINCT FROM v_prev_assignee THEN
            INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'assignee_change',
                    jsonb_build_object('old', v_prev_assignee, 'new', v_row.assignee_user_id));
          END IF;
          IF v_row.due_at IS DISTINCT FROM v_prev_due THEN
            INSERT INTO public.task_activity (task_id, mailbox_id, author_user_id, kind, meta)
            VALUES (v_id, v_row.mailbox_id, p_user_id, 'due_change',
                    jsonb_build_object('old', v_prev_due, 'new', v_row.due_at));
          END IF;

          IF v_assignee_set AND v_assignee_id IS NOT NULL
             AND v_assignee_id IS DISTINCT FROM v_prev_assignee THEN
            BEGIN
              PERFORM public.notify_task_assignee(v_row.mailbox_id, v_id, v_assignee_id, v_row.title);
            EXCEPTION WHEN OTHERS THEN
              NULL; -- ponytail: best-effort notification, not load-bearing for the update
            END;
          END IF;

          -- Recurring regeneration (mirrors jmap_task_set_update): the
          -- spawned successor carries list_id forward so the series stays
          -- in the same shared list.
          IF v_patch->>'status' = 'completed'
             AND COALESCE(v_prev_status, '') <> 'completed'
             AND v_row.rrule IS NOT NULL AND v_row.rrule <> '' THEN

            v_rr_count := substring(v_row.rrule FROM 'COUNT=(\d+)')::INT;
            v_anchor   := COALESCE(v_row.due_at, v_row.start_at);

            IF v_anchor IS NOT NULL AND (v_rr_count IS NULL OR v_rr_count > 1) THEN
              SELECT MIN(occ_start) INTO v_next
              FROM public.expand_recurrence(v_anchor, v_anchor, v_row.rrule,
                                     v_anchor + INTERVAL '1 microsecond',
                                     'infinity'::TIMESTAMPTZ)
              WHERE occ_start > v_anchor;

              IF v_next IS NOT NULL THEN
                v_delta := v_next - v_anchor;
                v_new_rrule := CASE WHEN v_rr_count IS NOT NULL
                  THEN regexp_replace(v_row.rrule, 'COUNT=\d+', 'COUNT=' || (v_rr_count - 1))
                  ELSE v_row.rrule END;

                INSERT INTO public.tasks (
                  mailbox_id, list_id, parent_id, title, description, status, priority,
                  start_at, due_at, reminder_at, assignee_user_id,
                  linked_message_id, linked_message_received_at, linked_event_id,
                  categories, rrule, sort_order, jmap_state
                )
                SELECT v_row.mailbox_id, p_list_id, v_row.parent_id, v_row.title, v_row.description,
                  'needs-action', v_row.priority,
                  CASE WHEN v_row.start_at    IS NOT NULL THEN v_row.start_at    + v_delta END,
                  CASE WHEN v_row.due_at      IS NOT NULL THEN v_row.due_at      + v_delta END,
                  CASE WHEN v_row.reminder_at IS NOT NULL THEN v_row.reminder_at + v_delta END,
                  v_row.assignee_user_id,
                  v_row.linked_message_id, v_row.linked_message_received_at, v_row.linked_event_id,
                  v_row.categories, v_new_rrule,
                  (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM public.tasks WHERE list_id = p_list_id),
                  (SELECT COALESCE(MAX(jmap_state), 0) + 1 FROM public.tasks WHERE mailbox_id = v_row.mailbox_id)
                WHERE public.task_list_role(p_list_id, p_user_id) IS NOT NULL
                RETURNING id INTO v_new_id;

                IF FOUND THEN
                  PERFORM public.notify_task_list_state(p_list_id, 'task_created', v_new_id);
                END IF;
              END IF;
            END IF;
          END IF;
          IF v_row.reminder_at IS DISTINCT FROM v_prev_reminder
             OR v_prev_status IN ('completed','cancelled')
             OR v_row.status IN ('completed','cancelled') THEN
            PERFORM public.cancel_source_reminders(v_row.mailbox_id, 'task', v_id);
          END IF;
          IF v_prev_status NOT IN ('completed','cancelled') AND v_row.status IN ('completed','cancelled') THEN
            PERFORM public.finish_task_followup(v_row.mailbox_id, v_id, p_user_id);
          END IF;
          v_updated := v_updated || to_jsonb(v_id);
        ELSE
          v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'notFound', 'description', 'task not found'));
        END IF;
      EXCEPTION WHEN OTHERS THEN
        v_notUpdated := v_notUpdated || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'invalidArguments', 'description', 'update failed'));
      END;
    END LOOP;
  END IF;

  -- ── destroy ───────────────────────────────────────────────────────────
  IF p_destroys IS NOT NULL THEN
    FOR v_id IN SELECT d::BIGINT FROM jsonb_array_elements_text(p_destroys) AS d ORDER BY d::BIGINT
    LOOP
      BEGIN
        DELETE FROM public.tasks WHERE id = v_id AND list_id = p_list_id
          AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL RETURNING mailbox_id INTO v_mailbox_id;
        IF FOUND THEN
          PERFORM public.cancel_source_reminders(v_mailbox_id, 'task', v_id);
          v_destroyed := v_destroyed || to_jsonb(v_id);
          PERFORM public.notify_task_list_state(p_list_id, 'task_destroyed', v_id);
        ELSE
          v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
            jsonb_build_object('type', 'notFound', 'description', 'task not found'));
        END IF;
      EXCEPTION WHEN OTHERS THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'serverFail', 'description', 'destroy failed'));
      END;
    END LOOP;
  END IF;

  -- A revocation during the batch aborts any earlier mutations and pushes.
  SELECT state_seq INTO v_new_state FROM public.task_lists
  WHERE id = p_list_id AND public.task_list_role(p_list_id, p_user_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'task list not found'
      USING ERRCODE = 'BZ132', HINT = '{"type":"notFound"}';
  END IF;

  RETURN jsonb_build_object(
    'listId', p_list_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'created', v_created, 'notCreated', v_notCreated,
    'updated', v_updated, 'notUpdated', v_notUpdated,
    'destroyed', v_destroyed, 'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

-- Source: sql/reducers/trg_drive_vc_refcount_inc_fn.sql

CREATE OR REPLACE FUNCTION public.trg_drive_vc_refcount_inc_fn() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_mode text;
  v_until timestamptz;
BEGIN
  IF TG_RELID <> 'public.drive_version_chunks'::regclass OR TG_OP <> 'INSERT' OR TG_WHEN <> 'AFTER' THEN
    RAISE EXCEPTION 'unexpected manifest trigger binding' USING ERRCODE='42501';
  END IF;
  -- Consume only the authenticated author's live proof for this content
  -- key, before locking its chunk. Branch merges copy existing content.
  -- A readable reference or a repeated digest may have no proof to spend.
  IF NEW.stream='content' AND NULLIF(current_setting('app.current_user_id',true),'') IS NOT NULL THEN
    DELETE FROM public.drive_upload_authorizations ua
     USING public.drive_file_versions v
      JOIN public.drive_nodes n ON n.id=v.file_node_id AND n.space_id=v.space_id
      JOIN public.drive_spaces s ON s.id=v.space_id
      JOIN public.drive_acl_generations g ON g.space_id=s.id
     WHERE v.id=NEW.version_id AND v.merged_from_version_id IS NULL
       AND NEW.ordinal::bigint*v.chunk_size<v.size_bytes
       AND v.author_user_id::text=current_setting('app.current_user_id',true)
       AND ua.user_id=v.author_user_id AND ua.space_id=v.space_id AND ua.target_node_id=v.file_node_id
       AND ua.scope_key=NEW.scope_key AND ua.sha256=NEW.chunk_sha256
       AND ua.scope_key=CASE WHEN s.classification='regular' THEN 'g' ELSE 's'||s.id END
       AND s.acl_mode='acl' AND ua.acl_epoch=g.epoch AND ua.expires_at>now()
       AND n.kind='file' AND n.deleted_at IS NULL AND n.purged_at IS NULL
       AND NOT public.is_guest_account(ua.user_id)
       AND public.drive_runtime_has_node_capability(ua.user_id,n.id,'modify_content');
  END IF;
  UPDATE public.drive_chunks SET ref_count=ref_count+1
   WHERE scope_key=NEW.scope_key AND sha256=NEW.chunk_sha256;
  IF NEW.scope_key='g' AND NEW.stream='content' THEN
    SELECT s.worm_mode INTO v_mode
      FROM public.drive_file_versions v
      JOIN public.drive_spaces s ON s.id=v.space_id
     WHERE v.id=NEW.version_id AND s.classification='gxp';
    IF FOUND THEN
      SELECT p.deadline INTO v_until FROM public.drive_worm_policy(
        NEW.scope_key,NEW.chunk_sha256) p;
      IF v_until IS NULL THEN
        RAISE EXCEPTION 'missing global retention policy' USING ERRCODE='BZ145',
          HINT='{"type":"immutable","detail":"retention policy unavailable"}';
      END IF;
      UPDATE public.drive_chunks c
         SET retain_until=v_until,
             worm_applied_until=CASE WHEN v_mode='compliance' THEN NULL ELSE c.worm_applied_until END
       WHERE c.scope_key=NEW.scope_key AND c.sha256=NEW.chunk_sha256
         AND v_until>now();
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

-- Source: sql/reducers/trg_drive_worm_policy_fn.sql

CREATE OR REPLACE FUNCTION public.trg_drive_worm_policy_fn() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_chunk record;
  v_until timestamptz;
  v_stronger boolean;
BEGIN
  IF TG_RELID <> 'public.drive_spaces'::regclass OR TG_OP <> 'UPDATE' OR TG_WHEN <> 'AFTER' THEN
    RAISE EXCEPTION 'unexpected policy trigger binding' USING ERRCODE='42501';
  END IF;
  v_stronger := NEW.worm_mode='compliance' AND
    (OLD.classification<>'gxp' OR OLD.worm_mode IS DISTINCT FROM NEW.worm_mode);
  FOR v_chunk IN
    SELECT c.scope_key,c.sha256,c.retain_until FROM public.drive_chunks c
    JOIN (
      SELECT DISTINCT vc.scope_key,vc.chunk_sha256
        FROM public.drive_file_versions v
        JOIN public.drive_version_chunks vc ON vc.version_id=v.id AND vc.stream='content'
       WHERE v.space_id=NEW.id AND vc.scope_key IN ('g','s'||NEW.id)
    ) owned ON owned.scope_key=c.scope_key AND owned.chunk_sha256=c.sha256
    ORDER BY c.scope_key,c.sha256 FOR UPDATE OF c
  LOOP
    -- Check retention only after locking. Another referencing space could
    -- be establishing the first window while this policy change waits.
    CONTINUE WHEN v_chunk.retain_until IS NULL;
    SELECT p.deadline INTO v_until FROM public.drive_worm_policy(
      v_chunk.scope_key,v_chunk.sha256) p;
    IF v_until IS NULL THEN
      RAISE EXCEPTION 'missing retention policy' USING ERRCODE='BZ145',
        HINT='{"type":"immutable","detail":"retention policy unavailable"}';
    END IF;
    UPDATE public.drive_chunks c
       SET retain_until=v_until,
           worm_applied_until=CASE WHEN v_stronger THEN NULL ELSE c.worm_applied_until END
     WHERE c.scope_key=v_chunk.scope_key AND c.sha256=v_chunk.sha256
       AND c.retain_until IS NOT NULL AND v_until>now()
       AND (v_stronger OR v_until>c.retain_until);
  END LOOP;
  RETURN NEW;
END;
$$;

-- Source: sql/reducers/trg_outbound_queue_status_guard.sql

CREATE OR REPLACE FUNCTION public.trg_outbound_queue_status_guard()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_maintenance boolean := pg_catalog.pg_has_role(current_user, 'setjoin_owner', 'USAGE');
  v_block boolean;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status IN ('sending','uncertain') AND NOT v_maintenance THEN
      RAISE EXCEPTION 'Cannot insert % queue item %', NEW.status, NEW.id
        USING ERRCODE = 'BZ012', HINT = jsonb_build_object(
          'type','immutable_status','id',NEW.id,'from_status','new','to_status',NEW.status)::text;
    END IF;
    RETURN NEW;
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.status IN ('sending','uncertain') AND NOT v_maintenance THEN
      RAISE EXCEPTION 'Cannot remove % queue item %', OLD.status, OLD.id
        USING ERRCODE = 'BZ012', HINT = jsonb_build_object(
          'type','immutable_status','id',OLD.id,'from_status',OLD.status,'to_status','deleted')::text;
    END IF;
    RETURN OLD;
  END IF;

  v_block := OLD.status IN ('delivered','bounced','uncertain') AND NEW.status IS DISTINCT FROM OLD.status;
  IF NOT v_maintenance THEN
    IF OLD.status = 'uncertain' THEN
      v_block := true;
    ELSIF current_user <> 'setjoin_worker' THEN
      -- Do not read the private claims table on the application connection.
      v_block := v_block OR OLD.status = 'sending' OR NEW.status IN ('sending','uncertain');
    ELSIF OLD.status = 'sending' THEN
      -- Settlement and release consume the locked claim before changing
      -- the queue row. Recovery can also hold an expired, mismatched claim.
      v_block := NEW.status = 'sending' OR EXISTS (
        SELECT 1 FROM public.smtp_outbound_claims c WHERE c.queue_id = OLD.id
          AND (NEW.status <> 'uncertain' OR c.lease_until > clock_timestamp() OR
               (c.mailbox_id IS NOT DISTINCT FROM OLD.mailbox_id AND c.attempt = OLD.attempt_count))
      );
    END IF;
  END IF;
  IF v_block THEN
    RAISE EXCEPTION 'Cannot change status of % item from % to %', OLD.id, OLD.status, NEW.status
      USING ERRCODE = 'BZ012', HINT = jsonb_build_object(
        'type','immutable_status','id',OLD.id,'from_status',OLD.status,'to_status',NEW.status)::text;
  END IF;
  RETURN NEW;
END $$;

-- Source: sql/reducers/jmap_email.sql

CREATE OR REPLACE FUNCTION jmap_email_set_destroy(
  p_mailbox_id BIGINT,
  p_ids        BIGINT[]
) RETURNS JSONB AS $$
DECLARE
  v_destroyed      JSONB    := '[]'::JSONB;
  v_notDestroyed   JSONB    := '{}'::JSONB;
  v_old_state      BIGINT;
  v_new_state      BIGINT;
  v_id             BIGINT;
  v_received_at    TIMESTAMPTZ;
  v_trash_id       BIGINT;
  -- ponytail: collect successful ids → ONE bump + N journal rows + ONE push after loop.
  v_destroyed_ids  BIGINT[] := '{}'::BIGINT[];
  v_destroyed_tags BIGINT[] := '{}'::BIGINT[];
  v_destroyed_uids BIGINT[] := '{}'::BIGINT[];
  v_primary_tag    BIGINT;
  v_imap_uid       BIGINT;
  v_size_bytes     BIGINT;
  v_idx            INT;
BEGIN
  -- Capture oldState and lock mailbox before any tag/message reads or writes.
  SELECT jmap_email_state INTO v_old_state FROM public.mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;
  v_new_state := v_old_state;

  SELECT id INTO v_trash_id FROM public.tags
  WHERE name = 'Trash' AND mailbox_id = p_mailbox_id;

  -- Capture oldState + acquire canonical #481 mailbox lock BEFORE mutating messages.
  SELECT jmap_email_state INTO v_old_state FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  v_new_state := v_old_state;

  FOR v_id IN SELECT x FROM unnest(COALESCE(p_ids, ARRAY[]::BIGINT[])) AS x ORDER BY x
  LOOP
    BEGIN
      -- Verify message exists and get metadata
      SELECT received_at, size_bytes, imap_uid INTO v_received_at, v_size_bytes, v_imap_uid
      FROM public.messages
      WHERE id = v_id AND mailbox_id = p_mailbox_id AND NOT is_deleted FOR UPDATE;

      IF NOT FOUND THEN
        v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
          jsonb_build_object('type', 'notFound'));
        CONTINUE;
      END IF;

      UPDATE public.messages SET flag_reminder_at = NULL
      WHERE mailbox_id = p_mailbox_id AND id = v_id AND received_at = v_received_at;
      PERFORM public.cancel_source_reminders(p_mailbox_id, 'flag', v_id);

      -- Archive and mute can leave a label primary, even alongside Trash.
      -- Use the pre-destroy location for both the decision and the journal.
      SELECT mt.tag_id INTO v_primary_tag
      FROM public.message_tags mt
      JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
      WHERE mt.message_id = v_id AND mt.received_at = v_received_at
        AND t.exclusive_group = 'location'
      ORDER BY mt.is_primary DESC, mt.tag_id
      LIMIT 1;

      IF v_trash_id IS NOT NULL AND v_primary_tag IS DISTINCT FROM v_trash_id THEN
        -- Move to Trash through the single location seam. p_notify=FALSE: the
        -- post-loop batch bump below owns the single bump + push.
        PERFORM public.transition_message_location(v_id, v_received_at, 'Trash', p_mailbox_id, 'user', FALSE);
      ELSE
        -- Already in Trash (or no Trash tag exists) → soft-delete
        DELETE FROM public.message_tags mt
        USING public.messages m
        WHERE mt.message_id = v_id AND mt.received_at = v_received_at
          AND m.id = mt.message_id AND m.received_at = mt.received_at
          AND m.mailbox_id = p_mailbox_id;

        UPDATE public.messages SET is_deleted = TRUE, deleted_at = NOW()
        WHERE id = v_id AND received_at = v_received_at
          AND mailbox_id = p_mailbox_id;

        -- Adjust quota: soft-deleted messages don't count
        UPDATE public.mailboxes SET used_bytes = GREATEST(0, used_bytes - v_size_bytes)
        WHERE id = p_mailbox_id;
      END IF;

      -- Collect id + pre-destroy folder/UID for the post-loop batch bump.
      v_destroyed_ids  := array_append(v_destroyed_ids,  v_id);
      v_destroyed_tags := array_append(v_destroyed_tags, v_primary_tag);
      v_destroyed_uids := array_append(v_destroyed_uids, v_imap_uid);
      v_destroyed := v_destroyed || to_jsonb(v_id::TEXT);
    EXCEPTION WHEN OTHERS THEN
      v_notDestroyed := v_notDestroyed || jsonb_build_object(v_id::TEXT,
        jsonb_build_object('type', 'invalidArguments', 'description', 'Destroy failed'));
    END;
  END LOOP;

  -- Batch-collapse (offline #3, #554): ONE bump + N precise journal rows at that seq + ONE push.
  IF array_length(v_destroyed_ids, 1) IS NOT NULL THEN
    v_new_state := public.bump_email_state(p_mailbox_id);
    FOR v_idx IN 1..array_length(v_destroyed_ids, 1) LOOP
      PERFORM public.append_email_change(
        p_mailbox_id, v_new_state, v_destroyed_ids[v_idx], 'destroyed',
        v_destroyed_tags[v_idx], v_destroyed_uids[v_idx]
      );
    END LOOP;
    PERFORM public.app_notify('tag:' || p_mailbox_id, json_build_object(
      'event', 'state_change', 'tag_id', NULL, 'state', v_new_state)::TEXT);
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Email');
  END IF;

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', v_old_state::TEXT,
    'newState', v_new_state::TEXT,
    'destroyed', v_destroyed,
    'notDestroyed', v_notDestroyed
  );
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

-- Source: sql/reducers/utils_tags.sql

CREATE OR REPLACE FUNCTION set_message_location(
    p_message_id    BIGINT,
    p_received_at   TIMESTAMPTZ,
    p_tag_name      TEXT,
    p_mailbox_id    BIGINT,
    p_added_by      TEXT DEFAULT 'user'
) RETURNS VOID AS $$
BEGIN
    -- tag_message scopes the tag alone. Lock the owning message before
    -- changing memberships, even when another mailbox also has this tag.
    PERFORM 1 FROM public.messages
    WHERE id = p_message_id AND received_at = p_received_at
      AND mailbox_id = p_mailbox_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Tag % unavailable for message in mailbox %', p_tag_name, p_mailbox_id
          USING ERRCODE = 'BZ019',
                HINT = jsonb_build_object('type', 'tag_not_found', 'tag_name', p_tag_name,
                                          'mailbox_id', p_mailbox_id)::TEXT;
    END IF;

    -- Remove all existing location tags
    DELETE FROM public.message_tags mt
    USING public.tags t
    WHERE mt.message_id = p_message_id
      AND mt.received_at = p_received_at
      AND mt.tag_id = t.id
      AND t.mailbox_id = p_mailbox_id
      AND t.exclusive_group = 'location';

    -- Preserve surviving labels and their membership UIDs. Only the new
    -- location should be primary, even after a label-only Archive.
    UPDATE public.message_tags mt
    SET is_primary = FALSE
    FROM public.tags t
    WHERE mt.message_id = p_message_id AND mt.received_at = p_received_at
      AND mt.is_primary AND mt.tag_id = t.id AND t.mailbox_id = p_mailbox_id;

    PERFORM public.tag_message(p_message_id, p_received_at, p_tag_name, p_mailbox_id, p_added_by, TRUE);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

-- Source: sql/reducers/calendar_sharing.sql

CREATE OR REPLACE FUNCTION jmap_calendar_share_set(
  p_mailbox_id  BIGINT,
  p_calendar_id BIGINT,
  p_grants      JSONB DEFAULT '[]'::JSONB,
  p_revokes     JSONB DEFAULT '[]'::JSONB
) RETURNS JSONB AS $$
DECLARE
  v_owner_mbox  BIGINT;
  v_owner_uid   BIGINT;
  v_caller_uid  BIGINT;
  v_is_owner    BOOLEAN := FALSE;
  v_is_admin    BOOLEAN := FALSE;
  v_changes     JSONB;
  v_target_uid  BIGINT;
  v_target_uids BIGINT[];
  v_locked_uids BIGINT[];
  v_locked_mboxes BIGINT[];
  v_level       TEXT;
  v_prev_level  TEXT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NOT public.rls_mailbox_in_scope(p_mailbox_id) THEN
      RAISE EXCEPTION 'Not authorized to manage shares on this calendar'
        USING ERRCODE = 'BZ001',
              HINT = '{"type":"forbidden","calendar_id":"' || p_calendar_id || '"}';
    END IF;
  END IF;

  SELECT mailbox_id INTO v_owner_mbox FROM public.calendars WHERE id = p_calendar_id;
  IF v_owner_mbox IS NULL THEN
    RAISE EXCEPTION 'Calendar not found'
      USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
  END IF;

  -- Canonical lock order: users (ORDER BY id) -> mailboxes (ORDER BY id) -> calendars.
  -- Resolve aliases once for both locking and mutation. Last valid grant
  -- wins for each user, then an explicit revoke takes precedence.
  SELECT array_agg(DISTINCT ri.user_id ORDER BY ri.user_id),
         jsonb_object_agg(ri.user_id::text, req.level ORDER BY req.revoking, req.ord)
    INTO v_target_uids, v_changes
  FROM (
    SELECT g->>'userEmail' AS email, g->>'level' AS level, false AS revoking, ord
      FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_grants) = 'array' THEN p_grants ELSE '[]'::JSONB END)
           WITH ORDINALITY AS grants(g, ord)
     WHERE g->>'level' IN ('freebusy', 'read', 'write', 'admin')
    UNION ALL
    SELECT r->>'userEmail', NULL::text, true, ord
      FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_revokes) = 'array' THEN p_revokes ELSE '[]'::JSONB END)
           WITH ORDINALITY AS revokes(r, ord)
  ) req
  CROSS JOIN LATERAL public.resolve_identity(req.email) ri
  WHERE ri.user_id IS NOT NULL;

  -- A delete can win after identity resolution. Treat a missing target
  -- like an unresolved address and apply changes only to users we locked.
  v_locked_uids := ARRAY(
    SELECT id FROM public.users WHERE id = ANY(v_target_uids) ORDER BY id FOR KEY SHARE
  );

  v_locked_mboxes := ARRAY(
    SELECT id FROM public.mailboxes WHERE id IN (p_mailbox_id, v_owner_mbox) ORDER BY id FOR KEY SHARE
  );
  IF (p_mailbox_id = ANY(v_locked_mboxes) AND v_owner_mbox = ANY(v_locked_mboxes)) IS NOT TRUE THEN
    RAISE EXCEPTION 'Calendar not found'
      USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
  END IF;

  PERFORM 1 FROM public.calendars
   WHERE id = p_calendar_id AND mailbox_id = v_owner_mbox FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found'
      USING ERRCODE = 'BZ001', HINT = '{"type":"forbidden"}';
  END IF;

  -- Owner = the account's mailbox owns the calendar. Re-checked under lock.
  v_is_owner := (v_owner_mbox = p_mailbox_id);

  -- Admin grantee: the caller's user holds an 'admin' grant on this calendar.
  -- Resolve the user behind the caller's mailbox via the one resolver seam
  -- (ADR-003), not a hand-join of `mailboxes`. NULL (shared mailbox) → no admin
  -- grant, identical to the prior hand-join.
  SELECT user_id INTO v_owner_uid FROM public.mailboxes WHERE id = v_owner_mbox;
  SELECT user_id INTO v_caller_uid FROM account_scope(p_mailbox_id);
  IF v_caller_uid IS NOT NULL THEN
    v_is_admin := EXISTS (
      SELECT 1 FROM public.calendar_acls
      WHERE calendar_id = p_calendar_id AND user_id = v_caller_uid AND permission = 'admin'
    );
  END IF;

  IF (v_is_owner OR v_is_admin) IS NOT TRUE THEN
    RAISE EXCEPTION 'Not authorized to manage shares on this calendar'
      USING ERRCODE = 'BZ001',
            HINT = '{"type":"forbidden","calendar_id":"' || p_calendar_id || '"}';
  END IF;

  -- emit_scope_revoked checks live admin authority. Process the caller
  -- last across BOTH input arrays, including a grant followed by a revoke.
  FOR v_target_uid, v_level IN
    SELECT u.id, v_changes ->> u.id::text
      FROM unnest(v_locked_uids) AS u(id)
     ORDER BY (u.id = v_caller_uid), u.id
  LOOP
    SELECT permission INTO v_prev_level
      FROM public.calendar_acls
     WHERE calendar_id = p_calendar_id AND user_id = v_target_uid;
    IF v_prev_level IS NOT NULL AND v_target_uid IS DISTINCT FROM v_owner_uid
       AND (v_level IS NULL OR
            array_position(ARRAY['freebusy','read','write','admin'], v_level)
            < array_position(ARRAY['freebusy','read','write','admin'], v_prev_level)) THEN
      PERFORM public.emit_scope_revoked(
        v_target_uid, 'mailbox', v_owner_mbox, 'calendar_share_revoked', NULL
      );
    END IF;
    IF v_level IS NULL THEN
      DELETE FROM public.calendar_acls WHERE calendar_id = p_calendar_id AND user_id = v_target_uid;
    ELSE
      INSERT INTO public.calendar_acls (calendar_id, user_id, permission)
      VALUES (p_calendar_id, v_target_uid, v_level)
      ON CONFLICT (calendar_id, user_id) DO UPDATE SET permission = EXCLUDED.permission;
    END IF;
  END LOOP;

  -- Reflect whether any grant remains on is_shared (the business UPDATE); the
  -- jmap_state bump + push route through the calendar seam (no event) below.
  UPDATE public.calendars
  SET is_shared = EXISTS (SELECT 1 FROM public.calendar_acls WHERE calendar_id = p_calendar_id),
      updated_at = now()
  WHERE id = p_calendar_id AND mailbox_id = v_owner_mbox;

  -- Bump calendars.jmap_state (scoped to the owner mailbox) + push
  -- {event:'calendar_shared', calendar_id} on calendar:{owner_mailbox_id}.
  PERFORM notify_calendar_state(v_owner_mbox, NULL, p_calendar_id, 'calendar_shared');

  RETURN jsonb_build_object(
    'ok', TRUE,
    'calendarId', p_calendar_id::TEXT,
    'newState', (SELECT jmap_state FROM public.calendars WHERE id = p_calendar_id)::TEXT
  );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;

-- Source: sql/reducers/calendar_itip.sql

CREATE OR REPLACE FUNCTION public.calendar_lock_rsvp_grant(
  p_mailbox_id BIGINT, p_actor_user_id BIGINT
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF NOT public.rls_caller_is_privileged() AND (
    public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE OR
    p_actor_user_id IS NULL OR
    p_actor_user_id IS DISTINCT FROM
      NULLIF(current_setting('app.current_user_id', true), '')::bigint
  ) THEN
    RETURN FALSE;
  END IF;

  PERFORM 1 FROM public.mailbox_delegates d
   WHERE d.mailbox_id = p_mailbox_id AND d.user_id = p_actor_user_id
     AND d.permission IN ('full_access', 'manage_calendar')
   ORDER BY d.permission FOR SHARE;
  RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION jmap_calendar_event_rsvp(
  p_mailbox_id     BIGINT,
  p_event_id       BIGINT,
  p_attendee_email TEXT,
  p_status         TEXT,
  p_on_behalf_of   BIGINT DEFAULT NULL
) RETURNS JSONB SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_calendar_id BIGINT;
  v_new_state   BIGINT;
BEGIN
  IF p_status NOT IN ('accepted', 'tentative', 'declined') THEN
    RETURN jsonb_build_object('type', 'invalidArguments',
      'description', 'status must be accepted, tentative, or declined');
  END IF;

  PERFORM 1 FROM public.mailboxes
   WHERE id = p_mailbox_id
     AND (p_on_behalf_of IS NULL OR (is_primary AND lower(email) = lower(p_attendee_email)))
   FOR KEY SHARE;

  -- Match the mailbox -> grant -> calendar lock order of delegated edits.
  IF p_on_behalf_of IS NOT NULL THEN
    IF NOT FOUND OR public.calendar_lock_rsvp_grant(p_mailbox_id, p_on_behalf_of) IS NOT TRUE THEN
      RETURN jsonb_build_object('type', 'forbidden',
        'description', 'Not authorized to respond on behalf of this mailbox');
    END IF;
  END IF;

  SELECT c.id INTO v_calendar_id
  FROM calendars c
  JOIN calendar_events ce ON ce.calendar_id = c.id
  WHERE ce.id = p_event_id AND c.mailbox_id = p_mailbox_id
  FOR SHARE OF c;

  IF FOUND THEN
    PERFORM 1 FROM calendar_events
    WHERE id = p_event_id AND calendar_id = v_calendar_id
    FOR NO KEY UPDATE;
  END IF;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound',
      'description', 'Event not found in this account');
  END IF;

  UPDATE event_attendees SET status = p_status
  WHERE event_id = p_event_id AND lower(email) = lower(p_attendee_email);

  IF NOT FOUND THEN
    RETURN jsonb_build_object('type', 'notFound',
      'description', 'Attendee not found for this event');
  END IF;

  UPDATE calendar_events SET
    jmap_state = jmap_state + 1,
    updated_at = now(),
    etag = generate_etag()
  WHERE id = p_event_id AND calendar_id = v_calendar_id;

  PERFORM app_notify(
    'calendar:' || p_mailbox_id,
    json_build_object(
      'event', 'rsvp',
      'event_id', p_event_id,
      'attendee', p_attendee_email,
      'status', p_status
    )::text
  );

  -- A4: the CalendarEvent /changes token is the monotonic entity_state counter
  -- (the UPDATE above fired trg_journal_calendar_event → journaled 'updated' at a
  -- fresh bump), not MAX(calendar_events.jmap_state).
  v_new_state := entity_state(p_mailbox_id, 'CalendarEvent');

  RETURN jsonb_build_object(
    'accountId', p_mailbox_id::TEXT,
    'oldState', (v_new_state - 1)::TEXT,
    'newState', v_new_state::TEXT,
    'updated', to_jsonb(p_event_id)
  );
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/mail_draft_replace.sql

CREATE OR REPLACE FUNCTION mail_draft_replace(
  p_mailbox_id bigint,p_actor_user_id bigint,p_operation_id uuid,p_draft_session_id uuid,
  p_expected_epoch bigint,p_base_revision bigint,p_draft jsonb,p_request_digest text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_existing mail_work_operations%ROWTYPE; v_session mail_draft_collaboration%ROWTYPE;
  v_create jsonb; v_new_id bigint; v_new_received timestamptz; v_content_digest text;
  v_attachment_digest text; v_result jsonb; v_state bigint; v_sender text;
  v_old_imap_uid bigint; v_old_folder_id bigint; v_old_primary_tag bigint; v_email_state bigint;
  v_old_in_reply_to text; v_old_reply_parent_id bigint; v_old_reply_parent_received timestamptz;
  v_old_thread_id text; v_permissions text[];
BEGIN
  IF p_operation_id IS NULL OR p_draft_session_id IS NULL OR (p_expected_epoch>=1) IS NOT TRUE
     OR (p_base_revision>=1) IS NOT TRUE OR jsonb_typeof(p_draft) IS DISTINCT FROM 'object'
     OR octet_length(p_draft::text)>1048576 OR (p_request_digest~'^[0-9a-f]{64}$') IS NOT TRUE THEN
    RAISE EXCEPTION 'invalid shared draft replacement' USING ERRCODE='BZ301';
  END IF;
  IF NOT public.rls_caller_is_privileged() AND (
       public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE OR
       p_actor_user_id IS DISTINCT FROM
         NULLIF(current_setting('app.current_user_id',true),'')::bigint
  ) THEN
    RAISE EXCEPTION 'shared draft send permission required' USING ERRCODE='BZ005';
  END IF;
  -- Lock the actor, shared mailbox and authorizing grants before the lease (#481).
  PERFORM 1 FROM users WHERE id=p_actor_user_id AND enabled FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'shared draft send permission required' USING ERRCODE='BZ005';
  END IF;
  PERFORM 1 FROM mailboxes WHERE id=p_mailbox_id AND user_id IS NULL AND enabled FOR UPDATE;
  IF NOT FOUND OR public.mailbox_lifecycle_access_allowed(p_mailbox_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'shared draft send permission required' USING ERRCODE='BZ005';
  END IF;
  v_permissions:=ARRAY(
    SELECT d.permission FROM mailbox_delegates d
     WHERE d.mailbox_id=p_mailbox_id AND d.user_id=p_actor_user_id
       AND d.permission IN ('read','send_as','send_on_behalf','full_access')
     ORDER BY d.permission FOR SHARE
  );
  IF NOT (v_permissions && ARRAY['send_as','send_on_behalf','full_access'])
     OR mail_work_can_collaborate(p_mailbox_id,p_actor_user_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'shared draft send permission required' USING ERRCODE='BZ005';
  END IF;
  SELECT * INTO v_existing FROM mail_work_operations WHERE operation_id=p_operation_id;
  IF FOUND THEN
    IF v_existing.mailbox_id=p_mailbox_id AND v_existing.actor_user_id=p_actor_user_id
       AND v_existing.operation_kind='draft_save' AND v_existing.request_digest=p_request_digest THEN
      RETURN v_existing.result||jsonb_build_object('replayed',true,'current',
        mail_draft_get(p_mailbox_id,p_actor_user_id,ARRAY[p_draft_session_id])->'list'->0);
    END IF;
    RAISE EXCEPTION 'shared draft idempotency conflict' USING ERRCODE='BZ303';
  END IF;
  SELECT * INTO v_session FROM mail_draft_collaboration
   WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id FOR UPDATE;
  IF NOT FOUND OR v_session.state<>'active'
     OR v_session.lease_holder_user_id IS DISTINCT FROM p_actor_user_id
     OR (v_session.lease_expires_at>statement_timestamp()) IS NOT TRUE
     OR v_session.lease_epoch<>p_expected_epoch
     OR v_session.content_revision<>p_base_revision THEN
    RAISE EXCEPTION 'shared draft revision or lease is stale' USING ERRCODE='BZ304';
  END IF;
  v_sender:=lower(p_draft->'from'->0->>'email');
  IF v_sender IS NULL OR v_sender<>lower(v_session.final_sender_address)
     OR (NOT EXISTS(SELECT 1 FROM mailboxes m WHERE m.id=p_mailbox_id AND lower(m.email)=v_sender)
       AND NOT EXISTS(SELECT 1 FROM aliases a WHERE a.mailbox_id=p_mailbox_id AND lower(a.email)=v_sender)
       AND NOT EXISTS(SELECT 1 FROM users u WHERE u.id=p_actor_user_id AND lower(u.email)=v_sender)
       AND NOT EXISTS(SELECT 1 FROM aliases a JOIN mailboxes m ON m.id=a.mailbox_id
         WHERE m.user_id=p_actor_user_id AND lower(a.email)=v_sender)) THEN
    RAISE EXCEPTION 'final sender is not authorized' USING ERRCODE='BZ005';
  END IF;
  SELECT m.imap_uid, m.folder_id,
         (SELECT mt.tag_id FROM message_tags mt
           WHERE mt.message_id=m.id AND mt.received_at=m.received_at AND mt.is_primary=TRUE LIMIT 1),
         m.in_reply_to, m.reply_parent_id, m.reply_parent_received_at, m.thread_id
    INTO v_old_imap_uid, v_old_folder_id, v_old_primary_tag,
         v_old_in_reply_to, v_old_reply_parent_id, v_old_reply_parent_received, v_old_thread_id
    FROM messages m
   WHERE m.mailbox_id=p_mailbox_id AND m.id=v_session.message_id
     AND m.received_at=v_session.received_at AND m.is_draft AND NOT m.is_deleted
   FOR UPDATE OF m;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'shared draft not found' USING ERRCODE='BZ007';
  END IF;

  IF 'full_access'=ANY(v_permissions) THEN
    v_create:=public.jmap_email_set_create(p_mailbox_id,jsonb_build_object('replacement',p_draft));
    v_new_id:=(v_create->'created'->'replacement'->>'id')::bigint;
    v_email_state:=NULLIF(v_create->>'newState','')::bigint;
    IF v_new_id IS NULL THEN
      RAISE EXCEPTION 'shared draft replacement was rejected' USING ERRCODE='BZ301';
    END IF;
  ELSE
    -- Email/set checks the session principal even inside a definer. A send
    -- grant permits only this single replacement, never arbitrary creation.
    DECLARE
      v_folder bigint;
      v_mid text:='<'||gen_random_uuid()::text||'@mailserver>';
      v_from text:=p_draft#>>'{from,0,email}';
      v_name text:=p_draft#>>'{from,0,name}';
      v_to jsonb:=COALESCE(p_draft->'to','[]');
      v_cc jsonb:=COALESCE(p_draft->'cc','[]');
      v_bcc jsonb:=COALESCE(p_draft->'bcc','[]');
      v_reply text:=p_draft#>>'{replyTo,0,email}';
      v_text text:=p_draft#>>'{bodyValues,text,value}';
      v_html text:=p_draft#>>'{bodyValues,html,value}';
      v_parts jsonb:=COALESCE(p_draft->'attachments','[]');
      v_parent record;
      v_in_reply_to text;
      v_reply_parent_id bigint;
      v_reply_parent_received timestamptz;
      v_thread_id text;
      v_header text;
      v_raw text;
      v_size bigint;
      v_priority integer;
      v_read boolean;
      v_scheduled timestamptz;
    BEGIN
      SELECT id INTO v_folder FROM public.tags
       WHERE mailbox_id=p_mailbox_id AND name='Drafts' AND tag_type='system' FOR UPDATE;
      IF NOT FOUND OR v_old_folder_id<>v_folder OR COALESCE(v_old_primary_tag,v_folder)<>v_folder
         OR p_draft->'mailboxIds' IS DISTINCT FROM jsonb_build_object(v_folder::text,true)
         OR jsonb_array_length(p_draft->'from') IS DISTINCT FROM 1
         OR jsonb_typeof(v_bcc)<>'array' OR jsonb_typeof(COALESCE(p_draft->'replyTo','[]'))<>'array'
         OR jsonb_array_length(v_parts)>100 THEN
        RAISE EXCEPTION 'invalid shared draft replacement' USING ERRCODE='BZ301';
      END IF;

      -- No mailbox-wide attachment read right follows from a send grant.
      -- Allow the actor's uploads or exact references on the locked draft.
      SELECT COALESCE(sum(approved.size_bytes),0) INTO v_size
      FROM (
        SELECT b.size_bytes FROM jsonb_array_elements(v_parts) part
        JOIN public.blobs b ON b.sha256=part->>'blobId' AND b.size_bytes=(part->>'size')::bigint
        WHERE public.blob_uploaded_by(p_actor_user_id,b.sha256) OR EXISTS (
          SELECT 1 FROM public.message_attachments a
           WHERE a.message_id=v_session.message_id AND a.received_at=v_session.received_at
             AND a.blob_sha256=b.sha256 AND a.message_id=(part->>'sourceMessageId')::bigint
             AND a.received_at=(part->>'sourceReceivedAt')::timestamptz)
        ORDER BY b.sha256 FOR SHARE OF b
      ) approved HAVING count(*)=jsonb_array_length(v_parts);
      IF NOT FOUND THEN
        RAISE EXCEPTION 'invalid shared draft attachment' USING ERRCODE='BZ301';
      END IF;

      v_priority:=COALESCE((p_draft->>'priority')::integer,0);
      v_read:=COALESCE((p_draft->>'readReceiptRequested')::boolean,false);
      v_scheduled:=(p_draft->>'scheduledAt')::timestamptz;
      IF 'read'=ANY(v_permissions) THEN
        SELECT * INTO v_parent FROM public.resolve_reply_parent(p_mailbox_id,p_draft->'inReplyTo');
        v_in_reply_to:=v_parent.message_id;
        v_reply_parent_id:=v_parent.id;
        v_reply_parent_received:=v_parent.received_at;
        v_thread_id:=COALESCE(v_parent.thread_id,public.compute_thread_id(
          v_mid,p_draft->>'inReplyTo',p_draft->>'references',p_mailbox_id));
      ELSE
        -- Send-only delegates cannot probe mailbox-wide Message-IDs or threads under BYPASSRLS.
        IF COALESCE(p_draft->'references','null'::jsonb) NOT IN ('null'::jsonb,'""'::jsonb,'[]'::jsonb) THEN
          RAISE EXCEPTION 'shared draft references require read permission' USING ERRCODE='BZ005';
        END IF;
        IF COALESCE(p_draft->'inReplyTo','null'::jsonb) IN ('null'::jsonb,'""'::jsonb,'[]'::jsonb) THEN
          v_in_reply_to:=NULL;
          v_reply_parent_id:=NULL;
          v_reply_parent_received:=NULL;
          v_thread_id:=trim(both '<>' FROM v_mid);
        ELSIF jsonb_typeof(p_draft->'inReplyTo')='string'
           AND p_draft->>'inReplyTo'=v_old_in_reply_to THEN
          v_in_reply_to:=v_old_in_reply_to;
          v_reply_parent_id:=v_old_reply_parent_id;
          v_reply_parent_received:=v_old_reply_parent_received;
          v_thread_id:=COALESCE(v_old_thread_id,trim(both '<>' FROM v_mid));
        ELSE
          RAISE EXCEPTION 'shared draft reply target requires read permission' USING ERRCODE='BZ005';
        END IF;
      END IF;
      v_raw:='Message-ID: '||v_mid||E'\r\nFrom: '||public.email_header_value(
        CASE WHEN NULLIF(v_name,'') IS NULL THEN v_from ELSE v_name||' <'||v_from||'>' END)
        ||E'\r\n';
      IF v_in_reply_to IS NOT NULL THEN
        v_raw:=v_raw||'In-Reply-To: '||public.email_header_value(v_in_reply_to)||E'\r\n';
      END IF;
      FOREACH v_header IN ARRAY ARRAY['To','Cc'] LOOP
        IF v_header='Cc' AND v_cc='[]' THEN CONTINUE; END IF;
        v_raw:=v_raw||v_header||': '||public.email_header_value((
          SELECT string_agg(COALESCE(r->>'name',r->>'email')||' <'||(r->>'email')||'>',', ')
            FROM jsonb_array_elements(CASE WHEN v_header='To' THEN v_to ELSE v_cc END) r
        ))||E'\r\n';
      END LOOP;
      IF NULLIF(v_reply,'') IS NOT NULL THEN
        v_raw:=v_raw||'Reply-To: '||public.email_header_value(v_reply)||E'\r\n';
      END IF;
      v_raw:=v_raw||CASE v_priority
        WHEN 1 THEN E'X-Priority: 1 (High)\r\nImportance: high\r\n'
        WHEN -1 THEN E'X-Priority: 5 (Low)\r\nImportance: low\r\n' ELSE '' END;
      IF p_draft->>'sensitivity' IS NOT NULL THEN
        v_raw:=v_raw||'Sensitivity: '||public.email_header_value(p_draft->>'sensitivity')||E'\r\n';
      END IF;
      IF v_read THEN
        v_raw:=v_raw||'Disposition-Notification-To: '||public.email_header_value(v_from)||E'\r\n';
      END IF;
      IF jsonb_array_length(p_draft->'voteOptions')>0 THEN
        v_raw:=v_raw||'X-Mailserver-Voting: '||public.email_header_value(
          array_to_string(ARRAY(SELECT jsonb_array_elements_text(p_draft->'voteOptions')),';'))
          ||E'\r\n';
      END IF;
      IF NULLIF(p_draft->>'voteResponse','') IS NOT NULL THEN
        v_raw:=v_raw||'X-Mailserver-Vote-Response: '||
          public.email_header_value(p_draft->>'voteResponse')||E'\r\n';
      END IF;
      v_raw:=v_raw||'Subject: '||public.email_header_value(p_draft->>'subject')||
        E'\r\nDate: '||to_char(now() AT TIME ZONE 'UTC','Dy, DD Mon YYYY HH24:MI:SS +0000')
        ||E'\r\n';
      IF NULLIF(v_html,'') IS NULL THEN
        v_raw:=v_raw||E'Content-Type: text/plain; charset=utf-8\r\n\r\n'||COALESCE(v_text,'');
      ELSE
        v_raw:=v_raw||'Content-Type: multipart/alternative; boundary="boundary_replacement"'||
          E'\r\n\r\n--boundary_replacement\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'||
          COALESCE(v_text,'')||E'\r\n--boundary_replacement\r\n'||
          E'Content-Type: text/html; charset=utf-8\r\n\r\n'||v_html||
          E'\r\n--boundary_replacement--\r\n';
      END IF;
      v_size:=v_size+octet_length(v_raw);
      IF v_size>26214400 OR public.check_quota(p_mailbox_id,v_size) IS NOT TRUE THEN
        RAISE EXCEPTION 'shared draft replacement was rejected' USING ERRCODE='BZ301';
      END IF;
      INSERT INTO public.messages(mailbox_id,folder_id,message_id,subject,from_addr,from_name,
        to_addrs,cc_addrs,bcc_addrs,reply_to,in_reply_to,reply_parent_id,reply_parent_received_at,
        body_text,body_html,size_bytes,has_attachments,thread_id,raw_ref,sent_at,is_draft,
        submission_handed_off,imap_uid,priority,sensitivity,read_receipt_requested,
        delivery_receipt_requested,vote_options,scheduled_at)
      VALUES(p_mailbox_id,v_folder,v_mid,p_draft->>'subject',v_from,v_name,v_to,v_cc,v_bcc,v_reply,
        v_in_reply_to,v_reply_parent_id,v_reply_parent_received,v_text,v_html,v_size,v_parts<>'[]',
        v_thread_id,v_raw,COALESCE(v_scheduled,now()),true,false,
        public.next_imap_uid_for_tag(v_folder),v_priority,p_draft->>'sensitivity',v_read,
        COALESCE((p_draft->>'deliveryReceiptRequested')::boolean,false),
        p_draft->'voteOptions',v_scheduled)
      RETURNING id,received_at INTO v_new_id,v_new_received;
      INSERT INTO public.message_attachments(message_id,received_at,blob_sha256,content_type,
        filename,content_id,disposition,size_bytes)
      SELECT v_new_id,v_new_received,part->>'blobId',
        COALESCE(part->>'type','application/octet-stream'),part->>'name',part->>'cid',
        COALESCE(part->>'disposition','attachment'),b.size_bytes
        FROM jsonb_array_elements(v_parts) part JOIN public.blobs b ON b.sha256=part->>'blobId';
      INSERT INTO public.message_tags(message_id,received_at,tag_id,added_by,is_primary)
        VALUES(v_new_id,v_new_received,v_folder,'user',true);
      v_email_state:=public.notify_state_change(p_mailbox_id,NULL,v_new_id,'created');
    EXCEPTION WHEN data_exception OR check_violation THEN
      RAISE EXCEPTION 'invalid shared draft replacement' USING ERRCODE='BZ301';
    END;
  END IF;
  SELECT received_at INTO v_new_received FROM messages
   WHERE mailbox_id=p_mailbox_id AND id=v_new_id AND is_draft AND NOT is_deleted;
  IF NOT FOUND THEN RAISE EXCEPTION 'replacement draft is unavailable' USING ERRCODE='BZ304'; END IF;
  SELECT encode(digest(jsonb_build_object('rawRef',m.raw_ref,'subject',m.subject,'from',m.from_addr,
    'to',m.to_addrs,'cc',m.cc_addrs,'bcc',m.bcc_addrs,'text',m.body_text,'html',m.body_html)::text,'sha256'),'hex')
    INTO v_content_digest FROM messages m WHERE m.mailbox_id=p_mailbox_id AND m.id=v_new_id AND m.received_at=v_new_received;
  SELECT encode(digest(COALESCE(string_agg(ma.blob_sha256||':'||ma.size_bytes::text,',' ORDER BY ma.blob_sha256,ma.size_bytes),'empty'),'sha256'),'hex')
    INTO v_attachment_digest FROM message_attachments ma WHERE ma.message_id=v_new_id AND ma.received_at=v_new_received;
  INSERT INTO mail_draft_revisions(draft_session_id,revision,message_id,received_at,editor_user_id,
    content_digest,attachment_digest) VALUES(p_draft_session_id,p_base_revision+1,v_new_id,v_new_received,
    p_actor_user_id,v_content_digest,v_attachment_digest);
  IF v_email_state IS NULL THEN
    SELECT jmap_email_state INTO v_email_state FROM mailboxes WHERE id=p_mailbox_id;
  END IF;
  IF v_email_state IS NOT NULL THEN
    PERFORM set_config('app.imap_retire_modseq',(GREATEST(v_email_state,0)+1)::text,true);
  END IF;
  PERFORM delete_draft_message(v_session.message_id,v_session.received_at,p_mailbox_id,false);
  PERFORM set_config('app.imap_retire_modseq','',true);
  IF v_email_state IS NOT NULL THEN
    PERFORM append_email_change(p_mailbox_id,v_email_state,v_session.message_id,'destroyed',
      COALESCE(v_old_primary_tag,v_old_folder_id),v_old_imap_uid);
  END IF;
  UPDATE mail_draft_collaboration SET message_id=v_new_id,received_at=v_new_received,
    content_revision=p_base_revision+1,lease_expires_at=statement_timestamp()+interval '2 minutes',
    generation=generation+1,last_operation_id=p_operation_id,updated_at=statement_timestamp()
   WHERE draft_session_id=p_draft_session_id AND mailbox_id=p_mailbox_id RETURNING * INTO v_session;
  v_state:=notify_mailwork_state(p_mailbox_id,'draft',p_draft_session_id::text,'updated');
  v_result:=jsonb_build_object('accountId',p_mailbox_id::text,'id',p_draft_session_id,
    'contentRevision',v_session.content_revision::text,'leaseEpoch',v_session.lease_epoch::text,
    'leaseExpiresAt',v_session.lease_expires_at,'messageId',v_new_id::text,'receivedAt',v_new_received,
    'state',v_state::text,'replayed',false);
  INSERT INTO mail_work_operations(operation_id,mailbox_id,actor_user_id,operation_kind,request_digest,result)
    VALUES(p_operation_id,p_mailbox_id,p_actor_user_id,'draft_save',p_request_digest,v_result);
  RETURN v_result;
END $$;

-- Source: sql/reducers/mail_draft_submission_authorize.sql
CREATE OR REPLACE FUNCTION mail_draft_submission_authorize(
  p_mailbox_id bigint,p_actor_user_id bigint,p_draft_session_id uuid,
  p_expected_epoch bigint,p_expected_revision bigint,p_message_id bigint,p_received_at timestamptz
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public,pg_temp SET timezone = 'UTC' AS $$
DECLARE v_draft mail_draft_collaboration%ROWTYPE;
BEGIN
  -- Canonical #481 lock order: acquire mailboxes lock before draft/message rows.
  PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE;
  SELECT * INTO v_draft FROM mail_draft_collaboration WHERE draft_session_id=p_draft_session_id
    AND mailbox_id=p_mailbox_id FOR UPDATE;
  IF NOT FOUND OR v_draft.state IS DISTINCT FROM 'active'
     OR v_draft.lease_holder_user_id IS DISTINCT FROM p_actor_user_id
     OR v_draft.lease_expires_at IS NULL OR v_draft.lease_expires_at<=statement_timestamp()
     OR v_draft.lease_epoch IS DISTINCT FROM p_expected_epoch
     OR v_draft.content_revision IS DISTINCT FROM p_expected_revision
     OR v_draft.message_id IS DISTINCT FROM p_message_id
     OR v_draft.received_at IS DISTINCT FROM p_received_at THEN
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
  IF NOT FOUND THEN
    RAISE EXCEPTION 'shared draft submission lease or revision is stale' USING ERRCODE='BZ304';
  END IF;
  PERFORM notify_mailwork_state(p_mailbox_id,'draft',p_draft_session_id::text,'updated');
  RETURN true;
END $$;

-- Source: sql/reducers/rust_admin_scope_set_create_with_members.sql
CREATE OR REPLACE FUNCTION rust_admin_scope_set_create_with_members(
 p_actor bigint,p_name text,p_domain bigint,p_description text,p_members jsonb,p_ip text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
 v_set bigint;
 v_member jsonb;
 v_type text;
 v_id text;
 v_result jsonb;
BEGIN
 v_set := rust_admin_scope_set_create(p_actor,p_name,p_domain,p_description,p_ip);
 IF v_set IS NULL THEN
  RETURN jsonb_build_object('status',403,'detail','scope set domain is outside your administrative scope');
 END IF;

 IF p_members IS NOT NULL AND jsonb_typeof(p_members) <> 'array' THEN
  RAISE EXCEPTION 'initial scope set member rejected' USING ERRCODE = '22023',
   HINT = '{"status":400,"detail":"members must be an array"}';
 END IF;
 FOR v_member IN SELECT value FROM jsonb_array_elements(p_members) LOOP
  v_type := v_member->>'memberType';
  v_id := v_member->>'memberId';
  IF jsonb_typeof(v_member) <> 'object' OR COALESCE(v_type,'') NOT IN ('ou','group','user')
     OR jsonb_typeof(v_member->'memberId') IS DISTINCT FROM 'number'
     OR v_id !~ '^[1-9][0-9]*$' OR NOT pg_input_is_valid(v_id,'bigint') THEN
   RAISE EXCEPTION 'initial scope set member rejected' USING ERRCODE = '22023',
    HINT = '{"status":400,"detail":"expected memberType ou, group, or user and a positive memberId"}';
  END IF;
  v_result := rust_admin_scope_set_member_add(p_actor,v_set,v_type,v_id::bigint,p_ip);
  IF NOT COALESCE(v_result->'status' IN ('200'::jsonb,'201'::jsonb),false) THEN
   RAISE EXCEPTION 'initial scope set member rejected' USING ERRCODE = '22023',
    HINT = COALESCE(v_result::text,'{}');
  END IF;
 END LOOP;
 RETURN jsonb_build_object('status',201,'id',v_set);
END;
$$;


-- End V036 canonical reducers.

-- Bind policy changes only after installing both worker helpers.
CREATE OR REPLACE TRIGGER trg_drive_worm_policy
AFTER UPDATE OF classification,retention_days,worm_mode ON public.drive_spaces
FOR EACH ROW WHEN (
  NEW.classification='gxp' AND (OLD.classification,OLD.retention_days,OLD.worm_mode)
    IS DISTINCT FROM (NEW.classification,NEW.retention_days,NEW.worm_mode)
) EXECUTE FUNCTION public.trg_drive_worm_policy_fn();

-- The V001 BEFORE UPDATE trigger keeps its OID. First replace its canonical
-- function, then cover INSERT and DELETE too. The existing DSN trigger fires
-- only on transition to bounced. The three guards must remain enabled.
CREATE TRIGGER outbound_queue_insert_guard BEFORE INSERT ON public.outbound_queue
  FOR EACH ROW EXECUTE FUNCTION public.trg_outbound_queue_status_guard();
CREATE TRIGGER outbound_queue_delete_guard BEFORE DELETE ON public.outbound_queue
  FOR EACH ROW EXECUTE FUNCTION public.trg_outbound_queue_status_guard();

DO $v036_acl$
DECLARE
  v_fn record;
  v_bad text;
BEGIN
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
             '2d9c8425f60615e550bdf0566937c66059a2a2bf8c2e5aa2d8e257e2024acdcc'
    )
  ) THEN
    RAISE EXCEPTION 'V036 IMAP APPEND Message-ID metadata differs from the installed ledger';
  END IF;
  -- End V036 IMAP APPEND target.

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
        ('public.mail_external_approval_decide(bigint,bigint,text,text)',
         'acdb2c4777f0a1fffaa73968b5f1606f53c58b321bb6bf0bb79e88dbbd113af2', 0),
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
END;
$v036_acl$;

-- V036 retained Drive content. Only the migration performs this repair.
-- The policy trigger already holds the space table against policy writers.
-- Keep versions and manifests stable until both new trigger bodies are visible.
LOCK TABLE public.drive_file_versions, public.drive_version_chunks IN SHARE MODE;
CREATE TEMP TABLE v036_drive_keys (
  scope_key text NOT NULL,
  sha256 text NOT NULL,
  prior_until timestamptz,
  prior_applied timestamptz,
  deadline timestamptz,
  mode text,
  PRIMARY KEY (scope_key,sha256)
) ON COMMIT DROP;
GRANT SELECT, INSERT, UPDATE ON TABLE pg_temp.v036_drive_keys TO setjoin_worker;

SET LOCAL ROLE setjoin_worker;
DO $drive_retention$
DECLARE
  v_key record;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'V036 requires READ COMMITTED for Drive policy rechecks';
  END IF;
  INSERT INTO pg_temp.v036_drive_keys (scope_key,sha256)
  SELECT c.scope_key,c.sha256 FROM public.drive_chunks c
   WHERE c.retain_until IS NOT NULL AND EXISTS (
     SELECT FROM public.drive_version_chunks vc
       JOIN public.drive_file_versions v ON v.id=vc.version_id
       JOIN public.drive_spaces s ON s.id=v.space_id AND s.classification='gxp'
      WHERE vc.scope_key=c.scope_key AND vc.chunk_sha256=c.sha256
        AND vc.stream='content' AND vc.scope_key IN ('g','s'||s.id)
   );

  -- Match the storage worker and restore writer. Reserve every distinct
  -- physical key in order before locking any chunk row. An earlier writer
  -- might update an acknowledgement while either lock is pending.
  FOR v_key IN
    SELECT scope_key,sha256 FROM pg_temp.v036_drive_keys ORDER BY scope_key,sha256
  LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
      'drive-chunk:'||v_key.scope_key||':'||v_key.sha256,0));
  END LOOP;
  PERFORM 1 FROM public.drive_chunks c
    JOIN pg_temp.v036_drive_keys k ON k.scope_key=c.scope_key AND k.sha256=c.sha256
   ORDER BY c.scope_key,c.sha256 FOR UPDATE OF c;

  -- A separate statement sees the committed state after both waits.
  UPDATE pg_temp.v036_drive_keys k
     SET prior_until=c.retain_until, prior_applied=c.worm_applied_until,
         deadline=p.deadline, mode=p.mode
    FROM public.drive_chunks c
    LEFT JOIN LATERAL public.drive_worm_policy(c.scope_key,c.sha256) p ON true
   WHERE c.scope_key=k.scope_key AND c.sha256=k.sha256 AND c.retain_until IS NOT NULL;
  IF EXISTS (
    SELECT FROM pg_temp.v036_drive_keys k
     WHERE k.prior_until IS NOT NULL AND (
       k.mode IS NULL OR k.mode NOT IN ('governance','compliance')
       OR k.deadline IS NULL OR NOT isfinite(k.deadline)
       OR k.deadline < k.prior_until
       OR (isfinite(k.prior_applied) AND k.deadline < k.prior_applied))
  ) THEN
    RAISE EXCEPTION 'V036 cannot establish a finite Drive retention policy';
  END IF;

  -- Legacy receipts prove a date, never a compliance mode. Preserve their
  -- longest finite date before discarding weaker or non-finite evidence.
  UPDATE public.drive_chunks c
     SET retain_until=k.deadline,
         worm_applied_until=CASE WHEN k.mode='governance' AND isfinite(k.prior_applied)
                                 THEN k.prior_applied END
    FROM pg_temp.v036_drive_keys k
   WHERE c.scope_key=k.scope_key AND c.sha256=k.sha256
     AND c.retain_until=k.prior_until AND c.worm_applied_until IS NOT DISTINCT FROM k.prior_applied
     AND k.deadline>now() AND (k.deadline>k.prior_until OR
          (k.prior_applied IS NOT NULL AND (k.mode='compliance' OR NOT isfinite(k.prior_applied))));
  IF EXISTS (
    SELECT FROM pg_temp.v036_drive_keys k
      LEFT JOIN public.drive_chunks c ON c.scope_key=k.scope_key AND c.sha256=k.sha256
     WHERE k.deadline>now() AND (
       c.retain_until IS DISTINCT FROM k.deadline OR c.worm_applied_until IS DISTINCT FROM
         CASE WHEN k.mode='governance' AND isfinite(k.prior_applied) THEN k.prior_applied END)
  ) THEN
    RAISE EXCEPTION 'V036 failed to preserve Drive retention obligations';
  END IF;
END;
$drive_retention$;
SET LOCAL ROLE NONE;
DROP TABLE pg_temp.v036_drive_keys;
-- End V036 retained Drive content.

-- This remains a direct owner session. No repair may leave cross-tenant
-- execution active or alter the V035 evidence and mailbox isolation.
DO $postcondition$
BEGIN
  IF current_user <> session_user OR EXISTS (
    SELECT FROM unnest(ARRAY[
      'public.mailboxes'::regclass, 'public.messages'::regclass, 'public.message_attachments'::regclass,
      'public.calendar_subscriptions'::regclass, 'public.calendars'::regclass,
      'public.calendar_events'::regclass, 'public.ews_cutover_heads'::regclass,
      'public.ews_target_write_journal'::regclass
    ]) AS expected(rel)
    JOIN pg_catalog.pg_class c ON c.oid = expected.rel
    WHERE NOT c.relrowsecurity OR NOT c.relforcerowsecurity
       OR pg_catalog.pg_has_role('setjoin_app', c.relowner, 'MEMBER')
  ) OR EXISTS (
    SELECT FROM unnest(ARRAY['public.ews_cutover_heads'::regclass,
                              'public.ews_target_write_journal'::regclass]) AS evidence(rel)
     WHERE pg_catalog.has_table_privilege('setjoin_app', rel,
            'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
        OR pg_catalog.has_any_column_privilege('setjoin_app', rel, 'SELECT,INSERT,UPDATE,REFERENCES')
  ) THEN
    RAISE EXCEPTION 'V036 requires isolated mailbox, Webcal and EWS evidence access';
  END IF;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (36);

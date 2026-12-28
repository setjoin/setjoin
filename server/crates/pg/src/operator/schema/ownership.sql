-- pg_database_owner confers grant authority on PG15+'s default public schema.
WITH evidence(name, writable) AS (VALUES
    ('public.pst_import_deliveries', ARRAY[]::text[]),
    ('public.pst_import_job_bindings', ARRAY['checkpoint','checkpoint_sha256','settled','generation']),
    ('public.ews_cutover_heads', ARRAY['fence_epoch','authority_epoch','version_sha256',
      'signed_evidence','journal_sequence','journal_sha256','updated_at']),
    ('public.ews_target_write_journal', ARRAY[]::text[])
), reducers(signature, app_entry, worker_owned, is_definer, utc) AS (VALUES
    ('public.guest_account_status(bigint)', true, true, true, false),
    ('public.sync_tombstone_floor_at()', true, true, true, false),
    ('public.calendar_free_busy(bigint,bigint[],timestamptz,timestamptz)', true, true, true, false),
    ('public.calendar_check_conflict(bigint,bigint,timestamptz,timestamptz,bigint,bigint)', true, true, true, false),
    ('public.calendar_book_resource(bigint,bigint,bigint,bigint,bigint)', true, true, true, false),
    ('public.jmap_calendar_resource_list(bigint)', true, true, true, false),
    ('public.calendar_process_itip_reply(text,text,text,text,integer,bigint,timestamptz)', true, false, false, false),
    ('public.calendar_process_itip_cancel(text,bigint,text,text,integer)', true, false, false, false),
    ('public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)', true, true, true, false),
    ('public.eas_mailbox_owner_guard()', false, true, true, false),
    ('public.ex13_lock_mailbox(bigint,bigint,boolean,boolean)', false, true, false, false),
    ('public.ex13_ics_authority(bigint)', true, true, true, false),
    ('public.ex13_lock_ics_mailbox(bigint,boolean)', false, true, false, false),
    ('public.mapi_ics_scope_guard()', false, true, false, false),
    ('public.mapi_ics_advance_v2(bigint,text,numeric,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea)', true, true, true, true),
    ('public.mapi_ics_advance(bigint,text,uuid,bigint,bigint,bigint,bigint,integer,boolean,bytea)', true, true, true, true),
    ('public.mapi_ics_record_conflict(bigint,uuid,bigint,text,text,bytea,bytea,bytea)', true, true, true, true),
    ('public.eas_wipe_transition_guard()', false, true, false, false),
    ('public.eas_partnership_apply(bigint,bigint,text,bigint,bigint)', true, true, true, true),
    ('public.ex13_bound_owner(bigint,text)', false, true, false, true),
    ('public.ex13_hold_authority()', false, true, false, true),
    ('public.ex13_evidence_owner()', false, true, false, true),
    ('public.recoverable_item_capture()', false, true, true, true),
    ('public.message_tracking_append(bigint,uuid,text,integer,text,text)', false, true, false, true),
    ('public.mailbox_quota_apply(bigint,text,bigint,bigint,bigint)', true, true, true, true),
    ('public.ex13_quota_limits(public.mailboxes)', false, true, false, true),
    ('public.mailbox_quota_status(bigint)', true, true, true, true),
    ('public.ex13_quota_charge()', false, true, true, true),
    ('public.pst_import_begin(bigint,bytea,bytea[])', false, true, false, true),
    ('public.pst_import_checkpoint_v2(bigint,uuid)', true, true, true, true),
    ('public.pst_import_checkpoint(bigint,uuid)', true, true, true, true),
    ('public.pst_import_item(bigint,uuid,integer,bytea)', false, true, false, true),
    ('public.calendar_lock_delegate_grants(bigint,bigint,text[])', true, true, true, false),
    ('public.calendar_delegate_invitation(bigint,bigint,bigint,text,text,bigint,uuid[])', true, true, true, false),
    ('public.calendar_delegate_invitation(bigint,bigint,bigint,text,text)', true, true, false, false),
    ('public.jmap_calendar_event_set_create_with_replace(bigint,bigint,text,jsonb,jsonb)', true, false, false, true),
    ('public.calendar_enqueue_imip(bigint,text,text,text[],text,jsonb)', true, true, true, true),
    ('public.mail_delegation_policy_set(bigint,bigint,text,text)', false, true, false, false),
    ('public.mail_deliver_attributed_v2(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text)', false, true, false, false),
    ('public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text)', false, true, false, false),
    ('public.mail_policy_write_guard()', false, true, false, false),
    ('public.mail_submit_identity(bigint,bigint,text,text,boolean)', false, true, false, false),
    ('public.migration_apply_mail_object(bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,bigint,boolean,boolean,text,timestamptz)', false, true, true, false),
    ('public.migration_aux_object_begin(bigint,uuid,text,text,text,text,text,text)', false, true, true, false),
    ('public.migration_orchestrate(bigint,text,jsonb)', false, true, false, false),
    ('public.migration_recover_stuck()', false, true, false, false),
    ('public.enforce_retention(integer)', false, true, false, false),
    ('public.apply_rules_result(bigint,timestamptz,bigint,text,boolean,bigint,uuid,boolean)', true, false, false, false),
    ('public.rust_smtp_imip_request_gate(jsonb,text)', false, true, false, false),
    ('public.rust_smtp_imip_request_apply(jsonb,jsonb,timestamptz)', false, true, false, false),
    ('public.rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz,integer)', false, true, false, false),
    ('public.rust_smtp_imip_cancel_occurrence(text,bigint,text,timestamptz)', false, true, false, false),
    ('public.rust_smtp_inbound_security_v2(jsonb,text,text,boolean,text)', false, true, false, false),
    ('public.rust_smtp_inbound_security(jsonb,text,text,boolean,text)', false, true, false, false),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)', true, false, false, true),
    ('public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)', false, true, false, true),
    ('public.deliver_internal_v2(jsonb,text)', false, true, false, false),
    ('public.deliver_json_internal_v2(jsonb,text)', false, true, false, false),
    ('public.smtp_inbound_deliver_v2(jsonb,text,text)', false, true, false, false),
    ('public.smtp_inbound_deliver(jsonb,text,text)', false, true, false, false),
    ('public.ews_fence_bytes(jsonb,integer)', false, true, false, false),
    ('public.ews_fence_progress_guard()', false, true, false, false),
    ('public.ews_target_write_append(bigint,bigint,bigint,bigint,bytea,jsonb,jsonb)', false, true, false, false),
    ('public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb)', false, true, false, false)
)
SELECT has_schema_privilege(current_user, 'public', 'CREATE WITH GRANT OPTION')
       AND has_schema_privilege(current_user, 'public', 'USAGE WITH GRANT OPTION'),
       (SELECT count(*) = 3 FROM pg_catalog.pg_extension
          WHERE extnamespace = 'public'::regnamespace
            AND extname IN ('pgcrypto','pg_trgm','pg_stat_statements')),
       EXISTS (SELECT FROM pg_catalog.pg_class
                WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r'
                  AND relowner = current_user::regrole)
       AND NOT EXISTS (
           SELECT FROM (
               SELECT 'pg_class'::regclass AS classid, oid, relowner AS owner
                 FROM pg_catalog.pg_class
                WHERE relnamespace = 'public'::regnamespace
                  AND relkind IN ('r','p','S','v','m','f')
               UNION ALL
               SELECT 'pg_proc'::regclass, oid, proowner
                 FROM pg_catalog.pg_proc WHERE pronamespace = 'public'::regnamespace
           ) AS object
           WHERE owner NOT IN (current_user::regrole, 'setjoin_worker'::regrole)
             AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
                       WHERE d.classid = object.classid AND d.objid = object.oid AND d.deptype = 'e')
       )
       -- The embedded provisioning pass repairs grants after this preflight.
       -- A worker owning any V035 ledger could bypass those restrictions.
       AND (NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 35)
            OR NOT EXISTS (
                SELECT FROM evidence private_table
                LEFT JOIN pg_catalog.pg_class c ON c.oid = pg_catalog.to_regclass(private_table.name)
                WHERE c.relowner IS DISTINCT FROM 'setjoin_owner'::regrole
                   OR c.relkind <> 'r' OR NOT c.relrowsecurity OR NOT c.relforcerowsecurity
                   OR EXISTS (SELECT FROM pg_catalog.pg_policy WHERE polrelid = c.oid)
            )),
       pg_has_role('setjoin_owner', 'setjoin_worker', 'USAGE')
       AND pg_has_role('setjoin_owner', 'setjoin_worker', 'SET')
       AND NOT pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       AND NOT pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER')
       AND NOT pg_has_role('setjoin_worker', 'setjoin_owner', 'MEMBER')
       AND NOT has_schema_privilege('setjoin_worker', 'public', 'CREATE')
       AND NOT has_schema_privilege('setjoin_app', 'public', 'CREATE'),
       -- Source inspection must still permit repair of a partially provisioned target.
       NOT $1::boolean OR NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 35)
       OR (
           NOT EXISTS (
               SELECT FROM evidence e
               JOIN pg_catalog.pg_class c ON c.oid = pg_catalog.to_regclass(e.name)
               WHERE has_table_privilege('setjoin_app', c.oid,
                         'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                  OR has_any_column_privilege('setjoin_app', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
                  OR NOT has_table_privilege('setjoin_worker', c.oid, 'SELECT')
                  OR NOT has_table_privilege('setjoin_worker', c.oid, 'INSERT')
                  OR has_table_privilege('setjoin_worker', c.oid,
                         'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                  OR has_any_column_privilege('setjoin_worker', c.oid, 'REFERENCES')
                  OR EXISTS (
                      SELECT FROM pg_catalog.pg_attribute a
                      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                        AND has_column_privilege('setjoin_worker', c.oid, a.attnum, 'UPDATE')
                            IS DISTINCT FROM (a.attname::text = ANY(e.writable))
                  )
           )
           AND NOT EXISTS (
               SELECT FROM reducers r
               LEFT JOIN pg_catalog.pg_proc p ON p.oid = pg_catalog.to_regprocedure(r.signature)
               WHERE p.oid IS NULL OR p.prosecdef <> r.is_definer
                  OR (r.worker_owned AND p.proowner <> 'setjoin_worker'::regrole)
                  OR ('search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig)) IS NOT TRUE
                  OR (r.utc AND NOT EXISTS (SELECT FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc'))
                  OR has_function_privilege('public', p.oid, 'EXECUTE')
                  OR has_function_privilege('setjoin_app', p.oid, 'EXECUTE') <> r.app_entry
                  OR NOT has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')
           )
       )

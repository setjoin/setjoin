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
       ),
       -- V036 grant verification uses late binding for pre-upgrade inspection.
       NOT $1::boolean OR NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 36)
       OR (
           EXISTS (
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
           )
           AND (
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
           )
           AND (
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
           )
           AND NOT EXISTS (
               SELECT FROM (VALUES
    ('public.blob_has_live_reference(text)', false, true, true, false, false, NULL),
    ('public.blob_live_catalog()', false, true, true, true, false, NULL),
    ('public.blob_gc_live_sources(text)', false, true, true, false, false, NULL),
    ('public.calendar_subscription_refresh(bigint,bigint,jsonb)', false, true, false, false, false, NULL),
    ('public.calendar_subscription_create(bigint,bigint,text,text)', true, true, false, false, false, NULL),
    ('public.calendar_subscription_delete(bigint,bigint,bigint)', true, true, false, false, false, NULL),
    ('public.chat_messages_page(bigint,bigint,bigint,bigint,bigint)', true, true, false, false, false, NULL),
    ('public.clear_captions_if_unchanged(bigint,uuid,text)', false, true, false, false, false, NULL),
    ('public.drive_bound_chunk_size_matches(bigint,bigint,bigint,bigint,text,text,bigint)', true, true, true, true, false, NULL),
    ('public.drive_branch_resolve(bigint,bigint,text,text)', true, true, false, false, false, NULL),
    ('public.drive_file_put_version(bigint,bigint,text,bigint,text,bigint,jsonb,text,text,bigint)', true, true, false, false, false, NULL),
    ('public.drive_file_restore_prepare(bigint,bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.drive_file_restore_source(bigint,bigint,bigint)', true, true, false, false, false, NULL),
    ('public.drive_file_restore_version(bigint,bigint,bigint,bigint,text,text,bigint)', true, true, false, false, false, NULL),
    ('public.drive_file_restore_version_with_manifest(bigint,bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.drive_member_grant(bigint,bigint,bigint,text)', true, true, true, true, false, NULL),
    ('public.drive_share_approval_decide(bigint,bigint,text,text)', true, true, true, true, false, NULL),
    ('public.drive_space_worm_pending(bigint)', false, true, false, false, false, NULL),
    ('public.drive_worm_pending(bigint)', true, true, true, true, false, NULL),
    ('public.drive_worm_policy(text,text)', false, true, false, false, false, NULL),
    ('public.finish_meeting_if_stale(bigint,uuid,integer)', false, true, false, false, false, NULL),
    ('public.group_moderation_approval_decide(bigint,bigint,text,text)', true, true, false, false, false, 'app.smtp_moderation_replay=true'),
    ('public.guest_set_status(bigint,bigint,text,timestamptz)', true, true, true, true, false, NULL),
    ('public.imap_batch_copy(bigint,bigint,bigint,bigint[],timestamptz[],bigint[])', true, true, true, true, true, NULL),
    ('public.imap_store_deleted(bigint,bigint,bigint[],boolean)', true, false, false, false, false, NULL),
    ('public.jmap_calendar_event_set_create_with_replace(bigint,bigint,text,jsonb,jsonb)', true, true, false, false, true, NULL),
    ('public.jmap_calendar_event_query(bigint,jsonb,jsonb,integer,integer)', true, true, false, false, false, NULL),
    ('public.jmap_calendar_event_set_update(bigint,jsonb)', true, true, false, false, false, NULL),
    ('public.jmap_contact_query(bigint,jsonb,jsonb,integer,integer)', true, true, false, false, false, NULL),
    ('public.jmap_email_read_state(bigint)', true, true, false, false, false, NULL),
    ('public.jmap_email_set_snooze(bigint,bigint,timestamptz)', true, true, false, false, false, NULL),
    ('public.jmap_email_get(bigint,bigint[],text[])', true, true, false, false, false, NULL),
    ('public.jmap_email_query(bigint,jsonb,jsonb,integer,integer)', true, true, false, false, false, NULL),
    ('public.jmap_email_changes(bigint,text,integer)', true, true, false, false, false, NULL),
    ('public.jmap_email_query_deleted(bigint,integer,integer)', true, true, false, false, true, NULL),
    ('public.jmap_email_recover(bigint,bigint[])', true, true, false, false, false, NULL),
    ('public.jmap_email_purge(bigint,bigint[],boolean)', true, true, false, false, false, NULL),
    ('public.purge_deleted_messages()', false, true, false, false, false, NULL),
    ('public.jmap_email_set_seen(bigint,bigint,text,bigint[],boolean[],text)', true, false, false, false, false, NULL),
    ('public.jmap_entity_changes(bigint,text,text,integer)', true, true, false, false, false, NULL),
    ('public.jmap_mailbox_parent_valid(bigint,bigint,bigint)', true, true, false, false, false, NULL),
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
    ('public.meeting_local_capture_lease_expire(integer)', true, true, true, true, false, NULL),
    ('public.meeting_mark_participant_left_if_unchanged(bigint,text,text)', false, true, false, false, false, NULL),
    ('public.meeting_participant_event(uuid,text,text,timestamptz)', true, true, true, true, false, NULL),
    ('public._meeting_presentation_lock(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_presentation_prepare(bigint,bigint,bigint,bigint,text)', true, true, false, false, false, NULL),
    ('public.meeting_recording_start(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_recording_bind_egress(bigint,text,text,boolean,text)', true, true, false, false, false, NULL),
    ('public.meeting_recording_stop(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.meeting_semantic_recording_start(bigint,bigint,text,jsonb)', true, true, false, false, false, NULL),
    ('public.meeting_semantic_recording_stop(bigint,bigint)', true, true, false, false, false, NULL),
    ('public.get_queue_summary(text)', true, true, false, false, false, NULL),
    ('public.list_queue(text,text,integer,integer)', true, true, false, false, false, NULL),
    ('public.enforce_retention(integer)', false, true, true, false, false, NULL),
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
               ) AS r(signature, app_entry, worker_entry, worker_owned, is_definer, utc, local_setting)
               LEFT JOIN pg_catalog.pg_proc p ON p.oid = pg_catalog.to_regprocedure(r.signature)
               WHERE p.oid IS NULL OR p.prosecdef <> r.is_definer
                  OR p.proowner IS DISTINCT FROM CASE WHEN r.worker_owned THEN 'setjoin_worker'::regrole::oid
                       ELSE (SELECT relowner FROM pg_catalog.pg_class
                              WHERE oid = pg_catalog.to_regclass('public.schema_migrations')) END
                  OR ('search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig)) IS NOT TRUE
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
           )
       )

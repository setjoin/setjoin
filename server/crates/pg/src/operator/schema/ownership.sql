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
           )
           AND (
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
           )
           AND (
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
           )
           AND (SELECT count(*) = 2 AND bool_and(k.contype='c' AND k.convalidated AND NOT k.connoinherit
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
           AND (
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
           )
           AND (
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
               ) AS r(signature, app_entry, worker_entry, worker_owned, is_definer, utc, local_setting)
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
           )
           AND (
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
           )
       ),
       -- Column drift is never repairable by blanket grants. Check both
       -- inspection modes and leave prefixes before V035 bootstrappable.
       CASE WHEN EXISTS (SELECT FROM public.schema_migrations WHERE version = 36) THEN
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
            WHEN EXISTS (SELECT FROM public.schema_migrations WHERE version = 35) THEN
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
            ELSE true END
       AND CASE WHEN EXISTS (SELECT FROM public.schema_migrations WHERE version = 37) THEN
           (SELECT count(*) FROM public.schema_migrations WHERE version IN (35,36)) = 2 AND
           -- V037 IMAP INTERNALDATE target.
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
           -- End V037 IMAP INTERNALDATE target.
            WHEN EXISTS (SELECT FROM public.schema_migrations WHERE version = 35) THEN
           -- V037 IMAP INTERNALDATE source.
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
           -- End V037 IMAP INTERNALDATE source.
            ELSE true END

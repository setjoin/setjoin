-- #777. Destructive. Stop the old writers and cleanup first, reconcile storage
-- and verify an external recovery point. Never delete objects in this migration.
-- The caller owns the transaction, including any package provenance. LOCK is
-- intentionally first so bare autocommit execution fails before changing data.
LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
SET LOCAL search_path = pg_catalog, public, pg_temp;

DO $retire$
DECLARE
    v_ddl name := current_user;
    v_version integer;
    v_table text;
    v_client_tables constant text[] := ARRAY[
        'continuity_client_witnesses', 'mail_recovery_incidents',
        'mail_recovery_incident_accounts', 'mail_recovery_upload_sessions',
        'mail_recovery_upload_items', 'mail_recovery_upload_chunks',
        'mail_recovery_quarantine_artifacts', 'mail_recovery_ledger'
    ];
    v_columns constant text[] := ARRAY[
        'timeline_generation', 'continuity_last_wall_clock',
        'continuity_last_boot_epoch', 'continuity_last_boot_at',
        'continuity_restore_declared_at', 'continuity_restore_reason'
    ];
    v_column_count integer;
    v_routines integer;
BEGIN
    SELECT max(version) INTO v_version FROM public.schema_migrations;
    IF v_version IS NULL OR v_version NOT IN (332,333) THEN
        RAISE EXCEPTION 'V333 requires the V332 schema or its own complete result';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname=v_ddl AND
                   (rolsuper OR (rolname='setjoin_owner' AND NOT rolbypassrls)))
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname='setjoin_worker'
                      AND rolbypassrls AND NOT rolsuper
                      AND pg_has_role(v_ddl,oid,'SET') AND pg_has_role(v_ddl,oid,'USAGE')) THEN
        RAISE EXCEPTION 'V333 requires DDL authority and a dedicated worker role';
    END IF;

    PERFORM public.admin_authority_fence();
    LOCK TABLE public.upgrade_control_state IN ACCESS EXCLUSIVE MODE;
    LOCK TABLE public.admin_permissions, public.admin_role_groups, public.worker_schedules
        IN SHARE ROW EXCLUSIVE MODE;
    SELECT count(*) INTO v_column_count FROM pg_attribute
      WHERE attrelid='public.upgrade_control_state'::regclass AND NOT attisdropped
        AND attname=ANY(v_columns);
    SELECT count(*) INTO v_routines FROM pg_proc
      WHERE pronamespace='public'::regnamespace AND proname ~ '^(mail_recovery_|continuity_)';
    IF v_version=333 THEN
        IF v_column_count<>0 OR v_routines<>0
           OR EXISTS (SELECT FROM unnest(v_client_tables) t WHERE to_regclass('public.'||t) IS NOT NULL)
           OR EXISTS (SELECT FROM public.admin_permissions WHERE permission_key='system.recovery')
           OR EXISTS (SELECT FROM public.admin_role_groups WHERE 'system.recovery'=ANY(permissions)) THEN
            RAISE EXCEPTION 'V333 stamp does not match the installed schema';
        END IF;
        RETURN;
    END IF;

    -- During a fresh load, V290 and V293 have installed just three functions
    -- before the first reducer pass. An upgraded system has the complete set.
    IF v_column_count<>cardinality(v_columns)
       OR NOT EXISTS (SELECT FROM public.admin_permissions WHERE permission_key='system.recovery')
       OR NOT (v_routines=21 OR (v_routines=3 AND
               to_regprocedure('public.mailbox_core_retention_blockers(bigint)') IS NULL))
       OR to_regprocedure('public.continuity_recovery_receipt_context(bigint,bigint[],uuid)') IS NULL
       OR to_regprocedure('public.mail_recovery_upload_item_verify(bigint,uuid,text,text,text)') IS NULL
       OR to_regprocedure('public.mail_recovery_artifact_ingest(bigint,uuid,text,text)') IS NULL
       OR EXISTS (SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace
                   AND proname ~ '^(mail_recovery_|continuity_)'
                   AND proowner<>'setjoin_worker'::regrole) THEN
        RAISE EXCEPTION 'V333 found an incomplete client recovery schema';
    END IF;
    LOCK TABLE public.continuity_client_witnesses, public.mail_recovery_incidents,
        public.mail_recovery_incident_accounts, public.mail_recovery_upload_sessions,
        public.mail_recovery_upload_items, public.mail_recovery_upload_chunks,
        public.mail_recovery_quarantine_artifacts, public.mail_recovery_ledger
        IN ACCESS EXCLUSIVE MODE;
    LOCK TABLE public.mailboxes, public.messages, public.message_attachments,
        public.message_retention_tags, public.blobs, public.blob_gc_state IN SHARE MODE;

    -- Only on this dedicated DDL connection. FORCE filters the non-bypass owner
    -- even when it inherits table rights. Never treat an invisible row as absent.
    SET LOCAL ROLE setjoin_worker;
    FOREACH v_table IN ARRAY v_client_tables || ARRAY[
        'worker_schedules','mailboxes','messages','message_attachments',
        'message_retention_tags','blobs','blob_gc_state','upgrade_control_state'
    ] LOOP
        IF current_user <> 'setjoin_worker'
           OR NOT has_table_privilege(('public.'||v_table)::regclass,'SELECT')
           OR row_security_active(('public.'||v_table)::regclass) THEN
            RAISE EXCEPTION 'V333 cannot verify all data for %', v_table;
        END IF;
    END LOOP;
    IF EXISTS (SELECT FROM public.worker_schedules
                WHERE task_name='mail-recovery-cleanup' AND lease_owner IS NOT NULL)
       OR EXISTS (SELECT FROM public.mail_recovery_incidents WHERE status='open')
       OR EXISTS (SELECT FROM public.mail_recovery_upload_chunks)
       OR EXISTS (SELECT FROM public.mail_recovery_upload_sessions
                   WHERE status IN ('uploading','committing')) THEN
        RAISE EXCEPTION 'V333 requires closed incidents, settled uploads and completed chunk cleanup';
    END IF;
    IF EXISTS (
        WITH affected AS (
            SELECT mailbox_id FROM public.mail_recovery_incident_accounts
            UNION SELECT mailbox_id FROM public.mail_recovery_upload_sessions
            UNION SELECT mailbox_id FROM public.continuity_client_witnesses
        )
        SELECT FROM affected a JOIN public.mailboxes mb ON mb.id=a.mailbox_id
         WHERE mb.litigation_hold OR EXISTS (
            SELECT FROM public.messages m JOIN public.message_retention_tags t
              ON (t.message_id,t.received_at)=(m.id,m.received_at)
             WHERE m.mailbox_id=mb.id AND (t.expires_at IS NULL OR t.expires_at>statement_timestamp())
         )
    ) THEN
        RAISE EXCEPTION 'V333 requires reviewed preservation for mailboxes on hold';
    END IF;

    -- Aborted/expired sessions are disposable only when they produced no
    -- object. A terminal offer is not proof of delivery. Require an accepted
    -- ledger entry with the original mailbox, message key and raw bytes.
    IF EXISTS (
        SELECT FROM public.mail_recovery_upload_sessions s
          LEFT JOIN public.mail_recovery_quarantine_artifacts a ON a.session_id=s.id
         WHERE a.id IS NULL AND (s.status NOT IN ('aborted','expired') OR EXISTS (
             SELECT FROM public.mail_recovery_upload_items i WHERE i.session_id=s.id
               AND (i.object_ref IS NOT NULL OR i.status='verified' OR i.next_offset<>0)
         ))
    ) OR EXISTS (
        SELECT FROM public.mail_recovery_quarantine_artifacts a
          JOIN public.mail_recovery_upload_sessions s ON s.id=a.session_id
          LEFT JOIN public.mail_recovery_ledger l ON l.quarantine_id=a.id
          LEFT JOIN public.messages m ON m.mailbox_id=a.mailbox_id
             AND (m.id,m.received_at)=(l.recovered_message_id,l.recovered_received_at)
         WHERE a.status<>'accepted' OR a.terminal_at IS NULL OR a.malware_status<>'clean'
            OR s.status<>'quarantined'
            OR (a.incident_id,a.mailbox_id,a.uploading_user_id,a.device_id,
                a.artifact_identity,a.lineage_sha256,a.raw_mime_sha256,a.raw_mime_size)
               IS DISTINCT FROM
               (s.incident_id,s.mailbox_id,s.uploading_user_id,s.device_id,
                s.artifact_identity,s.lineage_sha256,s.raw_mime_sha256,s.declared_size)
            OR NOT EXISTS (SELECT FROM public.mail_recovery_incident_accounts ia
                            WHERE (ia.incident_id,ia.mailbox_id)=(a.incident_id,a.mailbox_id))
            OR l.outcome IS DISTINCT FROM 'accepted'
            OR (l.artifact_identity,l.incident_id,l.mailbox_id)
               IS DISTINCT FROM (a.artifact_identity,a.incident_id,a.mailbox_id)
            OR m.raw_ref IS DISTINCT FROM a.raw_ref OR m.size_bytes IS DISTINCT FROM a.raw_mime_size
            OR encode(a.raw_mime_sha256,'hex')<>a.raw_ref
    ) THEN
        RAISE EXCEPTION 'V333 cannot prove a terminal disposition for all client artifacts';
    END IF;

    -- Reconstruct the exact old JSON projection. This also checks both
    -- sha256 and objectRef, including duplicates and the order of item IDs.
    -- Pin the accepted attachment multiset on the surviving message. A
    -- matching hash on a different message alone cannot discharge this check.
    IF EXISTS (
        SELECT FROM public.mail_recovery_quarantine_artifacts a
          JOIN public.mail_recovery_ledger l ON l.quarantine_id=a.id
          JOIN public.mail_recovery_upload_sessions s ON s.id=a.session_id
          CROSS JOIN LATERAL (
              SELECT count(*) FILTER (WHERE i.role='raw') AS raw_count,
                     min(i.object_ref) FILTER (WHERE i.role='raw') AS raw_ref,
                     min(i.declared_size) FILTER (WHERE i.role='raw') AS raw_size,
                     sum(i.declared_size) AS total_size,
                     coalesce(jsonb_agg(jsonb_build_object(
                         'blobId',i.item_id,'role',i.role,'sha256',encode(i.sha256,'hex'),
                         'size',i.declared_size::text,'objectRef',i.object_ref
                     ) ORDER BY i.item_id) FILTER (WHERE i.role<>'raw'),'[]'::jsonb) AS inventory
                FROM public.mail_recovery_upload_items i WHERE i.session_id=a.session_id
          ) contents
         WHERE contents.raw_count<>1 OR contents.raw_ref IS DISTINCT FROM a.raw_ref
            OR contents.raw_size IS DISTINCT FROM a.raw_mime_size
            OR contents.total_size IS DISTINCT FROM s.total_declared_size
            OR contents.inventory IS DISTINCT FROM a.blob_inventory
            OR EXISTS (
                SELECT i.object_ref,i.role,i.declared_size FROM public.mail_recovery_upload_items i
                 WHERE i.session_id=a.session_id AND i.role<>'raw'
                EXCEPT ALL
                SELECT ma.blob_sha256,ma.disposition,ma.size_bytes FROM public.message_attachments ma
                 WHERE (ma.message_id,ma.received_at)=(l.recovered_message_id,l.recovered_received_at)
            )
    ) OR EXISTS (
        SELECT FROM public.mail_recovery_upload_items i
          JOIN public.mail_recovery_quarantine_artifacts a ON a.session_id=i.session_id
          LEFT JOIN public.blobs b ON b.sha256=i.object_ref
          LEFT JOIN public.blob_gc_state g ON g.blob_sha256=b.sha256
         WHERE i.status<>'verified' OR i.object_ref IS DISTINCT FROM encode(i.sha256,'hex')
            OR i.next_offset<>i.declared_size OR b.minio_ref IS DISTINCT FROM i.object_ref
            OR b.size_bytes IS DISTINCT FROM i.declared_size OR g.gc_state IN ('purging','reclaim_eligible')
            OR g.retain_until>statement_timestamp() OR g.worm_locked_until>statement_timestamp()
    ) THEN
        RAISE EXCEPTION 'V333 requires all accepted MIME and attachments to have independent live storage';
    END IF;

    DELETE FROM public.worker_schedules WHERE task_name='mail-recovery-cleanup' AND lease_owner IS NULL;
    EXECUTE format('SET LOCAL ROLE %I',v_ddl);
    UPDATE public.admin_role_groups SET permissions=array_remove(permissions,'system.recovery')
     WHERE 'system.recovery'=ANY(permissions);
    DELETE FROM public.admin_permissions WHERE permission_key='system.recovery';
END
$retire$;

-- The loader and the upgrade runner must install the same bodies. Existing
-- function identities, grants and owners survive CREATE OR REPLACE.
SET LOCAL search_path = public, pg_catalog, pg_temp;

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
        SELECT 1 FROM public.hr_expense_receipts her
         WHERE her.blob_sha256 = p_sha256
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
        SELECT her.blob_sha256 FROM public.hr_expense_receipts her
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
    IF EXISTS (SELECT 1 FROM public.hr_expense_receipts her WHERE her.blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'hr_expense_receipts.blob_sha256');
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

-- A fresh installation runs migrations before reducer loading. Only this
-- ownership transfer may need a temporary worker grant in that case.
DO $worker_schema$
BEGIN
    IF NOT has_schema_privilege('setjoin_worker','public','CREATE') THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
        PERFORM set_config('setjoin.v333_create_grant','yes',true);
    ELSE
        PERFORM set_config('setjoin.v333_create_grant','no',true);
    END IF;
END;
$worker_schema$;

-- Source: sql/reducers/mailbox_core_retention_blockers.sql
-- Mailbox Lifecycle & Retention authority: mailbox_core_retention_blockers.

CREATE OR REPLACE FUNCTION mailbox_core_retention_blockers(p_mailbox_id bigint)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v jsonb:='[]'::jsonb; v_count bigint; v_until timestamptz;
BEGIN
  SELECT count(*) FILTER(WHERE litigation_hold),max(hold_since)
    INTO v_count,v_until FROM mailboxes WHERE id=p_mailbox_id;
  IF v_count>0 THEN v:=v||jsonb_build_array(jsonb_build_object(
    'kind','legal_hold','count',v_count,'until',NULL)); END IF;

  SELECT count(*),max(mrt.expires_at) INTO v_count,v_until
    FROM message_retention_tags mrt JOIN messages m
      ON m.id=mrt.message_id AND m.received_at=mrt.received_at
   WHERE m.mailbox_id=p_mailbox_id
     AND (mrt.expires_at IS NULL OR mrt.expires_at>statement_timestamp());
  IF v_count>0 THEN v:=v||jsonb_build_array(jsonb_build_object(
    'kind','message_retention','count',v_count,'until',v_until)); END IF;

  SELECT count(*) INTO v_count FROM distribution_groups WHERE mailbox_id=p_mailbox_id;
  IF v_count>0 THEN v:=v||jsonb_build_array(jsonb_build_object('kind','distribution_group_authority','count',v_count)); END IF;
  SELECT count(*) INTO v_count FROM dlp_violations WHERE mailbox_id=p_mailbox_id;
  IF v_count>0 THEN v:=v||jsonb_build_array(jsonb_build_object('kind','dlp_evidence','count',v_count)); END IF;
  SELECT count(*) INTO v_count FROM journal_queue WHERE journal_mailbox_id=p_mailbox_id;
  IF v_count>0 THEN v:=v||jsonb_build_array(jsonb_build_object('kind','journal_queue','count',v_count)); END IF;
  SELECT count(*) INTO v_count FROM journaling_policies WHERE journal_mailbox_id=p_mailbox_id;
  IF v_count>0 THEN v:=v||jsonb_build_array(jsonb_build_object('kind','journaling_policy','count',v_count)); END IF;
  RETURN v;
END $$;

ALTER FUNCTION mailbox_core_retention_blockers(bigint) OWNER TO setjoin_worker;

REVOKE ALL ON FUNCTION public.mailbox_core_retention_blockers(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mailbox_core_retention_blockers(bigint) TO setjoin_app;

DO $worker_schema$
BEGIN
    IF current_setting('setjoin.v333_create_grant')='yes' THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$worker_schema$;

DROP FUNCTION IF EXISTS public.continuity_admin_status(bigint, integer) RESTRICT;
DROP FUNCTION IF EXISTS public.continuity_client_witness_record(bigint, text, uuid, bigint, bigint, timestamp with time zone, uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.continuity_context_issue(bigint, uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.continuity_recovery_receipt_context(bigint, bigint[], uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_artifact_ingest(bigint, uuid, text, text) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_artifact_list(bigint, uuid, integer) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_artifact_quarantine(bigint, uuid, uuid, jsonb, text, text) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_chunk_cleanup_complete(uuid, text, bigint, text) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_fork_consent(bigint, uuid, uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_incident_approve(bigint, uuid, text) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_incident_close(bigint, uuid, text) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_incident_list(bigint, integer, timestamp with time zone, text) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_incident_open(bigint, uuid, bigint[], jsonb, bigint, bigint, timestamp with time zone, text, boolean, bytea, uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_upload_abort(bigint, uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_upload_begin(bigint, uuid, uuid, bigint, uuid, text, text, jsonb, jsonb, timestamp with time zone, uuid) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_upload_chunk_record(bigint, uuid, text, bigint, integer, text, text) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_upload_item_verify(bigint, uuid, text, text, text) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_uploads_expire() RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_user_incident_list(bigint) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_user_can_upload(bigint, bigint) RESTRICT;
DROP FUNCTION IF EXISTS public.mail_recovery_has_global_permission(bigint) RESTRICT;

DROP TABLE IF EXISTS public.mail_recovery_ledger RESTRICT;
DROP TABLE IF EXISTS public.mail_recovery_quarantine_artifacts RESTRICT;
DROP TABLE IF EXISTS public.mail_recovery_upload_chunks RESTRICT;
DROP TABLE IF EXISTS public.mail_recovery_upload_items RESTRICT;
DROP TABLE IF EXISTS public.mail_recovery_upload_sessions RESTRICT;
DROP TABLE IF EXISTS public.mail_recovery_incident_accounts RESTRICT;
DROP TABLE IF EXISTS public.mail_recovery_incidents RESTRICT;
DROP TABLE IF EXISTS public.continuity_client_witnesses RESTRICT;

-- V180 used one generation counter and client witness fields. Retain the
-- operator installation and timeline UUIDs introduced before it.
ALTER TABLE public.upgrade_control_state
    DROP COLUMN IF EXISTS timeline_generation RESTRICT,
    DROP COLUMN IF EXISTS continuity_last_wall_clock RESTRICT,
    DROP COLUMN IF EXISTS continuity_last_boot_epoch RESTRICT,
    DROP COLUMN IF EXISTS continuity_last_boot_at RESTRICT,
    DROP COLUMN IF EXISTS continuity_restore_declared_at RESTRICT,
    DROP COLUMN IF EXISTS continuity_restore_reason RESTRICT;

DO $verify$
BEGIN
    IF EXISTS (SELECT FROM pg_catalog.pg_proc WHERE pronamespace='public'::regnamespace
                AND proname ~ '^(mail_recovery_|continuity_)')
       OR EXISTS (SELECT FROM pg_catalog.pg_class WHERE relnamespace='public'::regnamespace
                   AND relname ~ '^(mail_recovery_|continuity_client_witness)') THEN
        RAISE EXCEPTION 'V333 found an unexpected client recovery dependency';
    END IF;
END
$verify$;

INSERT INTO public.schema_migrations(version,applied_at) VALUES(333,now())
ON CONFLICT (version) DO NOTHING;

SET LOCAL search_path = pg_catalog, public, pg_temp;
DO $preflight$
BEGIN
  IF current_user <> session_user OR (current_user <> 'setjoin_owner' AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V037 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V037 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36] THEN
    RAISE EXCEPTION 'V037 requires the V036 prefix';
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
    RAISE EXCEPTION 'V037 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

-- Lock the whole tree before checking the parent and every inherited column.
LOCK TABLE public.messages IN ACCESS EXCLUSIVE MODE;
DO $messages$
BEGIN
  IF NOT EXISTS (
    SELECT FROM pg_catalog.pg_class m
      JOIN pg_catalog.pg_partitioned_table pt ON pt.partrelid=m.oid
      JOIN pg_catalog.pg_attribute receipt ON receipt.attrelid=m.oid AND receipt.attnum=pt.partattrs[0]
      JOIN pg_catalog.pg_attribute id ON id.attrelid=m.oid AND id.attname='message_id'
     WHERE m.oid='public.messages'::regclass AND m.relkind='p' AND m.relowner=current_user::regrole
       AND m.relrowsecurity AND m.relforcerowsecurity
       AND NOT pg_catalog.pg_has_role('setjoin_app',m.relowner,'MEMBER')
       AND EXISTS (SELECT FROM pg_catalog.pg_policy pol
                    WHERE pol.polrelid=m.oid AND pol.polname='messages_tenant_isolation'
                      AND pol.polcmd='*' AND pol.polqual IS NOT NULL AND pol.polwithcheck IS NOT NULL)
       AND pt.partstrat='r' AND pt.partnatts=1 AND pt.partdefid='public.messages_default'::regclass
       AND receipt.attname='received_at' AND receipt.atttypid='timestamptz'::regtype AND receipt.attnotnull
       AND NOT id.attisdropped AND id.atttypid='text'::regtype AND id.attnotnull
       AND NOT EXISTS (
         SELECT FROM pg_catalog.pg_partition_tree(m.oid) tree
           JOIN pg_catalog.pg_class c ON c.oid=tree.relid
           LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid=tree.relid
             AND a.attname='imap_append_message_id' AND NOT a.attisdropped
          WHERE c.relpersistence<>'p' OR c.relowner<>m.relowner
             OR a.attnum IS NULL OR a.attnum<=0 OR a.atttypid<>'text'::regtype
             OR a.atttypmod<>-1 OR a.attcollation<>id.attcollation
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
  ) THEN
    RAISE EXCEPTION 'V037 requires the V036 messages schema';
  END IF;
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
END;
$messages$;

-- CREATE OR REPLACE preserves the worker owner and direct grants. Inspect
-- the same catalog contract before and after replacement without repairing it.
CREATE TEMP VIEW v037_copy_contract AS
SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
         pg_catalog.replace(p.prosrc,chr(13),''),'UTF8')),'hex') AS body_sha256
  FROM pg_catalog.pg_proc p
 WHERE p.oid=pg_catalog.to_regprocedure(
         'public.imap_batch_copy(bigint,bigint,bigint,bigint[],timestamptz[],bigint[])')
   AND p.prokind='f' AND p.prosecdef AND p.proowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='setjoin_worker')
   AND p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
   AND p.proretset AND p.prorettype='record'::regtype AND p.pronargdefaults=0
   AND p.provolatile='v' AND NOT p.proisstrict AND NOT p.proleakproof AND p.proparallel='u'
   AND cardinality(p.proconfig)=2 AND 'search_path=pg_catalog, public, pg_temp'=ANY(p.proconfig)
   AND EXISTS (SELECT FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc')
   AND (SELECT bool_and(g.grantor=p.proowner AND g.privilege_type='EXECUTE' AND NOT g.is_grantable)
               AND array_agg(g.grantee::regrole::text ORDER BY g.grantee::regrole::text COLLATE "C")
                   = ARRAY['setjoin_app','setjoin_owner','setjoin_worker']
          FROM pg_catalog.aclexplode(p.proacl) g);

DO $copy_source$
BEGIN
  IF NOT EXISTS (
    SELECT FROM pg_temp.v037_copy_contract
     WHERE body_sha256='2d9c8425f60615e550bdf0566937c66059a2a2bf8c2e5aa2d8e257e2024acdcc'
  ) THEN
    RAISE EXCEPTION 'V037 requires V036 IMAP COPY and its execution grants';
  END IF;
END;
$copy_source$;

-- NOT VALID enforces new writes on every partition without a historical scan.
ALTER TABLE public.messages
  ADD COLUMN imap_internal_date timestamp(0) without time zone,
  ADD COLUMN imap_internal_zone text,
  ADD CONSTRAINT messages_imap_internal_date_check CHECK (
    (imap_internal_date IS NULL AND imap_internal_zone IS NULL) OR
    (imap_internal_date IS NOT NULL AND imap_internal_zone IS NOT NULL
     AND EXTRACT(YEAR FROM imap_internal_date) BETWEEN 1 AND 9999
     AND octet_length(imap_internal_zone)=5
     AND imap_internal_zone COLLATE "C" ~ '^[+-]([01][0-9]|2[0-3])[0-5][0-9]$')
  ) NOT VALID;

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
            smime_issuer_cn, submission_handed_off, imap_append_message_id,
            imap_internal_date, imap_internal_zone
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
            v_message.smime_signer_cn, v_message.smime_issuer_cn, false, v_message.imap_append_message_id,
            v_message.imap_internal_date, v_message.imap_internal_zone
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

DO $postcondition$
BEGIN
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
  IF current_user <> session_user OR NOT EXISTS (
    SELECT FROM pg_catalog.pg_class m
     WHERE m.oid='public.messages'::regclass AND m.relowner=current_user::regrole
       AND m.relkind='p' AND m.relrowsecurity AND m.relforcerowsecurity
       AND NOT pg_catalog.pg_has_role('setjoin_app',m.relowner,'MEMBER')
  ) OR NOT EXISTS (
    SELECT FROM pg_temp.v037_copy_contract
     WHERE body_sha256='65a1538484beb6a584c723780921399796afd5ceb255c279d60c1f7ed2da5f29'
  ) THEN
    RAISE EXCEPTION 'V037 requires isolated messages and the updated IMAP COPY with unchanged grants';
  END IF;
END;
$postcondition$;
DROP VIEW pg_temp.v037_copy_contract;

INSERT INTO public.schema_migrations (version) VALUES (37);

-- P03 (#1061). Drive history, actor display names and save receipts.
-- Function-only upgrade in the migration runner's transaction.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V016 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21845) THEN
        RAISE EXCEPTION 'V016 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V016 requires the owned standard V015 prefix';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app')
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V016 isolated runtime roles required';
    END IF;
END;
$preflight$;

-- A file reader may resolve only actors visible in that file's history.
CREATE OR REPLACE FUNCTION public.drive_node_actor_label(
  p_viewer_user_id bigint, p_file_node_id bigint, p_target_user_id bigint
) RETURNS text LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_space_id bigint;
BEGIN
  IF p_target_user_id IS NULL THEN RETURN NULL; END IF;
  IF NOT public.rls_caller_is_privileged() AND
     (p_viewer_user_id IS NULL OR p_viewer_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE = '42501';
  END IF;

  SELECT n.space_id INTO v_space_id
    FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id = n.space_id
   WHERE n.id = p_file_node_id AND n.kind = 'file' AND n.purged_at IS NULL
     AND public.drive_runtime_has_node_capability(p_viewer_user_id, p_file_node_id, 'read_metadata')
     AND (s.chat_channel_id IS NULL OR EXISTS (
       SELECT 1 FROM public.chat_message_attachments ca
         JOIN public.chat_messages msg ON msg.id = ca.message_id AND msg.channel_id = s.chat_channel_id
         JOIN public.chat_channel_members hcm ON hcm.channel_id = msg.channel_id AND hcm.user_id = p_viewer_user_id
        WHERE ca.file_node_id = n.id AND ca.channel_id = s.chat_channel_id AND msg.deleted_at IS NULL
          AND msg.seq > COALESCE(hcm.history_floor_seq, 0)
          AND (hcm.history_floor_seq IS NULL OR msg.created_at >= hcm.joined_at)));
  IF v_space_id IS NULL THEN
    RETURN NULL;
  END IF;

  -- This function bypasses RLS. Match drive_audit_log_read as well as
  -- the file and space event filters in drive_file_history_query.
  IF NOT EXISTS (
    SELECT 1 FROM public.drive_file_versions v
     WHERE v.file_node_id = p_file_node_id AND v.author_user_id = p_target_user_id
  ) AND NOT EXISTS (
    SELECT 1 FROM public.drive_file_branches b
     WHERE b.file_node_id = p_file_node_id AND p_target_user_id IN (b.created_by, b.resolved_by)
  ) AND NOT EXISTS (
    SELECT 1 FROM public.drive_audit_log a
     WHERE a.space_id = v_space_id AND a.user_id = p_target_user_id
       AND (public.drive_member_role(v_space_id, p_viewer_user_id) IS NOT NULL
            OR public.drive_has_admin_perm(p_viewer_user_id, 'drive.view'))
       AND ((a.target_type = 'node' AND a.target_id = p_file_node_id)
         OR (a.target_type = 'version' AND EXISTS (
           SELECT 1 FROM public.drive_file_versions v
            WHERE v.id = a.target_id AND v.file_node_id = p_file_node_id))
         OR (a.target_type = 'branch' AND EXISTS (
           SELECT 1 FROM public.drive_file_branches b
            WHERE b.id = a.target_id AND b.file_node_id = p_file_node_id))
         OR (a.target_type = 'space' AND a.target_id = v_space_id
             AND a.action IN ('classification.change','policy.change')
             AND public.drive_runtime_has_node_capability(p_viewer_user_id, p_file_node_id, 'view_audit')))
  ) THEN
    RETURN NULL;
  END IF;

  RETURN (
    SELECT COALESCE(NULLIF(btrim(u.display_name), ''), NULLIF(btrim(m.display_name), ''))
      FROM public.users u
      LEFT JOIN public.mailboxes m ON m.user_id = u.id AND m.is_primary
     WHERE u.id = p_target_user_id
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.drive_file_versions_list(
  p_user_id bigint, p_file_node_id bigint
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_space_id bigint;
BEGIN
  IF NOT public.rls_caller_is_privileged() AND
     (p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE = '42501';
  END IF;

  SELECT n.space_id INTO v_space_id
    FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id = n.space_id
   WHERE n.id = p_file_node_id AND n.kind = 'file' AND n.purged_at IS NULL
     AND public.drive_runtime_has_node_capability(p_user_id, p_file_node_id, 'read_metadata')
     AND (s.chat_channel_id IS NULL OR EXISTS (
       SELECT 1 FROM public.chat_message_attachments ca
         JOIN public.chat_messages msg ON msg.id = ca.message_id AND msg.channel_id = s.chat_channel_id
         JOIN public.chat_channel_members hcm ON hcm.channel_id = msg.channel_id AND hcm.user_id = p_user_id
        WHERE ca.file_node_id = n.id AND ca.channel_id = s.chat_channel_id AND msg.deleted_at IS NULL
          AND msg.seq > COALESCE(hcm.history_floor_seq, 0)
          AND (hcm.history_floor_seq IS NULL OR msg.created_at >= hcm.joined_at)));
  IF v_space_id IS NULL THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;

  RETURN (
    SELECT COALESCE(jsonb_agg(jsonb_build_object(
      'id', v.id, 'parentVersionId', v.parent_version_id, 'conflictOf', v.conflict_of,
      'sha256', v.content_sha256, 'size', v.size_bytes, 'contentType', v.content_type,
      'author', v.author_user_id,
      'authorName', public.drive_node_actor_label(p_user_id, p_file_node_id, v.author_user_id),
      'deviceLabel', v.device_label, 'note', v.note, 'previewStatus', v.preview_status,
      'createdAt', to_char(v.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'branchId', v.branch_id,
      'labels', ARRAY(SELECT l.label FROM public.drive_version_labels l
                       WHERE l.version_id = v.id ORDER BY l.label)
    ) ORDER BY v.id DESC), '[]'::jsonb)
      FROM public.drive_file_versions v
     WHERE v.file_node_id = p_file_node_id AND v.space_id = v_space_id
  );
END;
$$;

-- Drive-owned H0 History over existing immutable facts. This is a read model,
-- never an authority for compare/restore/resolve. Mixed-direction ordering is
-- occurred_at DESC, source_rank ASC, source_id DESC.
CREATE OR REPLACE FUNCTION public.drive_file_history_query(
  p_user_id BIGINT,
  p_file_node_id BIGINT,
  p_limit INTEGER DEFAULT 100,
  p_before_at TIMESTAMPTZ DEFAULT NULL,
  p_before_rank INTEGER DEFAULT NULL,
  p_before_id BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_space_id BIGINT;
  v_limit INTEGER := LEAST(GREATEST(COALESCE(p_limit,100),1),100);
  v_items JSONB;
  v_has_more BOOLEAN;
  v_next_at TIMESTAMPTZ;
  v_next_rank INTEGER;
  v_next_id BIGINT;
  v_view_audit BOOLEAN := false;
BEGIN
  IF NOT public.rls_caller_is_privileged() AND
     (p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE = '42501';
  END IF;

  SELECT n.space_id INTO v_space_id
    FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id = n.space_id
   WHERE n.id = p_file_node_id AND n.kind = 'file' AND n.purged_at IS NULL
     AND public.drive_runtime_has_node_capability(p_user_id, p_file_node_id, 'read_metadata')
     AND (s.chat_channel_id IS NULL OR EXISTS (
       SELECT 1 FROM public.chat_message_attachments ca
         JOIN public.chat_messages msg ON msg.id = ca.message_id AND msg.channel_id = s.chat_channel_id
         JOIN public.chat_channel_members hcm ON hcm.channel_id = msg.channel_id AND hcm.user_id = p_user_id
        WHERE ca.file_node_id = n.id AND ca.channel_id = s.chat_channel_id AND msg.deleted_at IS NULL
          AND msg.seq > COALESCE(hcm.history_floor_seq, 0)
          AND (hcm.history_floor_seq IS NULL OR msg.created_at >= hcm.joined_at)));
  IF v_space_id IS NULL THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;
  v_view_audit := public.drive_runtime_has_node_capability(
    p_user_id,p_file_node_id,'view_audit');

  WITH source_events AS (
    SELECT v.created_at AS occurred_at, 10 AS source_rank, v.id AS source_id,
           'version'::text AS source, 'version.accepted'::text AS kind,
           jsonb_build_object('versionId',v.id,'parentVersionId',v.parent_version_id,
             'conflictOf',v.conflict_of,'branchId',v.branch_id,'authorUserId',v.author_user_id,
             'deviceLabel',v.device_label,'note',v.note,'sha256',v.content_sha256,
             'size',v.size_bytes,'previewStatus',v.preview_status) AS details
      FROM public.drive_file_versions v
     WHERE v.file_node_id=p_file_node_id
    UNION ALL
    SELECT b.created_at,20,b.id,'branch','branch.created',
           jsonb_build_object('branchId',b.id,'name',b.name,'status',b.status,
             'headVersionId',b.head_version_id,'forkedFromVersionId',b.forked_from_version_id,
             'autoCreated',b.auto_created,'createdBy',b.created_by)
      FROM public.drive_file_branches b WHERE b.file_node_id=p_file_node_id
    UNION ALL
    SELECT b.resolved_at,21,b.id,'branch','branch.resolved',
           jsonb_build_object('branchId',b.id,'name',b.name,'status',b.status,
             'headVersionId',b.head_version_id,'resolvedBy',b.resolved_by)
      FROM public.drive_file_branches b
     WHERE b.file_node_id=p_file_node_id AND b.resolved_at IS NOT NULL
    UNION ALL
    SELECT a.occurred_at,30,a.id,'audit',a.action,
           jsonb_build_object('eventId',a.id,'actorUserId',a.user_id,
             'targetType',a.target_type,'targetId',a.target_id,
             'before',CASE WHEN v_view_audit THEN a.before_state ELSE NULL END,
             'after',CASE WHEN v_view_audit THEN a.after_state-'_checksum' ELSE NULL END,
             'notes',a.notes)
      FROM public.drive_audit_log a
     WHERE a.space_id=v_space_id AND (
       (a.target_type='node' AND a.target_id=p_file_node_id)
       OR (a.target_type='version' AND EXISTS (
             SELECT 1 FROM public.drive_file_versions v WHERE v.id=a.target_id AND v.file_node_id=p_file_node_id))
       OR (a.target_type='branch' AND EXISTS (
             SELECT 1 FROM public.drive_file_branches b WHERE b.id=a.target_id AND b.file_node_id=p_file_node_id))
       OR (v_view_audit AND a.target_type='space' AND a.target_id=v_space_id
           AND a.action IN ('classification.change','policy.change')))
    UNION ALL
    SELECT c.at,40,c.seq,'change',c.op,
           jsonb_build_object('seq',c.seq,'nodeId',c.node_id,'operation',c.op)
      FROM public.drive_changes c
     WHERE c.space_id=v_space_id AND c.node_id=p_file_node_id
    UNION ALL
    SELECT r.created_at,50,r.id,'office',
           CASE r.response_class WHEN 'accepted' THEN 'office.save'
             WHEN 'branched' THEN 'office.save.branch' ELSE 'office.save.reject' END,
           jsonb_build_object('receiptId',r.id,'providerId',r.provider_id,'authorUserId',v.author_user_id,
             'expectedBaseVersionId',r.expected_base_id,'resultVersionId',r.result_version_id,
             'resultBranchId',r.result_branch_id,'responseClass',r.response_class,
             'sha256',r.content_sha256,'rejectionFacts',r.rejection_facts)
      FROM public.office_save_receipts r
      LEFT JOIN public.drive_file_versions v ON v.id = r.result_version_id AND v.file_node_id = r.file_node_id
        AND r.response_class IN ('accepted','branched')
     WHERE r.file_node_id = p_file_node_id AND r.space_id = v_space_id
  ), bounded AS (
    SELECT * FROM source_events e
     WHERE p_before_at IS NULL
        OR e.occurred_at < p_before_at
        OR (e.occurred_at=p_before_at AND e.source_rank > p_before_rank)
        OR (e.occurred_at=p_before_at AND e.source_rank=p_before_rank AND e.source_id < p_before_id)
     ORDER BY occurred_at DESC, source_rank ASC, source_id DESC
     LIMIT v_limit+1
  ), numbered AS (
    SELECT *,row_number() OVER (ORDER BY occurred_at DESC,source_rank ASC,source_id DESC) AS rn
      FROM bounded
  )
  -- Resolve actor labels only for the bounded page. Changes have no actor.
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'occurredAt',occurred_at,'sourceRank',source_rank,'sourceId',source_id,
           'source',source,'kind',kind,'details',details || CASE
             WHEN source IN ('version','office') THEN jsonb_build_object('authorName',
               public.drive_node_actor_label(p_user_id, p_file_node_id, (details->>'authorUserId')::bigint))
             WHEN source = 'audit' THEN jsonb_build_object('actorName',
               public.drive_node_actor_label(p_user_id, p_file_node_id, (details->>'actorUserId')::bigint))
             WHEN kind = 'branch.created' THEN jsonb_build_object('createdByName',
               public.drive_node_actor_label(p_user_id, p_file_node_id, (details->>'createdBy')::bigint))
             WHEN kind = 'branch.resolved' THEN jsonb_build_object('resolvedByName',
               public.drive_node_actor_label(p_user_id, p_file_node_id, (details->>'resolvedBy')::bigint))
             ELSE '{}'::jsonb END)
           ORDER BY occurred_at DESC,source_rank ASC,source_id DESC)
           FILTER (WHERE rn<=v_limit),'[]'::jsonb),
         bool_or(rn>v_limit),
         max(occurred_at) FILTER (WHERE rn=v_limit),
         max(source_rank) FILTER (WHERE rn=v_limit),
         max(source_id) FILTER (WHERE rn=v_limit)
    INTO v_items,v_has_more,v_next_at,v_next_rank,v_next_id
    FROM numbered;

  RETURN jsonb_build_object(
    'items',COALESCE(v_items,'[]'::jsonb),
    'hasMore',COALESCE(v_has_more,false),
    'next',CASE WHEN COALESCE(v_has_more,false) THEN jsonb_build_object(
      'occurredAt',v_next_at,'sourceRank',v_next_rank,'sourceId',v_next_id) ELSE NULL END,
    'coverage',jsonb_build_object(
      'mode','direct','freshnessSeconds',0,
      'coveredSources',jsonb_build_array('version','branch','audit','change','office'),
      'omissions',jsonb_build_array('provider callbacks before Office receipts are enabled')),
    'generatedAt',now());
END;
$$ LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, public;

-- mailserver/sql/reducers/drive_file_put_version.sql
-- THE core write (spec §6.2). P4 upgrade: per-ref saves (p_branch_id), same-
-- txn lock enforcement (§5.4, I-12), conflict -> auto-branch (§5.2, I-9).
-- WORM storage wiring is P5 (Locked resolution R5): retain_until bookkeeping
-- here, wormPending always false.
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
) RETURNS JSONB AS $$
DECLARE
  v_space  BIGINT; v_class TEXT; v_ret INT; v_acl_mode TEXT; v_acl_epoch BIGINT;
  v_scope  TEXT;   v_policy JSONB;
  v_vid    BIGINT; v_conflict BOOLEAN := FALSE;
  v_n      INT;    v_sum BIGINT;
  v_branch drive_file_branches%ROWTYPE;
  v_ref_head BIGINT;
  v_lock_mode TEXT; v_holder_id BIGINT;
  v_force_branch BOOLEAN := FALSE;
  v_auto_branch_id BIGINT;
  v_bname TEXT; v_candidate TEXT; v_bn INT;
BEGIN
  SELECT n.space_id,s.classification,s.retention_days,s.acl_mode,g.epoch,
         CASE WHEN s.classification = 'regular' THEN 'g' ELSE 's' || s.id END
    INTO v_space,v_class,v_ret,v_acl_mode,v_acl_epoch,v_scope
    FROM drive_nodes n JOIN drive_spaces s ON s.id=n.space_id
    JOIN drive_acl_generations g ON g.space_id=s.id
   WHERE n.id = p_file_node_id AND n.kind = 'file' AND n.deleted_at IS NULL;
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
  IF p_content_sha256 !~ '^[0-9a-f]{64}$' OR p_size IS NULL OR p_size < 0 THEN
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

  -- Prefer an exact save to the requested ref. A conflict instead stores
  -- the version on a new branch. Its source ref and the distinction between
  -- an absent and an explicit base must survive a later source-head change.
  SELECT v.id, v.branch_id, v.conflict_of IS NOT NULL
    INTO v_vid, v_auto_branch_id, v_conflict
    FROM drive_file_versions v
   WHERE v.space_id = v_space AND v.file_node_id = p_file_node_id
     AND v.author_user_id = p_user_id AND v.content_sha256 = p_content_sha256
     AND ((v.branch_id IS NOT DISTINCT FROM p_branch_id
           AND v.parent_version_id IS NOT DISTINCT FROM p_base_version_id)
       OR (v.conflict_of IS NOT NULL AND EXISTS (
             SELECT 1 FROM drive_file_branches b
              WHERE b.id = v.branch_id AND b.auto_created
                AND b.space_id = v_space AND b.file_node_id = p_file_node_id
                AND b.created_by = p_user_id
                AND b.forked_from_version_id = v.parent_version_id
                AND b.conflict_source_branch_id IS NOT DISTINCT FROM p_branch_id
                -- Older rows have no source marker. Only the historical
                -- main-ref retry with an explicit parent can match them.
                AND CASE WHEN b.conflict_base_omitted IS TRUE
                         THEN p_base_version_id IS NULL
                         ELSE v.parent_version_id = p_base_version_id END)))
   ORDER BY (v.branch_id IS NOT DISTINCT FROM p_branch_id) DESC, v.id
   LIMIT 1;
  IF FOUND THEN
    RETURN jsonb_build_object('versionId', v_vid,
      'conflict', v_conflict,
      'branchId', v_auto_branch_id,
      'headVersionId', (SELECT head_version_id FROM drive_files
                         WHERE node_id = p_file_node_id AND space_id = v_space),
      'replayed', true, 'wormPending', false);
  END IF;

  -- Manifest shape (BZ141): array of {sha256,size}; Σsize = p_size; every chunk
  -- exactly 4 MiB except the last; 0-byte file = empty manifest.
  IF p_manifest IS NULL OR jsonb_typeof(p_manifest) <> 'array' THEN
    RAISE EXCEPTION 'manifest must be an array' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"manifest must be an array"}';
  END IF;
  v_n := jsonb_array_length(p_manifest);
  SELECT COALESCE(SUM((c->>'size')::bigint), 0) INTO v_sum FROM jsonb_array_elements(p_manifest) c;
  IF v_sum <> p_size OR (p_size = 0 AND v_n <> 0) THEN
    RAISE EXCEPTION 'manifest sizes disagree with size' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"manifest chunk sizes must sum to size"}';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_manifest) WITH ORDINALITY AS m(c, ord)
              WHERE (c->>'sha256') !~ '^[0-9a-f]{64}$'
                 OR (ord < v_n AND (c->>'size')::bigint <> 4194304)
                 OR (c->>'size')::bigint NOT BETWEEN 1 AND 4194304) THEN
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

  INSERT INTO drive_version_chunks (version_id, ordinal, scope_key, chunk_sha256)
  SELECT v_vid, (m.ord - 1)::int, v_scope, m.c->>'sha256'
    FROM jsonb_array_elements(p_manifest) WITH ORDINALITY AS m(c, ord);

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
    PERFORM drive_access_audit(p_user_id, v_space, 'branch.create', 'branch', v_auto_branch_id,
      NULL, jsonb_build_object('name', v_candidate, 'fileNodeId', p_file_node_id, 'auto', true),
      NULL, 'auto');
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

  IF v_class = 'gxp' THEN   -- retain_until bookkeeping now; Object-Lock call is P5 (R5)
    PERFORM drive_chunks_extend_retention(v_scope,
      ARRAY(SELECT c->>'sha256' FROM jsonb_array_elements(p_manifest) c),
      now() + make_interval(days => v_ret));
  END IF;

  DELETE FROM drive_upload_claims
   WHERE user_id = p_user_id AND scope_key = v_scope
     AND sha256 IN (SELECT c->>'sha256' FROM jsonb_array_elements(p_manifest) c);
  DELETE FROM drive_upload_authorizations
   WHERE user_id=p_user_id AND space_id=v_space AND target_node_id=p_file_node_id
     AND scope_key=v_scope
     AND sha256 IN (SELECT c->>'sha256' FROM jsonb_array_elements(p_manifest) c);

  PERFORM drive_access_audit(p_user_id, v_space, 'version.create', 'version', v_vid, NULL,
    jsonb_build_object('fileNodeId', p_file_node_id, 'sha256', p_content_sha256,
                       'size', p_size, 'conflict', v_conflict,
                       'branchId', CASE WHEN v_conflict THEN v_auto_branch_id ELSE p_branch_id END),
    NULL, NULL);
  PERFORM drive_notify_change(v_space, p_file_node_id,
    CASE WHEN p_branch_id IS NULL AND v_ref_head IS NULL THEN 'create' ELSE 'update' END);

  RETURN jsonb_build_object('versionId', v_vid, 'conflict', v_conflict,
    'branchId', CASE WHEN v_conflict THEN v_auto_branch_id ELSE p_branch_id END,
    'headVersionId', (SELECT head_version_id FROM drive_files WHERE node_id = p_file_node_id),
    'replayed', false, 'wormPending', false);
END;
$$ LANGUAGE plpgsql;

DO $ownership$
DECLARE v_had_create boolean := has_schema_privilege('setjoin_worker', 'public', 'CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.drive_node_actor_label(bigint,bigint,bigint) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END $ownership$;

REVOKE ALL ON FUNCTION public.drive_node_actor_label(bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_node_actor_label(bigint,bigint,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.drive_file_versions_list(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_file_versions_list(bigint,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.drive_file_history_query(bigint,bigint,integer,timestamptz,integer,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_file_history_query(bigint,bigint,integer,timestamptz,integer,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.drive_file_put_version(bigint,bigint,text,bigint,text,bigint,jsonb,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_file_put_version(bigint,bigint,text,bigint,text,bigint,jsonb,text,text,bigint) TO setjoin_app, setjoin_worker;

DO $postcondition$
BEGIN
  IF (SELECT count(*) FROM pg_catalog.pg_proc p
       WHERE p.oid IN (
         'public.drive_node_actor_label(bigint,bigint,bigint)'::regprocedure,
         'public.drive_file_versions_list(bigint,bigint)'::regprocedure,
         'public.drive_file_history_query(bigint,bigint,integer,timestamptz,integer,bigint)'::regprocedure,
         'public.drive_file_put_version(bigint,bigint,text,bigint,text,bigint,jsonb,text,text,bigint)'::regprocedure
       )
         AND NOT pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
         AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
         AND pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')
         AND CASE p.proname
             WHEN 'drive_node_actor_label' THEN p.prosecdef AND p.proowner = 'setjoin_worker'::regrole
               AND p.provolatile = 's' AND p.proconfig @> ARRAY['search_path=pg_catalog, public']
             WHEN 'drive_file_put_version' THEN NOT p.prosecdef AND p.provolatile = 'v'
             ELSE NOT p.prosecdef AND p.provolatile = 's'
             END) <> 4 THEN
    RAISE EXCEPTION 'V016 Drive function privileges or security posture not confirmed';
  END IF;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (16);

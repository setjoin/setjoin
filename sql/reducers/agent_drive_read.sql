-- Read-only Drive query helpers for Agent Access (#722, ARCH-039, DES-009).
-- Hard-excludes Drive spaces with classification IN ('secure', 'gxp'),
-- chat_channel_id IS NOT NULL (Chat-bound space, DES-009), and
-- meeting_id IS NOT NULL (DES-009 Extension), even when the caller has access.

CREATE OR REPLACE FUNCTION agent_drive_search(
  p_user_id  BIGINT,
  p_space_id BIGINT DEFAULT NULL,
  p_q        TEXT DEFAULT NULL,
  p_limit    INT DEFAULT 26,
  p_offset   INT DEFAULT 0
) RETURNS JSONB AS $$
DECLARE
  v_classification  TEXT;
  v_chat_channel_id BIGINT;
  v_meeting_id      BIGINT;
  v_has_access      BOOLEAN;
  v_q               TEXT;
  v_lim             INT;
  v_off             INT;
  v_items           JSONB;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_space_id IS NOT NULL THEN
    SELECT s.classification,
           s.chat_channel_id,
           s.meeting_id,
           (
             public.drive_member_role(s.id, p_user_id) IS NOT NULL
             OR (s.acl_mode = 'acl' AND s.chat_channel_id IS NULL AND s.meeting_id IS NULL
                 AND EXISTS (
                   SELECT 1
                     FROM public.drive_runtime_capability_sources_set(
                            p_user_id, s.id, NULL, 'read_metadata')
                 ))
             OR (s.chat_channel_id IS NULL AND s.meeting_id IS NULL AND s.owner_user_id = p_user_id)
           )
      INTO v_classification, v_chat_channel_id, v_meeting_id, v_has_access
      FROM public.drive_spaces s
     WHERE s.id = p_space_id;

    IF NOT FOUND OR NOT COALESCE(v_has_access, FALSE) THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;

    IF v_classification <> 'regular'
       OR v_chat_channel_id IS NOT NULL
       OR v_meeting_id IS NOT NULL THEN
      RETURN jsonb_build_object('status', 'excluded');
    END IF;
  END IF;

  v_q := NULLIF(btrim(COALESCE(p_q, '')), '');
  IF v_q IS NOT NULL THEN
    v_q := '%' || replace(replace(replace(v_q, '\', '\\'), '%', '\%'), '_', '\_') || '%';
  END IF;

  v_lim := LEAST(GREATEST(COALESCE(p_limit, 26), 1), 26);
  v_off := GREATEST(COALESCE(p_offset, 0), 0);

  SELECT COALESCE((
    WITH eligible_spaces AS MATERIALIZED (
      SELECT s.id, s.name
        FROM public.drive_spaces s
       WHERE s.classification = 'regular'
         AND s.chat_channel_id IS NULL
         AND s.meeting_id IS NULL
         AND (p_space_id IS NULL OR s.id = p_space_id)
    ),
    candidates AS MATERIALIZED (
      SELECT n.space_id, array_agg(n.id ORDER BY n.id) AS node_ids
        FROM public.drive_nodes n
        JOIN eligible_spaces es ON es.id = n.space_id
       WHERE n.deleted_at IS NULL
         AND n.purged_at IS NULL
         AND (v_q IS NULL OR n.name ILIKE v_q ESCAPE '\')
       GROUP BY n.space_id
    ),
    readable AS MATERIALIZED (
      SELECT DISTINCT c.space_id, x.node_id
        FROM candidates c
        CROSS JOIN LATERAL public.drive_runtime_capability_sources_set(
          p_user_id, c.space_id, c.node_ids, 'read_metadata'
        ) x
    )
    SELECT jsonb_agg(
      jsonb_build_object(
        'id', n.id::text,
        'spaceId', n.space_id,
        'spaceName', es.name,
        'parentId', n.parent_id::text,
        'kind', n.kind,
        'name', n.name,
        'contentType', f.content_type,
        'sizeBytes', f.size_bytes,
        'headVersionId', f.head_version_id::text,
        'createdAt', to_char(n.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
      )
      ORDER BY lower(n.name), n.id
    )
    FROM (
      SELECT n.*
        FROM readable r
        JOIN public.drive_nodes n ON n.space_id = r.space_id AND n.id = r.node_id
       ORDER BY lower(n.name), n.id
       LIMIT v_lim OFFSET v_off
    ) n
    JOIN eligible_spaces es ON es.id = n.space_id
    LEFT JOIN public.drive_files f ON f.node_id = n.id
  ), '[]'::jsonb) INTO v_items;

  RETURN jsonb_build_object('status', 'ok', 'items', v_items);
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public;

SELECT public.apply_worker_ownership(
  'public.agent_drive_search(bigint,bigint,text,integer,integer)'::regprocedure
);

CREATE OR REPLACE FUNCTION agent_drive_read_meta(
  p_user_id    BIGINT,
  p_node_id    BIGINT,
  p_version_id BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_space_id        BIGINT;
  v_space_name      TEXT;
  v_classification  TEXT;
  v_chat_channel_id BIGINT;
  v_meeting_id      BIGINT;
  v_kind            TEXT;
  v_name            TEXT;
  v_head_version_id BIGINT;
  v_file_ctype      TEXT;
  v_target_ver_id   BIGINT;
  v_ver_id          BIGINT;
  v_ver_ctype       TEXT;
  v_ver_size        BIGINT;
  v_manifest        JSONB;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_node_id IS NULL THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  SELECT n.space_id, s.name, s.classification, s.chat_channel_id, s.meeting_id,
         n.kind, n.name, f.head_version_id, f.content_type
    INTO v_space_id, v_space_name, v_classification, v_chat_channel_id, v_meeting_id,
         v_kind, v_name, v_head_version_id, v_file_ctype
    FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id = n.space_id
    LEFT JOIN public.drive_files f ON f.node_id = n.id
   WHERE n.id = p_node_id
     AND n.deleted_at IS NULL
     AND n.purged_at IS NULL;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF NOT public.drive_runtime_has_node_capability(p_user_id, p_node_id, 'read_metadata') THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF v_classification <> 'regular'
     OR v_chat_channel_id IS NOT NULL
     OR v_meeting_id IS NOT NULL THEN
    RETURN jsonb_build_object('status', 'excluded');
  END IF;

  IF v_kind <> 'file' THEN
    RETURN jsonb_build_object('status', 'not_file');
  END IF;

  IF NOT public.drive_runtime_has_node_capability(p_user_id, p_node_id, 'download') THEN
    RETURN jsonb_build_object('status', 'forbidden');
  END IF;

  v_target_ver_id := COALESCE(p_version_id, v_head_version_id);
  IF v_target_ver_id IS NULL THEN
    RETURN jsonb_build_object('status', 'version_not_found');
  END IF;

  SELECT v.id, COALESCE(v.content_type, v_file_ctype, ''), v.size_bytes
    INTO v_ver_id, v_ver_ctype, v_ver_size
    FROM public.drive_file_versions v
   WHERE v.id = v_target_ver_id
     AND v.file_node_id = p_node_id
     AND v.space_id = v_space_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'version_not_found');
  END IF;

  SELECT COALESCE(
           jsonb_agg(
             jsonb_build_object('key', c.storage_ref, 'size', c.size_bytes)
             ORDER BY vc.ordinal
           ),
           '[]'::jsonb
         )
    INTO v_manifest
    FROM public.drive_version_chunks vc
    JOIN public.drive_chunks c
      ON c.scope_key = vc.scope_key
     AND c.sha256 = vc.chunk_sha256
   WHERE vc.version_id = v_ver_id
     AND vc.stream = 'content';

  RETURN jsonb_build_object(
    'status', 'ok',
    'nodeId', p_node_id::text,
    'spaceId', v_space_id,
    'spaceName', v_space_name,
    'versionId', v_ver_id::text,
    'name', v_name,
    'contentType', v_ver_ctype,
    'sizeBytes', v_ver_size,
    'auditReads', COALESCE((public.drive_policy_resolve(v_space_id)->>'audit_reads')::boolean, FALSE),
    'manifest', v_manifest
  );
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public;

SELECT public.apply_worker_ownership(
  'public.agent_drive_read_meta(bigint,bigint,bigint)'::regprocedure
);

-- Agent safe write_local Drive text draft helpers (Issue #723, ARCH-039, DES-009).
-- Strictly restricted to regular unbound spaces where:
--   classification = 'regular' AND chat_channel_id IS NULL AND meeting_id IS NULL
-- Hard-excludes secure, gxp, chat-bound, and meeting-bound spaces.
-- Delegates node creation and versioning to drive_node_create + drive_chunk_register* +
-- drive_file_put_version so drive_access_audit records app.current_agent_grant_id
-- inside drive_audit_log.after_state with intact HMAC/SHA-256 chain checksums.

CREATE OR REPLACE FUNCTION agent_drive_write_preflight(
  p_user_id   BIGINT,
  p_space_id  BIGINT DEFAULT NULL,
  p_parent_id BIGINT DEFAULT NULL,
  p_node_id   BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_space_id        BIGINT;
  v_classification  TEXT;
  v_chat_channel_id BIGINT;
  v_meeting_id      BIGINT;
  v_acl_mode        TEXT;
  v_acl_epoch       BIGINT;
  v_has_access      BOOLEAN;
  v_kind            TEXT;
  v_name            TEXT;
  v_content_type    TEXT;
  v_head_version_id BIGINT;
  v_parent_space    BIGINT;
  v_parent_kind     TEXT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF public.is_guest_account(p_user_id) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'guest_refused');
  END IF;

  IF p_node_id IS NOT NULL THEN
    SELECT n.space_id, n.kind, n.name, f.content_type, f.head_version_id,
           s.classification, s.chat_channel_id, s.meeting_id, s.acl_mode, g.epoch
      INTO v_space_id, v_kind, v_name, v_content_type, v_head_version_id,
           v_classification, v_chat_channel_id, v_meeting_id, v_acl_mode, v_acl_epoch
      FROM public.drive_nodes n
      JOIN public.drive_spaces s ON s.id = n.space_id
      JOIN public.drive_acl_generations g ON g.space_id = s.id
      LEFT JOIN public.drive_files f ON f.node_id = n.id
     WHERE n.id = p_node_id
       AND n.deleted_at IS NULL
       AND n.purged_at IS NULL;

    IF NOT FOUND OR NOT public.drive_runtime_has_node_capability(p_user_id, p_node_id, 'read_metadata') THEN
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

    IF NOT public.drive_runtime_has_node_capability(p_user_id, p_node_id, 'modify_content') THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'modify_content_denied');
    END IF;

    RETURN jsonb_build_object(
      'status', 'ok',
      'mode', 'update',
      'spaceId', v_space_id,
      'nodeId', p_node_id::text,
      'name', v_name,
      'contentType', COALESCE(v_content_type, 'text/plain'),
      'headVersionId', v_head_version_id::text,
      'aclMode', v_acl_mode,
      'aclEpoch', v_acl_epoch
    );
  END IF;

  IF p_space_id IS NULL THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'spaceId or nodeId is required');
  END IF;

  SELECT s.id, s.classification, s.chat_channel_id, s.meeting_id, s.acl_mode, g.epoch,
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
    INTO v_space_id, v_classification, v_chat_channel_id, v_meeting_id, v_acl_mode, v_acl_epoch, v_has_access
    FROM public.drive_spaces s
    JOIN public.drive_acl_generations g ON g.space_id = s.id
   WHERE s.id = p_space_id;

  IF NOT FOUND OR NOT COALESCE(v_has_access, FALSE) THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF v_classification <> 'regular'
     OR v_chat_channel_id IS NOT NULL
     OR v_meeting_id IS NOT NULL THEN
    RETURN jsonb_build_object('status', 'excluded');
  END IF;

  IF p_parent_id IS NOT NULL THEN
    SELECT space_id, kind INTO v_parent_space, v_parent_kind
      FROM public.drive_nodes
     WHERE id = p_parent_id AND deleted_at IS NULL AND purged_at IS NULL;
    IF NOT FOUND OR v_parent_space <> p_space_id OR v_parent_kind <> 'folder' THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;
    IF NOT public.drive_runtime_has_node_capability(p_user_id, p_parent_id, 'create_child') THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'create_child_denied');
    END IF;
  ELSE
    IF NOT public.drive_runtime_has_space_root_capability(p_user_id, p_space_id, 'create_child') THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'create_child_denied');
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'mode', 'create',
    'spaceId', v_space_id,
    'aclMode', v_acl_mode,
    'aclEpoch', v_acl_epoch
  );
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public;

SELECT public.apply_worker_ownership(
  'public.agent_drive_write_preflight(bigint,bigint,bigint,bigint)'::regprocedure
);

CREATE OR REPLACE FUNCTION agent_drive_write_draft(
  p_user_id         BIGINT,
  p_space_id        BIGINT DEFAULT NULL,
  p_parent_id       BIGINT DEFAULT NULL,
  p_node_id         BIGINT DEFAULT NULL,
  p_name            TEXT DEFAULT NULL,
  p_content_type    TEXT DEFAULT 'text/plain',
  p_content_sha256  TEXT DEFAULT NULL,
  p_size            BIGINT DEFAULT 0,
  p_base_version_id BIGINT DEFAULT NULL,
  p_note            TEXT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_space_id        BIGINT;
  v_classification  TEXT;
  v_chat_channel_id BIGINT;
  v_meeting_id      BIGINT;
  v_acl_mode        TEXT;
  v_acl_epoch       BIGINT;
  v_node_id         BIGINT;
  v_eff_ctype       TEXT;
  v_existing_ctype  TEXT;
  v_manifest        JSONB;
  v_ver_res         JSONB;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF public.is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'guests may not write Drive drafts' USING ERRCODE = 'BZ215',
      HINT = '{"type":"forbidden","detail":"guest account"}';
  END IF;

  IF p_content_sha256 IS NULL OR p_content_sha256 !~ '^[0-9a-f]{64}$' OR p_size IS NULL OR p_size < 0 OR p_size > 262144 THEN
    RAISE EXCEPTION 'invalid drive draft content parameters' USING ERRCODE = 'BZ141',
      HINT = '{"type":"invalidArguments","detail":"bad sha256 or size"}';
  END IF;

  IF p_node_id IS NOT NULL THEN
    SELECT n.space_id, s.classification, s.chat_channel_id, s.meeting_id, s.acl_mode, g.epoch, f.content_type
      INTO v_space_id, v_classification, v_chat_channel_id, v_meeting_id, v_acl_mode, v_acl_epoch, v_existing_ctype
      FROM public.drive_nodes n
      JOIN public.drive_spaces s ON s.id = n.space_id
      JOIN public.drive_acl_generations g ON g.space_id = s.id
      LEFT JOIN public.drive_files f ON f.node_id = n.id
     WHERE n.id = p_node_id
       AND n.deleted_at IS NULL
       AND n.purged_at IS NULL;

    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;

    IF v_classification <> 'regular'
       OR v_chat_channel_id IS NOT NULL
       OR v_meeting_id IS NOT NULL THEN
      RETURN jsonb_build_object('status', 'excluded');
    END IF;

    v_node_id := p_node_id;
    v_eff_ctype := COALESCE(NULLIF(btrim(p_content_type), ''), v_existing_ctype, 'text/plain');
  ELSE
    IF p_space_id IS NULL OR NULLIF(btrim(COALESCE(p_name, '')), '') IS NULL THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'spaceId and name are required');
    END IF;

    SELECT s.id, s.classification, s.chat_channel_id, s.meeting_id, s.acl_mode, g.epoch
      INTO v_space_id, v_classification, v_chat_channel_id, v_meeting_id, v_acl_mode, v_acl_epoch
      FROM public.drive_spaces s
      JOIN public.drive_acl_generations g ON g.space_id = s.id
     WHERE s.id = p_space_id;

    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;

    IF v_classification <> 'regular'
       OR v_chat_channel_id IS NOT NULL
       OR v_meeting_id IS NOT NULL THEN
      RETURN jsonb_build_object('status', 'excluded');
    END IF;

    v_eff_ctype := COALESCE(NULLIF(btrim(p_content_type), ''), 'text/plain');
    v_node_id := public.drive_node_create(p_user_id, v_space_id, p_parent_id, 'file', btrim(p_name), v_eff_ctype);
  END IF;

  -- Chunk registration can lock space and ACL rows before the nested save.
  PERFORM public.drive_tree_lock(v_space_id);
  IF p_size > 0 THEN
    IF v_acl_mode = 'acl' THEN
      PERFORM public.drive_chunk_register_bound(p_user_id, v_space_id, v_node_id, v_acl_epoch, p_content_sha256, p_size::int);
    ELSE
      PERFORM public.drive_chunk_register(p_user_id, v_space_id, p_content_sha256, p_size::int);
    END IF;
    v_manifest := jsonb_build_array(jsonb_build_object('sha256', p_content_sha256, 'size', p_size));
  ELSE
    v_manifest := '[]'::jsonb;
  END IF;

  v_ver_res := public.drive_file_put_version(
    p_user_id,
    v_node_id,
    p_content_sha256,
    p_size,
    v_eff_ctype,
    p_base_version_id,
    v_manifest,
    p_note,
    'agent',
    NULL
  );

  RETURN jsonb_build_object(
    'status', 'ok',
    'created', (p_node_id IS NULL),
    'nodeId', v_node_id::text,
    'spaceId', v_space_id,
    'versionId', (v_ver_res->>'versionId'),
    'headVersionId', (v_ver_res->>'headVersionId'),
    'branchId', (v_ver_res->>'branchId'),
    'conflict', COALESCE((v_ver_res->>'conflict')::boolean, FALSE),
    'sizeBytes', p_size,
    'contentType', v_eff_ctype
  );
END;
$$ LANGUAGE plpgsql;

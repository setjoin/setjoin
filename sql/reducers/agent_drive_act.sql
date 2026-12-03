-- Agent Drive *:act precheck helpers (Issue #725, ARCH-039, DES-009).
-- Strictly restricted to regular unbound spaces where:
--   classification = 'regular' AND chat_channel_id IS NULL AND meeting_id IS NULL
-- Hard-excludes secure, gxp, chat-bound, and meeting-bound spaces.

CREATE OR REPLACE FUNCTION agent_drive_share_precheck(
  p_user_id         BIGINT,
  p_space_id        BIGINT,
  p_folder_node_id  BIGINT DEFAULT NULL,
  p_grantee_email   TEXT DEFAULT NULL,
  p_grantee_user_id BIGINT DEFAULT NULL,
  p_role            TEXT DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_space        RECORD;
  v_has_access   BOOLEAN := FALSE;
  v_role         TEXT := lower(btrim(COALESCE(p_role, '')));
  v_folder_name  TEXT;
  v_folder_space BIGINT;
  v_folder_kind  TEXT;
  v_resolved_uid BIGINT;
  v_grantee      RECORD;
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

  IF p_space_id IS NULL OR p_space_id <= 0 THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'spaceId must be positive');
  END IF;

  SELECT s.id, s.name, s.classification, s.chat_channel_id, s.meeting_id,
         (
           public.drive_member_role(s.id, p_user_id) IS NOT NULL
           OR (s.acl_mode = 'acl' AND s.chat_channel_id IS NULL AND s.meeting_id IS NULL
               AND EXISTS (
                 SELECT 1
                   FROM public.drive_runtime_capability_sources_set(
                          p_user_id, s.id, NULL, 'read_metadata')
               ))
           OR (s.chat_channel_id IS NULL AND s.meeting_id IS NULL AND s.owner_user_id = p_user_id)
         ) AS has_access
    INTO v_space
    FROM public.drive_spaces s
   WHERE s.id = p_space_id;

  IF NOT FOUND OR NOT COALESCE(v_space.has_access, FALSE) THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF v_space.classification <> 'regular'
     OR v_space.chat_channel_id IS NOT NULL
     OR v_space.meeting_id IS NOT NULL THEN
    RETURN jsonb_build_object('status', 'excluded');
  END IF;

  IF p_folder_node_id IS NOT NULL THEN
    IF v_role NOT IN ('editor', 'viewer') THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'folder share role must be editor or viewer');
    END IF;
    SELECT space_id, kind, name
      INTO v_folder_space, v_folder_kind, v_folder_name
      FROM public.drive_nodes
     WHERE id = p_folder_node_id
       AND deleted_at IS NULL
       AND purged_at IS NULL;
    IF NOT FOUND OR v_folder_space <> p_space_id OR v_folder_kind <> 'folder' THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;
    IF NOT public.drive_subtree_admin(p_user_id, p_folder_node_id) THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'folder_admin_required');
    END IF;
  ELSE
    IF v_role NOT IN ('manager', 'editor', 'viewer') THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'role must be manager, editor, or viewer');
    END IF;
    IF NOT public.drive_runtime_has_space_root_capability(p_user_id, p_space_id, 'manage_acl') THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'manage_acl_required');
    END IF;
  END IF;

  IF p_grantee_user_id IS NOT NULL THEN
    SELECT id, email, display_name, enabled
      INTO v_grantee
      FROM public.users
     WHERE id = p_grantee_user_id;
  ELSIF NULLIF(btrim(COALESCE(p_grantee_email, '')), '') IS NOT NULL THEN
    SELECT r.user_id INTO v_resolved_uid
      FROM public.resolve_identity(btrim(p_grantee_email)) r
     LIMIT 1;
    IF v_resolved_uid IS NOT NULL THEN
      SELECT id, email, display_name, enabled
        INTO v_grantee
        FROM public.users
       WHERE id = v_resolved_uid;
    END IF;
  ELSE
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'granteeEmail or granteeUserId is required');
  END IF;

  IF v_grantee.id IS NULL OR v_grantee.enabled IS DISTINCT FROM TRUE THEN
    RETURN jsonb_build_object('status', 'not_found', 'reason', 'grantee_not_found');
  END IF;

  IF public.is_guest_account(v_grantee.id) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'guest_grantee_forbidden');
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'spaceId', v_space.id,
    'spaceName', v_space.name,
    'folderNodeId', CASE WHEN p_folder_node_id IS NULL THEN NULL ELSE p_folder_node_id::text END,
    'folderName', v_folder_name,
    'granteeUserId', v_grantee.id,
    'granteeEmail', v_grantee.email,
    'granteeName', COALESCE(v_grantee.display_name, ''),
    'role', v_role,
    'requiresOrgApproval', (public.drive_policy_resolve(v_space.id)->>'share' = 'approval')
  );
END;
$$;

SELECT public.apply_worker_ownership(
  'public.agent_drive_share_precheck(bigint,bigint,bigint,text,bigint,text)'::regprocedure
);

CREATE OR REPLACE FUNCTION agent_drive_delete_precheck(
  p_user_id   BIGINT,
  p_node_id   BIGINT,
  p_permanent BOOLEAN DEFAULT FALSE
) RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_node RECORD;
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

  IF p_node_id IS NULL OR p_node_id <= 0 THEN
    RETURN jsonb_build_object('status', 'invalid', 'detail', 'nodeId must be positive');
  END IF;

  SELECT n.id, n.space_id, n.kind, n.name, n.deleted_at, n.purged_at,
         s.name AS space_name, s.classification, s.chat_channel_id, s.meeting_id
    INTO v_node
    FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id = n.space_id
   WHERE n.id = p_node_id;

  IF NOT FOUND OR v_node.purged_at IS NOT NULL THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF NOT public.drive_runtime_has_node_capability(p_user_id, p_node_id, 'read_metadata') THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF v_node.classification <> 'regular'
     OR v_node.chat_channel_id IS NOT NULL
     OR v_node.meeting_id IS NOT NULL THEN
    RETURN jsonb_build_object('status', 'excluded');
  END IF;

  IF NOT public.drive_runtime_has_node_capability(p_user_id, p_node_id, 'delete') THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'delete_denied');
  END IF;

  IF COALESCE(p_permanent, FALSE) THEN
    IF v_node.deleted_at IS NULL THEN
      RETURN jsonb_build_object('status', 'invalid', 'detail', 'node must be trashed before permanent destroy');
    END IF;
    IF NOT public.drive_runtime_has_node_capability(p_user_id, p_node_id, 'manage_acl') THEN
      RETURN jsonb_build_object('status', 'forbidden', 'reason', 'manage_acl_required');
    END IF;
  ELSE
    IF v_node.deleted_at IS NOT NULL THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;
  END IF;

  IF EXISTS (SELECT 1 FROM public.chat_message_attachments WHERE file_node_id = p_node_id)
     OR EXISTS (SELECT 1 FROM public.meeting_recordings WHERE file_node_id = p_node_id) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'reason', 'immutable_attachment_record');
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'nodeId', v_node.id::text,
    'spaceId', v_node.space_id,
    'spaceName', v_node.space_name,
    'name', v_node.name,
    'kind', v_node.kind,
    'permanent', COALESCE(p_permanent, FALSE)
  );
END;
$$;

SELECT public.apply_worker_ownership(
  'public.agent_drive_delete_precheck(bigint,bigint,boolean)'::regprocedure
);

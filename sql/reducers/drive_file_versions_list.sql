CREATE OR REPLACE FUNCTION public.drive_file_versions_list(
  p_user_id bigint, p_file_node_id bigint
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_space_id bigint;
  v_can_protect boolean;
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

  v_can_protect := public.drive_version_can_protect(p_user_id, v_space_id, p_file_node_id);
  RETURN (
    SELECT COALESCE(jsonb_agg(jsonb_build_object(
      'id', v.id, 'parentVersionId', v.parent_version_id, 'conflictOf', v.conflict_of,
      'sha256', v.content_sha256, 'size', v.size_bytes, 'contentType', v.content_type,
      'author', v.author_user_id,
      'authorName', public.drive_node_actor_label(p_user_id, p_file_node_id, v.author_user_id),
      'deviceLabel', v.device_label, 'note', v.note, 'previewStatus', v.preview_status,
      'createdAt', to_char(v.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'branchId', v.branch_id,
      'deleteProtected', v.delete_protected, 'deleteProtectedBy', v.delete_protected_by,
      'deleteProtectedAt', to_char(v.delete_protected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'legalHoldActive', protection.legal_hold_active, 'wormActive', protection.worm_active,
      'effectiveDeleteProtected', protection.effective,
      'canSetDeleteProtection', v_can_protect,
      'labels', ARRAY(SELECT l.label FROM public.drive_version_labels l
                       WHERE l.version_id = v.id ORDER BY l.label)
    ) ORDER BY v.id DESC), '[]'::jsonb)
      FROM public.drive_file_versions v
      CROSS JOIN LATERAL public.drive_version_protection_state(
        v.space_id, v.created_at, v.delete_protected, v.file_node_id) protection
     WHERE v.file_node_id = p_file_node_id AND v.space_id = v_space_id
       AND public.drive_runtime_has_node_capability(p_user_id, p_file_node_id, 'read_metadata')
  );
END;
$$;

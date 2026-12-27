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
SELECT apply_worker_ownership('public.drive_node_actor_label(bigint,bigint,bigint)'::regprocedure);

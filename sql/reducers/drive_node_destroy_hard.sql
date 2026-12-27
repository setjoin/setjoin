-- Tier-2 maintenance, leaf first. false means the node is still present,
-- even if this pass reclaimed some of its versions.
CREATE OR REPLACE FUNCTION public.drive_node_destroy_hard(p_node_id bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_space_id bigint;
  v_kind text;
  v_channel bigint;
  v_locked_channel bigint;
  v_bytes bigint;
  v_ids bigint[];
  v_partial boolean;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Drive destruction requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'Drive maintenance role required' USING ERRCODE = '42501';
  END IF;
  SELECT n.space_id, s.chat_channel_id INTO v_space_id, v_channel
    FROM public.drive_nodes n JOIN public.drive_spaces s ON s.id = n.space_id
   WHERE n.id = p_node_id AND n.purged_at IS NOT NULL AND public.rls_caller_is_privileged();
  IF NOT FOUND THEN RETURN false; END IF;
  IF public.drive_version_lock_holds(v_space_id,p_node_id) IS DISTINCT FROM v_channel THEN
    RAISE EXCEPTION 'Chat binding changed before destruction' USING ERRCODE='40001';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);
  SELECT n.kind, s.chat_channel_id INTO v_kind, v_locked_channel
    FROM public.drive_nodes n JOIN public.drive_spaces s ON s.id = n.space_id
   WHERE n.id = p_node_id AND n.space_id = v_space_id AND n.purged_at IS NOT NULL
   FOR NO KEY UPDATE OF n, s;
  IF NOT FOUND THEN RETURN false; END IF;
  IF v_locked_channel IS DISTINCT FROM v_channel THEN
    RAISE EXCEPTION 'Chat binding changed during destruction' USING ERRCODE='40001';
  END IF;
  IF EXISTS (SELECT 1 FROM public.drive_nodes
                           WHERE space_id = v_space_id AND parent_id = p_node_id) THEN
    RETURN false;
  END IF;

  IF v_kind = 'file' THEN
    IF EXISTS (SELECT 1 FROM public.meeting_recordings
                WHERE file_node_id = p_node_id AND public.rls_caller_is_privileged()) THEN
      RETURN false;
    END IF;
    PERFORM 1 FROM public.drive_files WHERE space_id = v_space_id AND node_id = p_node_id FOR UPDATE;
    PERFORM 1 FROM public.drive_file_versions
     WHERE space_id = v_space_id AND file_node_id = p_node_id ORDER BY id FOR UPDATE;
    PERFORM public.drive_version_lock_holds(v_space_id,p_node_id,true);

    SELECT COALESCE(array_agg(id) FILTER (WHERE NOT keep), '{}'::bigint[]),
           COALESCE(bool_or(keep), false)
      INTO v_ids, v_partial
      FROM (
        SELECT v.id, state.effective OR p.version_id IS NOT NULL AS keep
          FROM public.drive_file_versions v
          LEFT JOIN public.drive_version_cleanup_pinned(v_space_id, p_node_id) p ON p.version_id = v.id
          CROSS JOIN LATERAL public.drive_version_protection_state(
            v.space_id, v.created_at, v.delete_protected, v.file_node_id) state
         WHERE v.space_id = v_space_id AND v.file_node_id = p_node_id
      ) candidates;

    IF v_partial THEN
      -- Prefer the newest protected version. A file kept solely by an
      -- external FK still needs a navigable head and matching metadata.
      UPDATE public.drive_files f
         SET head_version_id = survivor.id, size_bytes = survivor.size_bytes,
             content_type = survivor.content_type
        FROM (
          SELECT v.id, v.size_bytes, v.content_type
            FROM public.drive_file_versions v
            CROSS JOIN LATERAL public.drive_version_protection_state(
              v.space_id, v.created_at, v.delete_protected, v.file_node_id) state
           WHERE v.space_id = v_space_id AND v.file_node_id = p_node_id
             AND NOT (v.id = ANY(v_ids))
           ORDER BY state.effective DESC, v.id DESC LIMIT 1
        ) survivor
       WHERE f.space_id = v_space_id AND f.node_id = p_node_id
         AND (f.head_version_id IS NULL OR f.head_version_id = ANY(v_ids));
      IF cardinality(v_ids) = 0 THEN RETURN false; END IF;
    ELSE
      UPDATE public.drive_files SET head_version_id = NULL
       WHERE space_id = v_space_id AND node_id = p_node_id;
    END IF;

    DELETE FROM public.chat_message_attachments
     WHERE file_node_id = p_node_id AND public.rls_caller_is_privileged()
       AND (NOT v_partial OR version_id = ANY(v_ids));
    DELETE FROM public.drive_file_locks
     WHERE space_id = v_space_id AND node_id = p_node_id AND (NOT v_partial OR version_id = ANY(v_ids));
    UPDATE public.drive_file_versions SET branch_id = NULL
     WHERE space_id = v_space_id AND file_node_id = p_node_id AND id = ANY(v_ids)
       AND branch_id IS NOT NULL;

    IF v_partial THEN
      -- Both branch endpoints are NOT NULL. Retain the branch if a surviving
      -- endpoint, interior version or checkout still needs it.
      WITH survivors AS (
        SELECT b.id, min(v.id) AS first_id, max(v.id) AS last_id
          FROM public.drive_file_branches b
          JOIN public.drive_file_versions v ON v.space_id = b.space_id AND v.file_node_id = b.file_node_id
           AND (v.branch_id = b.id OR v.id IN (b.head_version_id, b.forked_from_version_id)
             OR EXISTS (SELECT 1 FROM public.drive_file_locks l
                         WHERE l.space_id = b.space_id AND l.branch_id = b.id AND l.version_id = v.id))
         WHERE b.space_id = v_space_id AND b.file_node_id = p_node_id
           AND (b.head_version_id = ANY(v_ids) OR b.forked_from_version_id = ANY(v_ids))
           AND NOT (v.id = ANY(v_ids))
         GROUP BY b.id
      )
      UPDATE public.drive_file_branches b
         SET head_version_id = CASE WHEN b.head_version_id = ANY(v_ids) THEN s.last_id ELSE b.head_version_id END,
             forked_from_version_id = CASE WHEN b.forked_from_version_id = ANY(v_ids)
                                           THEN s.first_id ELSE b.forked_from_version_id END
        FROM survivors s
       WHERE b.space_id = v_space_id AND b.file_node_id = p_node_id AND b.id = s.id;
    END IF;
    DELETE FROM public.drive_file_branches
     WHERE space_id = v_space_id AND file_node_id = p_node_id
       AND (NOT v_partial OR head_version_id = ANY(v_ids) OR forked_from_version_id = ANY(v_ids));
    UPDATE public.drive_file_versions SET merged_from_version_id = NULL
     WHERE space_id = v_space_id AND merged_from_version_id = ANY(v_ids)
       AND NOT (id = ANY(v_ids));

    DELETE FROM public.drive_export_grants WHERE space_id = v_space_id AND version_id = ANY(v_ids);
    -- The cascade releases only the deleted versions' chunk references.
    WITH removed AS (
      DELETE FROM public.drive_file_versions v
       WHERE v.space_id = v_space_id AND v.file_node_id = p_node_id AND v.id = ANY(v_ids)
         AND NOT (SELECT effective FROM public.drive_version_protection_state(
           v.space_id, v.created_at, v.delete_protected, v.file_node_id))
       RETURNING v.size_bytes
    )
    SELECT COALESCE(sum(size_bytes), 0) INTO v_bytes FROM removed;
    PERFORM public.drive_space_quota_charge(v_space_id, -v_bytes);
    IF v_partial OR EXISTS (SELECT 1 FROM public.drive_file_versions
                             WHERE space_id = v_space_id AND file_node_id = p_node_id) THEN
      RETURN false;
    END IF;
  END IF;

  DELETE FROM public.drive_nodes
   WHERE id = p_node_id AND space_id = v_space_id AND purged_at IS NOT NULL;
  RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION public.drive_node_destroy_hard(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_node_destroy_hard(bigint) TO setjoin_worker;

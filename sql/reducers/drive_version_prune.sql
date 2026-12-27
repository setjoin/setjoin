-- Worker-only. Rank the entire file before excluding protected versions,
-- so retaining an old version does not consume a newer version's keep slot.
CREATE OR REPLACE FUNCTION public.drive_version_prune(p_space_id bigint, p_keep int)
RETURNS int LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_candidates bigint[];
  v_bytes bigint;
  v_n int;
  v_channel bigint;
  v_locked_channel bigint;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Drive pruning requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'Drive maintenance role required' USING ERRCODE = '42501';
  END IF;
  SELECT s.chat_channel_id INTO v_channel FROM public.drive_spaces s
   WHERE s.id = p_space_id AND public.rls_caller_is_privileged();
  IF NOT FOUND THEN RETURN 0; END IF;
  IF public.drive_version_lock_holds(p_space_id) IS DISTINCT FROM v_channel THEN
    RAISE EXCEPTION 'Chat binding changed before prune' USING ERRCODE='40001';
  END IF;
  PERFORM public.drive_tree_lock(p_space_id);
  SELECT s.chat_channel_id INTO v_locked_channel FROM public.drive_spaces s
   WHERE s.id = p_space_id FOR NO KEY UPDATE;
  IF NOT FOUND OR v_locked_channel IS DISTINCT FROM v_channel THEN
    RAISE EXCEPTION 'Chat binding changed during prune' USING ERRCODE='40001';
  END IF;

  PERFORM public.drive_version_lock_holds(p_space_id,NULL,true);
  WITH ranked AS (
    SELECT v.id, row_number() OVER (PARTITION BY v.file_node_id ORDER BY v.id DESC) AS rn
      FROM public.drive_file_versions v WHERE v.space_id = p_space_id
  ), candidates AS (
    SELECT v.id FROM public.drive_file_versions v JOIN ranked r ON r.id = v.id
     WHERE v.space_id = p_space_id AND r.rn > p_keep
       AND v.branch_id IS NULL
       AND NOT (SELECT effective FROM public.drive_version_protection_state(
         v.space_id, v.created_at, v.delete_protected, v.file_node_id))
       AND NOT EXISTS (SELECT 1 FROM public.drive_version_cleanup_pinned(p_space_id, NULL) p
                        WHERE p.version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.drive_files f WHERE f.head_version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.drive_file_branches b
                        WHERE b.head_version_id = v.id OR b.forked_from_version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.drive_file_versions m WHERE m.merged_from_version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.drive_file_locks l WHERE l.version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.drive_export_grants g WHERE g.version_id = v.id)
       AND NOT EXISTS (SELECT 1 FROM public.chat_message_attachments a WHERE a.version_id = v.id)
     ORDER BY v.id FOR UPDATE OF v
  )
  SELECT array_agg(id) INTO v_candidates FROM candidates;

  WITH removed AS (
    DELETE FROM public.drive_file_versions v
     WHERE v.space_id = p_space_id AND v.id = ANY(v_candidates)
    RETURNING v.size_bytes
  )
  SELECT count(*), COALESCE(sum(size_bytes), 0) INTO v_n, v_bytes FROM removed;
  IF v_n > 0 THEN PERFORM public.drive_space_quota_charge(p_space_id, -v_bytes); END IF;
  RETURN v_n;
END;
$$;
REVOKE ALL ON FUNCTION public.drive_version_prune(bigint,integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_version_prune(bigint,integer) TO setjoin_worker;

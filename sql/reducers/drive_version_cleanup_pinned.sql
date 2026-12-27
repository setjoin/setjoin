-- Scan external FK references once per cleanup, never once per version.
-- ON DELETE SET NULL on ancestry would UPDATE a retained child's WORM core.
CREATE OR REPLACE FUNCTION public.drive_version_cleanup_pinned(p_space_id bigint, p_file_node_id bigint)
RETURNS TABLE(version_id bigint)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'Drive maintenance role required' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    WITH targets AS MATERIALIZED (
      SELECT v.id FROM public.drive_file_versions v
       WHERE v.space_id = p_space_id AND (p_file_node_id IS NULL OR v.file_node_id = p_file_node_id)
    ), pins AS (
      SELECT r.version_id AS id FROM public.meeting_recordings r JOIN targets t ON t.id = r.version_id
      UNION ALL
      SELECT m.drive_version_id FROM public.meeting_presentations m JOIN targets t ON t.id = m.drive_version_id
      UNION ALL
      SELECT h.drive_version_id FROM public.drive_meet_history_events h WHERE h.space_id = p_space_id
      UNION ALL
      SELECT e.base_version_id FROM public.office_editor_sessions e WHERE e.space_id = p_space_id
      UNION ALL
      SELECT unnest(ARRAY[r.expected_base_id, r.result_version_id])
        FROM public.office_save_receipts r WHERE r.space_id = p_space_id
      UNION ALL
      SELECT unnest(ARRAY[b.head_version_id, b.forked_from_version_id])
        FROM public.drive_file_branches b
        JOIN public.office_save_receipts r ON r.result_branch_id = b.id AND r.space_id = b.space_id
       WHERE b.space_id = p_space_id
      UNION ALL
      SELECT unnest(ARRAY[child.parent_version_id, child.conflict_of, child.merged_from_version_id])
        FROM public.drive_file_versions child
        JOIN public.drive_spaces s ON s.id = child.space_id AND s.classification = 'gxp'
        CROSS JOIN LATERAL public.drive_version_protection_state(
          child.space_id, child.created_at, child.delete_protected, child.file_node_id) state
       WHERE child.space_id = p_space_id AND state.worm_active
    )
    SELECT t.id FROM targets t WHERE EXISTS (SELECT 1 FROM pins p WHERE p.id = t.id);
END;
$$;
REVOKE ALL ON FUNCTION public.drive_version_cleanup_pinned(bigint,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_version_cleanup_pinned(bigint,bigint) TO setjoin_worker;

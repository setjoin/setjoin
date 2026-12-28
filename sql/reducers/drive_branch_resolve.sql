-- mailserver/sql/reducers/drive_branch_resolve.sql
--       drive_access_audit, drive_notify_change
-- The four resolve verbs (§5.1/§5.2, I-13). Every verb is a pointer move +
-- parentage record — bytes are NEVER synthesized; adopt/keep_both COPY an
-- already-proven manifest (branches reference already-proven manifests,
-- §5.1 — no anti-oracle re-check needed).
CREATE OR REPLACE FUNCTION drive_branch_resolve(
  p_user_id BIGINT, p_branch_id BIGINT, p_verb TEXT, p_new_name TEXT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_space_id BIGINT;
  v_branch drive_file_branches%ROWTYPE;
  v_main_head BIGINT;
  v_holder_id BIGINT;
  v_retention_days INT; v_new_created_at TIMESTAMPTZ;
  v_scope_key TEXT; v_shas TEXT[];
  v_node_parent BIGINT; v_node_name TEXT; v_node_space BIGINT;
  v_is_admin BOOLEAN; v_has_fa BOOLEAN;
  v_head drive_file_versions%ROWTYPE;
  v_new_id BIGINT; v_new_node_id BIGINT; v_kept_node_id BIGINT;
  v_ext TEXT; v_base_name TEXT; v_stem TEXT; v_candidate TEXT; v_n INT;
BEGIN
  IF p_verb NOT IN ('ff','adopt','keep_both','discard') THEN
    RAISE EXCEPTION 'unknown resolve verb' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"verb must be ff|adopt|keep_both|discard"}';
  END IF;

  SELECT b.space_id INTO v_space_id FROM public.drive_file_branches b
   WHERE b.id = p_branch_id AND public.drive_user_has_space_access(p_user_id,b.space_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space_id);
  SELECT * INTO v_branch FROM public.drive_file_branches
   WHERE id = p_branch_id AND space_id = v_space_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch not found"}';
  END IF;
  PERFORM public.drive_require_node_capability(
    p_user_id,v_branch.file_node_id,'modify_content');
  IF v_branch.status NOT IN ('open','review') THEN
    RAISE EXCEPTION 'branch is closed' USING ERRCODE='BZ150',
      HINT='{"type":"branchError","detail":"branch is no longer open"}';
  END IF;

  -- Authorization matrix (locked, §5.2/§5.5): manager or subtree folder-admin
  -- may always resolve; the branch creator may resolve their OWN branch only
  -- when no folder admin is set anywhere on the file's ancestor chain.
  v_is_admin := public.drive_runtime_has_node_capability(
                  p_user_id,v_branch.file_node_id,'manage_acl');
  v_has_fa   := EXISTS (
    SELECT 1
      FROM drive_node_closure c
      JOIN drive_folder_admins fa
        ON fa.space_id = c.space_id AND fa.node_id = c.ancestor_id
     WHERE c.space_id = v_branch.space_id
       AND c.descendant_id = v_branch.file_node_id)
    OR EXISTS (
      SELECT 1
        FROM public.drive_node_closure c
        JOIN public.drive_acl_grants g
          ON g.space_id=c.space_id AND g.node_id=c.ancestor_id
       WHERE c.space_id=v_branch.space_id
         AND c.descendant_id=v_branch.file_node_id
         AND g.state='active' AND 'manage_acl'=ANY(g.capabilities)
         AND (g.starts_at IS NULL OR g.starts_at<=now())
         AND (g.expires_at IS NULL OR g.expires_at>now()));
  IF NOT (v_is_admin OR (v_branch.created_by = p_user_id AND NOT v_has_fa)) THEN
    RAISE EXCEPTION 'insufficient role to resolve this branch' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"manager, subtree folder-admin, or the branch creator (when no folder admin is set) may resolve"}';
  END IF;

  SELECT f.head_version_id, CASE WHEN s.classification = 'gxp' THEN s.retention_days END
    INTO v_main_head, v_retention_days
    FROM public.drive_files f
    JOIN public.drive_nodes n ON n.id = f.node_id AND n.space_id = f.space_id
    JOIN public.drive_spaces s ON s.id = f.space_id
   WHERE f.node_id = v_branch.file_node_id AND f.space_id = v_space_id FOR UPDATE OF f;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'file not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"file not found"}';
  END IF;

  -- Checkout acquisition and escalation lock the file above. Read separately
  -- under the SELECT policy because the UPDATE policy hides other holders.
  IF p_verb IN ('ff','adopt') THEN
    SELECT l.user_id INTO v_holder_id FROM public.drive_file_locks l
     WHERE l.space_id = v_space_id AND l.node_id = v_branch.file_node_id
       AND l.branch_id IS NULL AND l.mode = 'hard'
       AND l.user_id <> p_user_id AND l.expires_at > now();
    IF FOUND THEN
      RAISE EXCEPTION 'file checked out by another user' USING ERRCODE='BZ149',
        HINT=json_build_object('type','locked','detail','file is checked out',
                               'holderId', v_holder_id)::text;
    END IF;
  END IF;

  SELECT * INTO v_head FROM public.drive_file_versions
   WHERE id = v_branch.head_version_id AND space_id = v_space_id
     AND file_node_id = v_branch.file_node_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'branch head not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"branch head not found"}';
  END IF;

  CASE p_verb
  WHEN 'ff' THEN
    IF v_main_head IS DISTINCT FROM v_branch.forked_from_version_id THEN
      RAISE EXCEPTION 'main moved since fork' USING ERRCODE='BZ150',
        HINT='{"type":"branchError","detail":"fast-forward not possible: main has moved"}';
    END IF;
    UPDATE drive_files SET head_version_id = v_branch.head_version_id,
           size_bytes = v_head.size_bytes, content_type = v_head.content_type
     WHERE node_id = v_branch.file_node_id AND space_id = v_space_id;

  WHEN 'adopt' THEN
    IF NOT drive_space_quota_charge(v_branch.space_id, v_head.size_bytes) THEN
      RAISE EXCEPTION 'space quota exceeded' USING ERRCODE='BZ148',
        HINT='{"type":"overQuota","detail":"space quota exceeded"}';
    END IF;
    INSERT INTO drive_file_versions (file_node_id, space_id, parent_version_id,
        merged_from_version_id, branch_id, content_sha256, size_bytes, chunk_size,
        content_type, author_user_id, device_label, note)
    VALUES (v_branch.file_node_id, v_branch.space_id, v_main_head, v_branch.head_version_id,
        NULL, v_head.content_sha256, v_head.size_bytes, v_head.chunk_size,
        v_head.content_type, p_user_id, 'resolve', 'merge: ' || v_branch.name)
    RETURNING id, created_at INTO v_new_id, v_new_created_at;
    -- Refcount triggers lock each object. Preserve ordinals but acquire
    -- those locks in the same key order as policy upgrades across spaces.
    INSERT INTO drive_version_chunks (version_id, stream, ordinal, scope_key, chunk_sha256)
    SELECT v_new_id, stream, ordinal, scope_key, chunk_sha256
      FROM drive_version_chunks WHERE version_id = v_head.id
     ORDER BY scope_key,chunk_sha256,stream,ordinal;
    UPDATE drive_files SET head_version_id = v_new_id, size_bytes = v_head.size_bytes,
           content_type = v_head.content_type
     WHERE node_id = v_branch.file_node_id AND space_id = v_space_id;

  WHEN 'keep_both' THEN
    -- The sibling inherits the original file's current parent. Re-read that
    -- placement under the same structural lock used by move/create so a
    -- concurrent reparent cannot leave the new node outside closure.
    SELECT n.space_id, n.parent_id, n.name
      INTO v_node_space, v_node_parent, v_node_name
      FROM drive_nodes n
     WHERE n.id = v_branch.file_node_id AND n.space_id = v_space_id
     FOR UPDATE;
    IF (v_node_parent IS NULL AND NOT public.drive_runtime_has_space_root_capability(
          p_user_id,v_node_space,'create_child'))
       OR (v_node_parent IS NOT NULL AND NOT public.drive_runtime_has_node_capability(
          p_user_id,v_node_parent,'create_child')) THEN
      RAISE EXCEPTION 'keep-both destination not found' USING ERRCODE='BZ139',
        HINT='{"type":"notFound","detail":"keep-both destination not found"}';
    END IF;
    IF NOT drive_space_quota_charge(v_branch.space_id, v_head.size_bytes) THEN
      RAISE EXCEPTION 'space quota exceeded' USING ERRCODE='BZ148',
        HINT='{"type":"overQuota","detail":"space quota exceeded"}';
    END IF;
    v_ext := CASE WHEN position('.' IN v_node_name) > 0
                  THEN '.' || reverse(split_part(reverse(v_node_name), '.', 1)) ELSE '' END;
    v_base_name := CASE WHEN v_ext <> '' THEN left(v_node_name, length(v_node_name) - length(v_ext))
                        ELSE v_node_name END;
    v_stem := COALESCE(NULLIF(btrim(p_new_name), ''), v_base_name || ' — ' || v_branch.name);
    v_n := 1; v_candidate := v_stem || v_ext;
    WHILE EXISTS (SELECT 1 FROM drive_nodes n2
                   WHERE n2.space_id = v_node_space
                     AND n2.parent_id IS NOT DISTINCT FROM v_node_parent
                     AND n2.deleted_at IS NULL
                     AND lower(n2.name) = lower(v_candidate)) LOOP
      v_n := v_n + 1;
      v_candidate := v_stem || ' -' || v_n || v_ext;   -- G4, case-insensitive (LR-7), never BZ147
    END LOOP;

    INSERT INTO drive_nodes (space_id, parent_id, kind, name, created_by)
    VALUES (v_node_space, v_node_parent, 'file', v_candidate, p_user_id)
    RETURNING id INTO v_new_node_id;
    PERFORM drive_closure_insert_node(v_node_space, v_new_node_id, v_node_parent);
    INSERT INTO drive_files (node_id, space_id, size_bytes, content_type)
    VALUES (v_new_node_id, v_node_space, v_head.size_bytes, v_head.content_type);
    INSERT INTO drive_file_versions (file_node_id, space_id, parent_version_id,
        merged_from_version_id, branch_id, content_sha256, size_bytes, chunk_size,
        content_type, author_user_id, device_label, note)
    VALUES (v_new_node_id, v_node_space, NULL, v_branch.head_version_id, NULL,
        v_head.content_sha256, v_head.size_bytes, v_head.chunk_size,
        v_head.content_type, p_user_id, 'resolve', 'kept both: ' || v_branch.name)
    RETURNING id, created_at INTO v_new_id, v_new_created_at;
    INSERT INTO drive_version_chunks (version_id, stream, ordinal, scope_key, chunk_sha256)
    SELECT v_new_id, stream, ordinal, scope_key, chunk_sha256
      FROM drive_version_chunks WHERE version_id = v_head.id
     ORDER BY scope_key,chunk_sha256,stream,ordinal;
    UPDATE drive_files SET head_version_id = v_new_id
     WHERE node_id = v_new_node_id AND space_id = v_space_id;
    v_kept_node_id := v_new_node_id;
    PERFORM drive_notify_change(v_branch.space_id, v_new_node_id, 'create');

  WHEN 'discard' THEN
    NULL;   -- status flip below is everything
  END CASE;

  -- Adopt and keep_both start a new WORM window. Use the copied content's
  -- actual scope since a space can be upgraded after the branch was saved.
  IF v_new_id IS NOT NULL AND v_retention_days IS NOT NULL THEN
    FOR v_scope_key, v_shas IN
      SELECT vc.scope_key, array_agg(DISTINCT vc.chunk_sha256)
        FROM public.drive_version_chunks vc
       WHERE vc.version_id = v_new_id AND vc.stream = 'content'
       GROUP BY vc.scope_key
    LOOP
      IF v_scope_key NOT IN ('g', 's' || v_space_id) THEN
        RAISE EXCEPTION 'invalid branch chunk scope' USING ERRCODE='BZ150',
          HINT='{"type":"branchError","detail":"content chunk belongs to another space"}';
      END IF;
      PERFORM public.drive_chunks_extend_retention(
        v_scope_key, v_shas, v_new_created_at + make_interval(days => v_retention_days));
    END LOOP;
    IF NOT FOUND AND v_head.size_bytes > 0 THEN
      RAISE EXCEPTION 'missing branch content' USING ERRCODE='BZ150',
        HINT='{"type":"branchError","detail":"missing content manifest"}';
    END IF;
  END IF;

  UPDATE drive_file_branches SET status = CASE WHEN p_verb = 'discard' THEN 'discarded' ELSE 'merged' END,
         resolved_by = p_user_id, resolved_at = now() WHERE id = p_branch_id AND space_id = v_space_id;
  PERFORM drive_notify_change(v_branch.space_id, v_branch.file_node_id, 'update');
  IF p_verb = 'keep_both' THEN
    PERFORM drive_access_audit(p_user_id, v_branch.space_id, 'node.create', 'node', v_new_node_id,
      NULL, jsonb_build_object('name', v_candidate, 'kind', 'file', 'parentId', v_node_parent),
      NULL, 'keep-both');
  END IF;
  PERFORM drive_access_audit(p_user_id, v_branch.space_id,
          CASE WHEN p_verb = 'discard' THEN 'branch.discard' ELSE 'branch.merge' END,
          'branch', p_branch_id, NULL, jsonb_build_object('verb', p_verb, 'name', v_branch.name), NULL, NULL);

  RETURN jsonb_build_object('verb', p_verb,
    'headVersionId', (SELECT head_version_id FROM drive_files
                       WHERE node_id = v_branch.file_node_id AND space_id = v_space_id),
    'newNodeId', v_kept_node_id);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

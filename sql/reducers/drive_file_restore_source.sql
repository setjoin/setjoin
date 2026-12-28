-- Resolve only a readable version of this writable file. Reserve the tree
-- before taking the ACL-generation lock and selecting any storage key.
CREATE OR REPLACE FUNCTION public.drive_file_restore_source(
  p_user_id bigint, p_file_node_id bigint, p_source_version_id bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_space bigint;
  v_source record;
  v_manifest jsonb;
  v_count bigint;
  v_valid boolean;
BEGIN
  IF p_user_id IS NULL OR (NOT public.rls_caller_is_privileged()
     AND p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'source version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"source version not found"}';
  END IF;
  SELECT v.space_id INTO v_space FROM public.drive_file_versions v
   WHERE v.id = p_source_version_id AND v.file_node_id = p_file_node_id
     AND public.drive_runtime_has_node_capability(p_user_id,v.file_node_id,'download');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'source version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"source version not found"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  PERFORM public.drive_require_node_mutation_capability(
    p_user_id,p_file_node_id,'modify_content');
  SELECT v.content_sha256, v.size_bytes, v.content_type, n.deleted_at,
         s.classification, s.acl_mode, g.epoch,
         CASE WHEN s.classification='regular' THEN 'g' ELSE 's'||s.id END AS scope_key
    INTO v_source
    FROM public.drive_file_versions v
    JOIN public.drive_nodes n ON n.id=v.file_node_id AND n.space_id=v.space_id
    JOIN public.drive_spaces s ON s.id=n.space_id
    JOIN public.drive_acl_generations g ON g.space_id=s.id
   WHERE v.id=p_source_version_id AND v.file_node_id=p_file_node_id
     AND v.space_id=v_space AND n.kind='file' AND n.purged_at IS NULL
     AND public.drive_runtime_has_node_capability(p_user_id,n.id,'download')
     AND public.drive_runtime_has_node_capability(p_user_id,n.id,'modify_content');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'source version not found' USING ERRCODE='BZ139',
      HINT='{"type":"notFound","detail":"source version not found"}';
  END IF;

  -- A hidden/missing chunk, sparse ordinal, out-of-space key or mismatched
  -- length must never turn into a shorter manifest or a lookup by hash alone.
  v_count := CASE WHEN v_source.size_bytes=0 THEN 0
                  ELSE 1+(v_source.size_bytes-1)/4194304 END;
  SELECT coalesce(jsonb_agg(jsonb_build_object(
           'scope',vc.scope_key,'sha256',vc.chunk_sha256,'size',c.size_bytes)
           ORDER BY vc.ordinal),'[]'::jsonb),
         count(*)=v_count AND coalesce(bool_and(
           vc.ordinal >= 0 AND vc.ordinal < v_count
           AND vc.scope_key IN ('g',v_source.scope_key)
           AND c.storage_ref IS NOT DISTINCT FROM 'drive/'||vc.scope_key||'/'||vc.chunk_sha256
           AND c.size_bytes IS NOT DISTINCT FROM
             CASE WHEN vc.ordinal::bigint+1 < v_count THEN 4194304
                  ELSE v_source.size_bytes - vc.ordinal::bigint*4194304 END
         ),true)
    INTO v_manifest,v_valid
    FROM public.drive_version_chunks vc
    LEFT JOIN public.drive_chunks c
      ON c.scope_key=vc.scope_key AND c.sha256=vc.chunk_sha256
   WHERE vc.version_id=p_source_version_id AND vc.stream='content'
     AND public.drive_runtime_has_node_capability(p_user_id,p_file_node_id,'download');
  IF v_valid IS NOT TRUE THEN
    RAISE EXCEPTION 'invalid source manifest' USING ERRCODE='BZ141',
      HINT='{"type":"invalidArguments","detail":"invalid source manifest"}';
  END IF;
  RETURN jsonb_build_object(
    'spaceId',v_space,'nodeId',p_file_node_id,'sourceVersionId',p_source_version_id,
    'classification',v_source.classification,'aclMode',v_source.acl_mode,
    'epoch',v_source.epoch,'scope',v_source.scope_key,
    'trashed',v_source.deleted_at IS NOT NULL,'sha256',v_source.content_sha256,
    'size',v_source.size_bytes,'contentType',v_source.content_type,'manifest',v_manifest);
END;
$$;

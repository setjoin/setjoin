-- A save in another regular space can consume the shared upload claim.
-- The file-specific authorization still proves possession, but does not
-- grant SELECT on drive_chunks. Return only this length comparison.
CREATE OR REPLACE FUNCTION public.drive_bound_chunk_size_matches(
  p_user_id bigint, p_space_id bigint, p_file_node_id bigint, p_acl_epoch bigint,
  p_scope_key text, p_sha256 text, p_size_bytes bigint
) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1
      FROM public.drive_upload_authorizations ua
      JOIN public.drive_spaces s ON s.id = ua.space_id
      JOIN public.drive_acl_generations g ON g.space_id = s.id AND g.epoch = ua.acl_epoch
      JOIN public.drive_nodes n ON n.space_id = s.id AND n.id = ua.target_node_id
      JOIN public.drive_chunks ch ON ch.scope_key = ua.scope_key AND ch.sha256 = ua.sha256
     WHERE p_user_id::text = current_setting('app.current_user_id', true)
       AND ua.user_id = p_user_id AND ua.space_id = p_space_id
       AND ua.target_node_id = p_file_node_id AND ua.acl_epoch = p_acl_epoch
       AND ua.expires_at > now() AND s.acl_mode = 'acl'
       AND ua.scope_key = p_scope_key AND ua.sha256 = p_sha256
       AND ua.scope_key = CASE WHEN s.classification = 'regular' THEN 'g' ELSE 's' || s.id END
       AND n.kind = 'file' AND n.deleted_at IS NULL AND n.purged_at IS NULL
       AND NOT public.is_guest_account(p_user_id)
       AND public.drive_runtime_has_node_capability(p_user_id, n.id, 'modify_content')
       AND ch.size_bytes = p_size_bytes
  )
$$;
SELECT public.apply_worker_ownership(
  'public.drive_bound_chunk_size_matches(bigint,bigint,bigint,bigint,text,text,bigint)'::regprocedure);

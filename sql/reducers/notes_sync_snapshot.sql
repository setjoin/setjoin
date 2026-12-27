-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_sync_snapshot(
  p_user_id bigint
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN jsonb_build_object(
    'highWater', coalesce((SELECT max(id) FROM public.scope_revocations), 0),
    'floor', coalesce((SELECT pruned_before_revocation_id FROM public.sync_tombstone_floor WHERE id = 1), 0),
    'eligible', public.notes_account_active_internal(p_user_id) IS NOT DISTINCT FROM 'active',
    'memberships', coalesce((
      SELECT jsonb_agg(jsonb_build_object('scopeId', m.scope_id, 'aclVersion', m.acl_version,
        'role', m.role, 'canDownloadAttachments', m.can_download_attachments) ORDER BY m.scope_id)
        FROM public.notes_notebook_members m JOIN public.notes_notebooks n ON n.id = m.notebook_id
       WHERE m.member_user_id = p_user_id AND n.is_shared
         AND public.notes_account_active_internal(p_user_id) = 'active'
         AND public.notes_account_active_internal(n.owner_user_id) = 'active'
    ), '[]'::jsonb));
END;
$$;

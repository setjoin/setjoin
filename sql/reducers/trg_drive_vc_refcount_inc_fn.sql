-- Keep the existing worker-owned refcount trigger and its ACL. After the
-- chunk row lock, a new GXP global reference may require compliance even
-- when an earlier governance application covered a later date.
CREATE OR REPLACE FUNCTION public.trg_drive_vc_refcount_inc_fn() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_mode text;
  v_until timestamptz;
BEGIN
  IF TG_RELID <> 'public.drive_version_chunks'::regclass OR TG_OP <> 'INSERT' OR TG_WHEN <> 'AFTER' THEN
    RAISE EXCEPTION 'unexpected manifest trigger binding' USING ERRCODE='42501';
  END IF;
  -- Consume only the authenticated author's live proof for this content
  -- key, before locking its chunk. Branch merges copy existing content.
  -- A readable reference or a repeated digest may have no proof to spend.
  IF NEW.stream='content' AND NULLIF(current_setting('app.current_user_id',true),'') IS NOT NULL THEN
    DELETE FROM public.drive_upload_authorizations ua
     USING public.drive_file_versions v
      JOIN public.drive_nodes n ON n.id=v.file_node_id AND n.space_id=v.space_id
      JOIN public.drive_spaces s ON s.id=v.space_id
      JOIN public.drive_acl_generations g ON g.space_id=s.id
     WHERE v.id=NEW.version_id AND v.merged_from_version_id IS NULL
       AND NEW.ordinal::bigint*v.chunk_size<v.size_bytes
       AND v.author_user_id::text=current_setting('app.current_user_id',true)
       AND ua.user_id=v.author_user_id AND ua.space_id=v.space_id AND ua.target_node_id=v.file_node_id
       AND ua.scope_key=NEW.scope_key AND ua.sha256=NEW.chunk_sha256
       AND ua.scope_key=CASE WHEN s.classification='regular' THEN 'g' ELSE 's'||s.id END
       AND s.acl_mode='acl' AND ua.acl_epoch=g.epoch AND ua.expires_at>now()
       AND n.kind='file' AND n.deleted_at IS NULL AND n.purged_at IS NULL
       AND NOT public.is_guest_account(ua.user_id)
       AND public.drive_runtime_has_node_capability(ua.user_id,n.id,'modify_content');
  END IF;
  UPDATE public.drive_chunks SET ref_count=ref_count+1
   WHERE scope_key=NEW.scope_key AND sha256=NEW.chunk_sha256;
  IF NEW.scope_key='g' AND NEW.stream='content' THEN
    SELECT s.worm_mode INTO v_mode
      FROM public.drive_file_versions v
      JOIN public.drive_spaces s ON s.id=v.space_id
     WHERE v.id=NEW.version_id AND s.classification='gxp';
    IF FOUND THEN
      SELECT p.deadline INTO v_until FROM public.drive_worm_policy(
        NEW.scope_key,NEW.chunk_sha256) p;
      IF v_until IS NULL THEN
        RAISE EXCEPTION 'missing global retention policy' USING ERRCODE='BZ145',
          HINT='{"type":"immutable","detail":"retention policy unavailable"}';
      END IF;
      UPDATE public.drive_chunks c
         SET retain_until=v_until,
             worm_applied_until=CASE WHEN v_mode='compliance' THEN NULL ELSE c.worm_applied_until END
       WHERE c.scope_key=NEW.scope_key AND c.sha256=NEW.chunk_sha256
         AND v_until>now();
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

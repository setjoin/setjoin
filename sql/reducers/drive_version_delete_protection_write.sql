-- The app has ordinary editor rights on versions, but no direct tag writes.
-- This narrow worker-owned operation is independently authorized even when
-- invoked directly. It also permits managers to release tags after purge.
CREATE OR REPLACE FUNCTION public.drive_version_delete_protection_write(
  p_user_id bigint, p_version_id bigint, p_protected boolean
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public
SET app.drive_protection_write = 'on' AS $$
DECLARE
  v_space bigint;
  v_file bigint;
  v_bound boolean;
  v_before boolean;
  v_created_at timestamptz;
  v_state record;
  v_result jsonb;
BEGIN
  IF p_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
     p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE = '42501';
  END IF;
  IF public.is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;
  IF p_protected IS NULL THEN
    RAISE EXCEPTION 'deleteProtected is required' USING ERRCODE = 'BZ141',
      HINT='{"type":"invalidArguments","detail":"deleteProtected is required"}';
  END IF;

  -- An organization-wide view permission is not membership, even when
  -- the caller can enumerate spaces. Do not reveal bound version IDs.
  SELECT v.space_id, v.file_node_id INTO v_space, v_file
    FROM public.drive_file_versions v
    JOIN public.drive_spaces s ON s.id = v.space_id
    JOIN public.users u ON u.id = p_user_id AND u.enabled
   WHERE v.id = p_version_id
     AND (public.drive_member_role(s.id,p_user_id) IS NOT NULL OR
          (s.chat_channel_id IS NULL AND s.meeting_id IS NULL AND s.owner_user_id = p_user_id));
  IF NOT FOUND THEN
    -- Never disclose existence across the app's visibility boundary.
    IF p_version_id IS NULL OR p_version_id <= 0 OR (public.rls_caller_is_privileged()
       AND NOT EXISTS (SELECT 1 FROM public.drive_file_versions v
                        WHERE v.id = p_version_id AND public.rls_caller_is_privileged())) THEN
      RAISE EXCEPTION 'version not found' USING ERRCODE='BZ139',
        HINT='{"type":"notFound","detail":"version not found"}';
    END IF;
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT s.chat_channel_id IS NOT NULL OR s.meeting_id IS NOT NULL INTO v_bound
    FROM public.drive_spaces s JOIN public.users u ON u.id = p_user_id AND u.enabled
   WHERE s.id = v_space AND (public.drive_member_role(s.id,p_user_id) IS NOT NULL OR
         (s.chat_channel_id IS NULL AND s.meeting_id IS NULL AND s.owner_user_id = p_user_id))
   FOR NO KEY UPDATE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;
  IF v_bound THEN
    RAISE EXCEPTION 'immutable record via Drive' USING ERRCODE='BZ175',
      HINT='{"type":"forbidden","detail":"Chat and Meet spaces manage their own records"}';
  END IF;
  IF NOT public.drive_version_can_protect(p_user_id, v_space, v_file) THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;

  SELECT v.delete_protected INTO v_before FROM public.drive_file_versions v
   WHERE v.id = p_version_id AND v.space_id = v_space AND v.file_node_id = v_file
     AND public.drive_version_can_protect(p_user_id, v.space_id, v.file_node_id)
   FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;

  UPDATE public.drive_file_versions v
     SET delete_protected = p_protected,
         delete_protected_by = CASE WHEN p_protected THEN p_user_id END,
         delete_protected_at = CASE WHEN p_protected THEN now() END
   WHERE v.id = p_version_id AND v.space_id = v_space AND v.file_node_id = v_file
     AND public.drive_version_can_protect(p_user_id, v.space_id, v.file_node_id)
  RETURNING v.created_at INTO v_created_at;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version protection forbidden' USING ERRCODE='BZ140',
      HINT='{"type":"forbidden","detail":"space owner or manager required"}';
  END IF;

  SELECT * INTO STRICT v_state FROM public.drive_version_protection_state(
    v_space, v_created_at, p_protected, v_file);
  v_result := jsonb_build_object('versionId', p_version_id, 'deleteProtected', p_protected,
    'legalHoldActive', v_state.legal_hold_active, 'wormActive', v_state.worm_active,
    'effectiveDeleteProtected', v_state.effective);
  PERFORM public.drive_access_audit(p_user_id, v_space, 'version.delete_protection.set',
    'version', p_version_id, jsonb_build_object('deleteProtected', v_before), v_result, NULL, NULL);
  PERFORM public.drive_notify_change(v_space, v_file, 'update');
  RETURN v_result;
END;
$$;
SELECT public.apply_worker_ownership('public.drive_version_delete_protection_write(bigint,bigint,boolean)'::regprocedure);

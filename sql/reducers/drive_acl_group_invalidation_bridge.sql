-- Deepest bridge from normalized directory-group generation events into the
-- Drive ACL journal.  User-specific membership changes stay exact; broad
-- group/source changes conservatively target all current space users.  The
-- artifact helper rechecks current authority, so widening events are no-ops.
CREATE OR REPLACE FUNCTION trg_drive_acl_group_invalidate()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_grant record; v_epoch bigint; v_cursor bigint; v_principal_kind text;
  v_spaces bigint[]; v_space bigint;
  v_events bigint[];
  v_repeat boolean;
BEGIN
  -- V001 includes this source with its original row trigger. V023 installs
  -- the statement trigger so all groups in one INSERT share a sorted union.
  IF TG_LEVEL = 'ROW' THEN
    v_events := ARRAY[NEW.cursor];
  ELSE
    v_events := ARRAY(SELECT e.cursor FROM drive_group_events e ORDER BY e.cursor);
  END IF;
  v_spaces := ARRAY(
    SELECT DISTINCT g.space_id FROM public.directory_group_invalidations e
      JOIN public.drive_acl_grants g ON g.subject_group_id=e.group_id
     WHERE e.cursor=ANY(v_events) AND g.subject_kind='group' AND g.state='active'
     ORDER BY g.space_id);
  IF cardinality(v_spaces) = 0 THEN RETURN NULL; END IF;

  -- Upstream row triggers can emit multiple INSERT statements per transaction.
  -- A later statement cannot predictably continue the first one's ordering.
  -- Never wait on another tree or generation after that first reservation.
  v_repeat := current_setting('app.drive_group_bridge_xid',true) IS NOT DISTINCT FROM pg_current_xact_id()::text;
  PERFORM set_config('app.drive_group_bridge_xid',pg_current_xact_id()::text,true);
  FOREACH v_space IN ARRAY v_spaces LOOP
    IF v_repeat THEN
      IF NOT pg_try_advisory_xact_lock(hashtextextended('setjoin:drive-tree:' || v_space::text, 0)) THEN
        RAISE EXCEPTION 'group invalidation tree busy' USING ERRCODE='40001';
      END IF;
    ELSE
      PERFORM public.drive_tree_lock(v_space);
    END IF;
  END LOOP;
  IF v_repeat THEN
    BEGIN
      PERFORM gen.space_id FROM public.drive_acl_generations gen
       WHERE gen.space_id = ANY(v_spaces) ORDER BY gen.space_id FOR UPDATE OF gen NOWAIT;
    EXCEPTION WHEN lock_not_available THEN
      RAISE EXCEPTION 'group invalidation generation busy' USING ERRCODE='40001';
    END;
  ELSE
    PERFORM gen.space_id FROM public.drive_acl_generations gen
     WHERE gen.space_id = ANY(v_spaces) ORDER BY gen.space_id FOR UPDATE OF gen;
  END IF;
  FOR v_grant IN
    SELECT DISTINCT g.space_id,g.node_id,e.cursor,e.user_id,e.reason
      FROM public.directory_group_invalidations e
      JOIN public.drive_acl_grants g ON g.subject_group_id=e.group_id
     WHERE e.cursor=ANY(v_events) AND g.subject_kind='group' AND g.state='active'
     ORDER BY g.space_id,e.cursor,g.node_id
  LOOP
    IF NOT (v_grant.space_id = ANY(v_spaces)) THEN
      RAISE EXCEPTION 'group grant spaces changed' USING ERRCODE='40001';
    END IF;
    UPDATE public.drive_acl_generations
       SET epoch=epoch+1,updated_at=clock_timestamp()
     WHERE space_id=v_grant.space_id RETURNING epoch INTO v_epoch;
    v_principal_kind:=CASE WHEN v_grant.user_id IS NULL THEN 'all' ELSE 'user' END;
    INSERT INTO public.drive_access_invalidations(
      space_id,principal_kind,principal_id,anchor_node_id,resulting_epoch,reason
    ) VALUES(v_grant.space_id,v_principal_kind,v_grant.user_id,v_grant.node_id,
             v_epoch,'group_membership') RETURNING cursor INTO v_cursor;
    PERFORM public.drive_acl_revoke_bound_artifacts(
      v_grant.space_id,v_principal_kind,v_grant.user_id,NULL,v_grant.node_id,
      'group_membership:'||v_grant.reason);
    PERFORM public.app_notify('drive_access',json_build_object(
      'spaceId',v_grant.space_id::text,'epoch',v_epoch::text,
      'cursor',v_cursor::text,'principalKind',v_principal_kind)::text);
  END LOOP;
  RETURN NULL;
END;
$$;
SELECT apply_worker_ownership('trg_drive_acl_group_invalidate()'::regprocedure);

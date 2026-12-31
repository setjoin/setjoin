-- Only the owning cohort can receive its current raw lock on conflict.
CREATE OR REPLACE FUNCTION office_wopi_lock_apply(
  p_launch_id uuid,p_token_hash text,p_operation text,p_lock_value text,
  p_old_lock_value text DEFAULT NULL,p_ttl_seconds integer DEFAULT 1800
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_launch public.office_editor_launches%ROWTYPE;
  v_session public.office_editor_sessions%ROWTYPE;
  v_lock public.office_wopi_locks%ROWTYPE;
  v_lock_hash text;
  v_old_lock_hash text;
  v_space bigint;
  v_file bigint;
  v_now timestamptz;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'WOPI lock requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  IF p_operation IS NULL OR p_operation NOT IN ('LOCK','REFRESH_LOCK','UNLOCK','UNLOCK_AND_RELOCK')
     OR p_token_hash !~ '^[0-9a-f]{64}$'
     OR p_lock_value IS NULL OR length(p_lock_value) NOT BETWEEN 1 AND 4096
     OR (p_old_lock_value IS NOT NULL AND length(p_old_lock_value) NOT BETWEEN 1 AND 4096)
     OR p_ttl_seconds IS NULL OR p_ttl_seconds NOT BETWEEN 60 AND 3600 THEN
    RAISE EXCEPTION 'invalid WOPI lock request' USING ERRCODE='BZ322',
      HINT='{"type":"invalidArguments","detail":"invalid WOPI lock request"}';
  END IF;
  v_lock_hash := encode(digest(p_lock_value,'sha256'),'hex');
  v_old_lock_hash := CASE WHEN p_old_lock_value IS NULL THEN NULL
    ELSE encode(digest(p_old_lock_value,'sha256'),'hex') END;
  -- The tree covers absent peer rows too. A fresh snapshot after the wait
  -- sees the preceding cohort's committed lock or save.
  SELECT space_id,file_node_id INTO v_space,v_file FROM public.office_editor_launches
   WHERE id=p_launch_id AND token_hash=p_token_hash AND revoked_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  PERFORM public.drive_tree_lock(v_space);
  SELECT * INTO v_launch FROM public.office_editor_launches
   WHERE id=p_launch_id AND token_hash=p_token_hash AND revoked_at IS NULL
     AND space_id=v_space AND file_node_id=v_file FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  SELECT s.* INTO v_session FROM public.office_editor_sessions s
    JOIN public.drive_nodes n ON n.id=s.file_node_id AND n.space_id=s.space_id
   WHERE s.id=v_launch.session_id AND s.space_id=v_space AND s.file_node_id=v_file
   FOR UPDATE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  SELECT * INTO v_lock FROM public.office_wopi_locks
   WHERE session_id=v_session.id FOR UPDATE;
  v_now := clock_timestamp();
  IF v_launch.expires_at<=v_now THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  IF v_session.status NOT IN ('active','saving','draining')
     OR v_session.lease_expires_at<=v_now
     OR v_launch.fence_generation<>v_session.fence_generation THEN
    RAISE EXCEPTION 'Office session fenced' USING ERRCODE='BZ324',
      HINT='{"type":"stateMismatch","detail":"Office session is no longer current"}';
  END IF;
  IF NOT public.office_wopi_callback_allowed(p_launch_id,p_token_hash,'modify_content') THEN
    RAISE EXCEPTION 'WOPI lock forbidden' USING ERRCODE='BZ323',
      HINT='{"type":"forbidden","detail":"Office write authority is no longer current"}';
  END IF;
  IF v_lock.space_id<>v_space OR v_lock.file_node_id<>v_file THEN
    RAISE EXCEPTION 'WOPI lock mismatch' USING ERRCODE='BZ325',
      HINT='{"type":"conflict","detail":"WOPI lock mismatch"}';
  END IF;
  -- Legacy duplicates can be released but never extended over a live peer.
  IF p_operation<>'UNLOCK' AND EXISTS (
    SELECT 1 FROM public.office_wopi_locks
     WHERE space_id=v_space AND file_node_id=v_file
       AND session_id<>v_session.id AND expires_at>v_now
  ) THEN
    RETURN jsonb_build_object('ok',false,'conflict',true,'currentLock','');
  END IF;
  IF v_lock.expires_at<=v_now THEN
    DELETE FROM public.office_wopi_locks
     WHERE session_id=v_session.id AND space_id=v_space AND file_node_id=v_file;
    v_lock := NULL;
  END IF;

  IF p_operation='LOCK' THEN
    IF v_lock.session_id IS NOT NULL AND v_lock.opaque_lock_hash<>v_lock_hash THEN
      RETURN jsonb_build_object('ok',false,'conflict',true,
        'currentLock',v_lock.opaque_lock_value);
    END IF;
    INSERT INTO public.office_wopi_locks(session_id,space_id,file_node_id,opaque_lock_hash,opaque_lock_value,
      fence_generation,lock_epoch,expires_at,updated_at)
    VALUES(v_session.id,v_session.space_id,v_session.file_node_id,v_lock_hash,p_lock_value,
      v_session.fence_generation,v_session.lock_epoch,v_now+make_interval(secs=>p_ttl_seconds),v_now)
    ON CONFLICT(session_id) DO UPDATE SET opaque_lock_hash=EXCLUDED.opaque_lock_hash,
      opaque_lock_value=EXCLUDED.opaque_lock_value,
      fence_generation=EXCLUDED.fence_generation,lock_epoch=EXCLUDED.lock_epoch,
      expires_at=EXCLUDED.expires_at,updated_at=EXCLUDED.updated_at
     WHERE office_wopi_locks.space_id=v_space AND office_wopi_locks.file_node_id=v_file;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'WOPI lock mismatch' USING ERRCODE='BZ325',
        HINT='{"type":"conflict","detail":"WOPI lock mismatch"}';
    END IF;
  ELSIF p_operation='REFRESH_LOCK' THEN
    IF v_lock.session_id IS NULL OR v_lock.opaque_lock_hash<>v_lock_hash THEN
      RETURN jsonb_build_object('ok',false,'conflict',true,
        'currentLock',COALESCE(v_lock.opaque_lock_value,''));
    END IF;
    UPDATE public.office_wopi_locks SET expires_at=v_now+make_interval(secs=>p_ttl_seconds),updated_at=v_now
     WHERE session_id=v_session.id AND space_id=v_space AND file_node_id=v_file;
  ELSIF p_operation='UNLOCK' THEN
    IF v_lock.session_id IS NULL OR v_lock.opaque_lock_hash<>v_lock_hash THEN
      RETURN jsonb_build_object('ok',false,'conflict',true,
        'currentLock',COALESCE(v_lock.opaque_lock_value,''));
    END IF;
    DELETE FROM public.office_wopi_locks
     WHERE session_id=v_session.id AND space_id=v_space AND file_node_id=v_file;
  ELSE
    IF v_lock.session_id IS NULL OR v_old_lock_hash IS NULL OR v_lock.opaque_lock_hash<>v_old_lock_hash THEN
      RETURN jsonb_build_object('ok',false,'conflict',true,
        'currentLock',COALESCE(v_lock.opaque_lock_value,''));
    END IF;
    UPDATE public.office_wopi_locks SET opaque_lock_hash=v_lock_hash,opaque_lock_value=p_lock_value,
      lock_epoch=lock_epoch+1,expires_at=v_now+make_interval(secs=>p_ttl_seconds),updated_at=v_now
     WHERE session_id=v_session.id AND space_id=v_space AND file_node_id=v_file;
    UPDATE public.office_editor_sessions SET lock_epoch=lock_epoch+1,updated_at=v_now
     WHERE id=v_session.id AND space_id=v_space AND file_node_id=v_file;
  END IF;
  RETURN jsonb_build_object('ok',true,'sessionId',v_session.id);
END;
$$;
SELECT apply_worker_ownership('office_wopi_lock_apply(uuid,text,text,text,text,integer)'::regprocedure);

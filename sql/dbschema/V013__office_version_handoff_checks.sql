-- P02 (#1023, ARCH-046). Function-only forward migration replacing
-- public.office_save_accept to harden live auth ordering (no shared-cohort
-- session-state oracle), preserve draining/main cohort state on conflict
-- branches, and fail closed on expired or stale WOPI locks.
-- Zero table, column, index, or constraint DDL.
CREATE OR REPLACE FUNCTION public.office_save_accept(
  p_launch_id uuid,p_token_hash text,p_operation_key text,p_expected_base_id bigint,
  p_content_sha256 text,p_size bigint,p_content_type text,p_manifest jsonb,
  p_lock_hash text DEFAULT NULL
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE
  v_launch public.office_editor_launches%ROWTYPE;
  v_session public.office_editor_sessions%ROWTYPE;
  v_receipt public.office_save_receipts%ROWTYPE;
  v_lock public.office_wopi_locks%ROWTYPE;
  v_prev_status text;
  v_next_status text;
  v_result jsonb;
  v_class text;
BEGIN
  IF p_operation_key IS NULL OR length(p_operation_key) NOT BETWEEN 1 AND 200
     OR p_token_hash !~ '^[0-9a-f]{64}$' OR p_content_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid Office save' USING ERRCODE='BZ322',
      HINT='{"type":"invalidArguments","detail":"invalid Office save arguments"}';
  END IF;
  SELECT * INTO v_launch FROM public.office_editor_launches
   WHERE id=p_launch_id AND token_hash=p_token_hash AND revoked_at IS NULL AND expires_at>now()
   FOR UPDATE;
  IF NOT FOUND OR v_launch.expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  SELECT * INTO v_session FROM public.office_editor_sessions WHERE id=v_launch.session_id FOR UPDATE;
  -- Check live actor, node, and provider write authority before inspecting
  -- session/lease/fence state so revoked members get BZ323 with no cohort oracle.
  IF NOT EXISTS (
       SELECT 1
         FROM public.office_provider_policies p
         JOIN public.drive_nodes n ON n.id=v_session.file_node_id
        WHERE p.provider_id=v_session.provider_id
          AND n.deleted_at IS NULL AND n.purged_at IS NULL
          AND p.removed_at IS NULL
          AND p.route_state IN ('active_for_scope','draining')
          AND p.entitlement_state IN ('evaluation','valid','expiring')
          AND public.drive_runtime_has_node_capability(
                v_launch.actor_user_id,v_session.file_node_id,'modify_content')
     ) THEN
    RAISE EXCEPTION 'Office save forbidden' USING ERRCODE='BZ323',
      HINT='{"type":"forbidden","detail":"Office write authority is no longer current"}';
  END IF;
  IF v_session.status NOT IN ('active','saving','draining') OR v_session.lease_expires_at<=clock_timestamp()
     OR v_launch.fence_generation<>v_session.fence_generation THEN
    RAISE EXCEPTION 'Office session fenced' USING ERRCODE='BZ324',
      HINT='{"type":"stateMismatch","detail":"Office session is no longer current"}';
  END IF;
  IF NOT public.office_wopi_callback_allowed(p_launch_id,p_token_hash,'modify_content') THEN
    RAISE EXCEPTION 'Office save forbidden' USING ERRCODE='BZ323',
      HINT='{"type":"forbidden","detail":"Office write authority is no longer current"}';
  END IF;
  SELECT * INTO v_receipt FROM public.office_save_receipts
   WHERE provider_id=v_session.provider_id AND session_id=v_session.id AND operation_key=p_operation_key;
  IF FOUND THEN
    -- The first accepted save advances the session base. A transport retry is
    -- consequently projected against that newer base even though it carries
    -- the same provider operation key and bytes. The durable operation key is
    -- scoped to this provider session, so content identity is the replay fence;
    -- requiring the now-advanced projection base would make successful saves
    -- non-idempotent at the WOPI edge.
    IF v_receipt.content_sha256<>p_content_sha256 THEN
      RAISE EXCEPTION 'Office save replay mismatch' USING ERRCODE='BZ326',
        HINT='{"type":"stateMismatch","detail":"operation key was already used for different content"}';
    END IF;
    RETURN jsonb_build_object('versionId',v_receipt.result_version_id,
      'branchId',v_receipt.result_branch_id,'conflict',v_receipt.response_class='branched','replayed',true);
  END IF;
  SELECT * INTO v_lock FROM public.office_wopi_locks WHERE session_id=v_session.id FOR UPDATE;
  IF FOUND THEN
    IF v_lock.expires_at<=clock_timestamp()
       OR p_lock_hash IS NULL
       OR v_lock.opaque_lock_hash<>p_lock_hash
       OR v_lock.fence_generation<>v_session.fence_generation THEN
      RAISE EXCEPTION 'WOPI lock mismatch' USING ERRCODE='BZ325',
        HINT='{"type":"conflict","detail":"WOPI lock mismatch"}';
    END IF;
  ELSIF p_lock_hash IS NOT NULL THEN
    RAISE EXCEPTION 'WOPI lock mismatch' USING ERRCODE='BZ325',
      HINT='{"type":"conflict","detail":"WOPI lock mismatch"}';
  END IF;
  IF EXISTS (
    SELECT 1 FROM public.office_wopi_locks
     WHERE file_node_id=v_session.file_node_id
       AND session_id<>v_session.id
       AND expires_at>clock_timestamp()
  ) THEN
    RAISE EXCEPTION 'WOPI lock mismatch' USING ERRCODE='BZ325',
      HINT='{"type":"conflict","detail":"WOPI lock held by another active session"}';
  END IF;
  IF v_launch.expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'Office launch unavailable' USING ERRCODE='BZ321',
      HINT='{"type":"notFound","detail":"Office launch unavailable"}';
  END IF;
  IF v_session.lease_expires_at<=clock_timestamp() THEN
    RAISE EXCEPTION 'Office session fenced' USING ERRCODE='BZ324',
      HINT='{"type":"stateMismatch","detail":"Office session is no longer current"}';
  END IF;

  v_prev_status := v_session.status;
  UPDATE public.office_editor_sessions SET status='saving',updated_at=now() WHERE id=v_session.id;
  v_result := public.drive_file_put_version(v_launch.actor_user_id,v_session.file_node_id,
    p_content_sha256,p_size,p_content_type,p_expected_base_id,p_manifest,
    'Office save via '||v_session.provider_id,'office:'||v_session.provider_id,v_session.branch_id);
  v_class := CASE WHEN COALESCE((v_result->>'conflict')::boolean,false) THEN 'branched' ELSE 'accepted' END;
  v_next_status := CASE WHEN v_prev_status='draining' THEN 'draining' ELSE 'active' END;
  INSERT INTO public.office_save_receipts(session_id,space_id,file_node_id,provider_id,
    operation_key,expected_base_id,content_sha256,result_version_id,result_branch_id,response_class)
  VALUES(v_session.id,v_session.space_id,v_session.file_node_id,v_session.provider_id,
    p_operation_key,p_expected_base_id,p_content_sha256,(v_result->>'versionId')::bigint,
    NULLIF(v_result->>'branchId','')::bigint,v_class);
  IF v_class='branched' THEN
    -- Keep the shared cohort session on main when a stale save branches; the
    -- conflict version/branch are persisted in office_save_receipts and returned.
    UPDATE public.office_editor_sessions SET status=v_next_status,updated_at=now()
     WHERE id=v_session.id;
  ELSE
    UPDATE public.office_editor_sessions SET base_version_id=(v_result->>'versionId')::bigint,
      branch_id=NULLIF(v_result->>'branchId','')::bigint,status=v_next_status,updated_at=now()
     WHERE id=v_session.id;
  END IF;
  PERFORM public.drive_access_audit(v_launch.actor_user_id,v_session.space_id,'office.save','file',v_session.file_node_id,
    NULL,jsonb_build_object('sessionId',v_session.id,'providerId',v_session.provider_id,
      'versionId',v_result->>'versionId','branchId',v_result->'branchId','responseClass',v_class),NULL,NULL);
  RETURN v_result || jsonb_build_object('replayed',false,'responseClass',v_class);
END;
$$;

DO $ownership$
DECLARE v_had_create boolean := has_schema_privilege('setjoin_worker', 'public', 'CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.office_save_accept(uuid,text,text,bigint,text,bigint,text,jsonb,text) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END $ownership$;
REVOKE ALL ON FUNCTION public.office_save_accept(uuid,text,text,bigint,text,bigint,text,jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.office_save_accept(uuid,text,text,bigint,text,bigint,text,jsonb,text) TO setjoin_app, setjoin_worker;

INSERT INTO public.schema_migrations (version) VALUES (13);

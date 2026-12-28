-- Used inside the bounded Drive effect transaction. Never mint a claim in
-- this function. A replay must not register or promote any new content.
CREATE OR REPLACE FUNCTION public.drive_file_restore_prepare(
  p_actor bigint, p_node_id bigint, p_body jsonb
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_source jsonb;
  v_sha text;
  v_saved jsonb;
  v_copy boolean := false;
BEGIN
  IF p_actor IS NULL OR p_actor IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE='42501';
  END IF;
  v_source := public.drive_file_restore_source(
    p_actor,p_node_id,(p_body->>'sourceVersionId')::bigint);
  -- Bind promotion and GC on the destination only. Pin the entire set in
  -- digest order before the manifest triggers can lock any chunk rows.
  FOR v_sha IN SELECT DISTINCT m->>'sha256' FROM jsonb_array_elements(v_source->'manifest') m
                WHERE m->>'scope' <> v_source->>'scope' ORDER BY 1
  LOOP
    v_copy := true;
    PERFORM pg_advisory_xact_lock(hashtextextended(
      'drive-chunk:'||(v_source->>'scope')||':'||v_sha,0));
  END LOOP;
  BEGIN
    -- The canonical save owns checkout, ref and replay decisions. Its proof
    -- check can fail after a scope upgrade. Only that failure is recoverable.
    v_saved := public.drive_file_restore_version_with_manifest(p_actor,p_node_id,p_body);
  EXCEPTION WHEN SQLSTATE 'BZ144' THEN
    IF NOT v_copy THEN RAISE; END IF;
  END;
  IF NOT v_copy OR (v_saved->'_result'->>'replayed')::boolean THEN
    RETURN jsonb_build_object('saved',v_saved);
  END IF;
  RETURN jsonb_build_object('saved',v_saved,'source',v_source);
END;
$$;

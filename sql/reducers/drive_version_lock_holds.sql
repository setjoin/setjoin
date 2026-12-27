-- Single-file and prune entry points reserve all L3 keys before L5. Batch
-- callers reuse their transaction's set. Triggers only check it, never wait.
CREATE OR REPLACE FUNCTION public.drive_version_lock_holds(
  p_space_id bigint, p_file_node_id bigint DEFAULT NULL, p_verify_only boolean DEFAULT false
) RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_channel bigint;
  v_plan jsonb;
  v_trigger boolean := pg_trigger_depth() > 0;
BEGIN
  IF NOT public.rls_caller_is_privileged() AND NOT v_trigger THEN
    RAISE EXCEPTION 'Drive maintenance role required' USING ERRCODE='42501';
  END IF;
  SELECT s.chat_channel_id INTO v_channel FROM public.drive_spaces s
   WHERE s.id = p_space_id AND (public.rls_caller_is_privileged() OR
      public.drive_member_role(s.id, NULLIF(current_setting('app.current_user_id',true),'')::bigint)
        IN ('manager','editor'));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Drive cleanup scope unavailable' USING ERRCODE='42501';
  END IF;

  IF public.rls_caller_is_privileged() THEN
    v_plan := NULLIF(current_setting('app.drive_cleanup_reserved',true),'')::jsonb;
    IF NOT v_trigger AND NOT p_verify_only AND
       (v_plan->>'xid' IS DISTINCT FROM pg_current_xact_id()::text
        OR NOT COALESCE(v_plan->'spaces' @> jsonb_build_array(p_space_id),false)) THEN
      PERFORM public.drive_cleanup_lock_set(ARRAY[p_space_id], '{}', false);
      v_plan := current_setting('app.drive_cleanup_reserved')::jsonb;
    END IF;
  END IF;

  -- Re-read attachment coverage after waiting. A newly referenced channel
  -- cannot be locked now without inverting the tree/advisory order.
  IF EXISTS (
    WITH channels AS (
      SELECT v_channel AS id WHERE v_channel IS NOT NULL
      UNION
      SELECT m.channel_id FROM public.drive_nodes n
        JOIN public.chat_message_attachments a ON a.file_node_id = n.id
        JOIN public.chat_messages m ON m.id = a.message_id
       WHERE n.space_id = p_space_id AND (p_file_node_id IS NULL OR n.id = p_file_node_id)
    ), required AS (
      SELECT id, hashtext('chat_hold_chan_' || id::text)::bigint AS key FROM channels
    )
    SELECT 1 FROM required r
     WHERE v_plan->>'xid' IS DISTINCT FROM pg_current_xact_id()::text
        OR NOT COALESCE(v_plan->'spaces' @> jsonb_build_array(p_space_id),false)
        OR NOT COALESCE(v_plan->'channels' @> jsonb_build_array(r.id),false)
        OR NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_locks l
           WHERE l.pid = pg_backend_pid() AND l.locktype = 'advisory'
             AND l.granted AND l.mode = 'ExclusiveLock' AND l.objsubid = 1
             AND l.classid::bigint = ((r.key >> 32) & 4294967295)
             AND l.objid::bigint = (r.key & 4294967295))
  ) THEN
    IF v_trigger THEN
      RAISE EXCEPTION 'Chat cleanup requires prelocked holds' USING ERRCODE='BZ145',
        HINT='{"type":"immutable","detail":"Chat record requires ordered cleanup"}';
    END IF;
    RAISE EXCEPTION 'attachment channels changed during cleanup' USING ERRCODE='40001';
  END IF;
  RETURN v_channel;
END;
$$;
SELECT public.apply_worker_ownership('public.drive_version_lock_holds(bigint,bigint,boolean)'::regprocedure);

-- One snapshot of the candidate spaces and bindings. Parallel arrays keep
-- NULL (ordinary space) distinct from every Chat channel. The caller must
-- pin these bindings before L6 mutations and before the ACL retention leg.
CREATE OR REPLACE FUNCTION public.drive_cleanup_lock_set(
  p_extra_spaces bigint[], p_extra_channels bigint[], p_include_trash boolean,
  OUT space_ids bigint[], OUT channel_bindings bigint[]
) LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_channels bigint[];
  v_id bigint;
BEGIN
  PERFORM public.work_queue_require_worker();
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Drive cleanup requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  -- Include all old tier-two parents, even if not leaves until a later pass.
  WITH candidates AS (
    SELECT unnest(p_extra_spaces) AS space_id
    UNION
    SELECT n.space_id FROM public.drive_nodes n
     WHERE p_include_trash AND (
       (n.deleted_at < now() - interval '30 days' AND n.purged_at IS NULL)
       OR n.purged_at < now() - interval '30 days')
  )
  SELECT COALESCE(array_agg(s.id ORDER BY s.id), '{}'::bigint[]),
         COALESCE(array_agg(s.chat_channel_id ORDER BY s.id), '{}'::bigint[])
    INTO space_ids, channel_bindings
    FROM candidates x JOIN public.drive_spaces s ON s.id = x.space_id;

  v_channels := ARRAY(
    SELECT id FROM unnest(channel_bindings || p_extra_channels) t(id) WHERE id IS NOT NULL
    UNION
    SELECT m.channel_id FROM public.drive_nodes n
      JOIN public.chat_message_attachments a ON a.file_node_id = n.id
      JOIN public.chat_messages m ON m.id = a.message_id
     WHERE n.space_id = ANY(space_ids)
    ORDER BY 1
  );
  -- L3 is shared by all hold writers. Never lock channel rows for cleanup.
  FOREACH v_id IN ARRAY v_channels LOOP
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || v_id::text));
  END LOOP;
  FOREACH v_id IN ARRAY space_ids LOOP
    PERFORM public.drive_tree_lock(v_id);
  END LOOP;
  -- pg_locks alone also sees session-level locks. Bind this exact reservation
  -- to the current transaction and expire it automatically at transaction end.
  PERFORM set_config('app.drive_cleanup_reserved', jsonb_build_object(
    'xid', pg_current_xact_id()::text, 'spaces', space_ids,
    'bindings', channel_bindings, 'channels', v_channels)::text, true);
END;
$$;
REVOKE ALL ON FUNCTION public.drive_cleanup_lock_set(bigint[],bigint[],boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_cleanup_lock_set(bigint[],bigint[],boolean) TO setjoin_worker;

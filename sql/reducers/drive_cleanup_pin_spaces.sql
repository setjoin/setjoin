-- At L6, pin and compare the ACTUAL locked rows, including NULL transitions.
-- The nested single-node entry can now only reuse the batch's L3/L5.
CREATE OR REPLACE FUNCTION public.drive_cleanup_pin_spaces(
  p_spaces bigint[], p_bindings bigint[]
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_row record;
  v_index integer := 0;
  v_plan jsonb := NULLIF(current_setting('app.drive_cleanup_reserved',true),'')::jsonb;
BEGIN
  PERFORM public.work_queue_require_worker();
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Drive cleanup requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  IF v_plan->>'xid' IS DISTINCT FROM pg_current_xact_id()::text
     OR v_plan->'spaces' IS DISTINCT FROM to_jsonb(p_spaces)
     OR v_plan->'bindings' IS DISTINCT FROM to_jsonb(p_bindings) THEN
    RAISE EXCEPTION 'missing or stale cleanup reservation' USING ERRCODE='40001';
  END IF;
  -- A worker calling the array overload must supply a real reservation.
  -- Check the entire key set in one scan before accepting any L6 row lock.
  IF EXISTS (
    WITH required AS (
      SELECT hashtextextended('setjoin:drive-tree:' || s.id::text, 0) AS key
        FROM unnest(p_spaces) s(id)
      UNION ALL
      SELECT hashtext('chat_hold_chan_' || c.id)::bigint
        FROM jsonb_array_elements_text(v_plan->'channels') c(id)
    )
    SELECT 1 FROM required r WHERE NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_locks l
       WHERE l.pid = pg_backend_pid() AND l.locktype = 'advisory'
         AND l.granted AND l.mode = 'ExclusiveLock' AND l.objsubid = 1
         AND l.classid::bigint = ((r.key >> 32) & 4294967295)
         AND l.objid::bigint = (r.key & 4294967295))
  ) THEN
    RAISE EXCEPTION 'missing cleanup lock reservation' USING ERRCODE='40001';
  END IF;
  FOR v_row IN
    SELECT s.id, s.chat_channel_id FROM public.drive_spaces s
     WHERE s.id = ANY(p_spaces) ORDER BY s.id FOR SHARE OF s
  LOOP
    v_index := v_index + 1;
    IF v_row.id IS DISTINCT FROM p_spaces[v_index]
       OR v_row.chat_channel_id IS DISTINCT FROM p_bindings[v_index] THEN
      RAISE EXCEPTION 'cleanup space binding changed' USING ERRCODE='40001';
    END IF;
  END LOOP;
  IF v_index IS DISTINCT FROM cardinality(p_spaces)
     OR v_index IS DISTINCT FROM cardinality(p_bindings) THEN
    RAISE EXCEPTION 'cleanup space disappeared' USING ERRCODE='40001';
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION public.drive_cleanup_pin_spaces(bigint[],bigint[]) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_cleanup_pin_spaces(bigint[],bigint[]) TO setjoin_worker;

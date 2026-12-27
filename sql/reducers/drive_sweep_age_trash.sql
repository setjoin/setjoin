-- mailserver/sql/reducers/drive_sweep_age_trash.sql
-- Standalone entry. The maintenance caller includes ACL retention spaces
-- in the same tier-one + tier-two pre-scan and passes that frozen set below.
CREATE OR REPLACE FUNCTION public.drive_sweep_age_trash(OUT p_aged INT, OUT p_destroyed INT)
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_spaces bigint[];
  v_bindings bigint[];
BEGIN
  SELECT space_ids, channel_bindings INTO v_spaces, v_bindings
    FROM public.drive_cleanup_lock_set('{}', '{}', true);
  SELECT t.p_aged, t.p_destroyed INTO p_aged, p_destroyed
    FROM public.drive_sweep_age_trash(v_spaces, v_bindings) t;
END;
$$;

CREATE OR REPLACE FUNCTION public.drive_sweep_age_trash(
  p_spaces bigint[], p_bindings bigint[], OUT p_aged INT, OUT p_destroyed INT
) LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_pass INT; v_row RECORD;
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Drive sweep requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  -- Validates app.drive_cleanup_reserved, pg_locks and actual bindings.
  PERFORM public.drive_cleanup_pin_spaces(p_spaces, p_bindings);
  -- tier-1 aging: user-trash older than 30 d falls to tier 2 (purged_by NULL
  -- = aged by the system, not a manager action — AUTOPLAN batch-2 #8).
  -- ponytail: 30 d / 30 d are fixed v1 windows; promote to policy knobs if asked.
  -- ponytail (AUTOPLAN batch-2 #9): drive_node_trash stamps every row in a
  -- trashed subtree with the SAME deleted_at, so an aged subtree's rows all
  -- age out together here and each gets its own 'destroy' journal row — a
  -- deliberate divergence from drive_node_destroy's once-per-root journal
  -- (feed noise on a large aged subtree). Upgrade to a batch-roots-only
  -- notify loop if that noise is ever a real complaint.
  p_aged := 0;
  FOR v_row IN
    WITH aged AS (
      UPDATE public.drive_nodes n
         SET purged_at = now(), purged_by = NULL
        FROM unnest(p_spaces, p_bindings) AS locked(space_id, channel_id)
        JOIN public.drive_spaces s ON s.id = locked.space_id
         AND s.chat_channel_id IS NOT DISTINCT FROM locked.channel_id
       WHERE n.space_id = s.id AND n.deleted_at < now() - interval '30 days' AND n.purged_at IS NULL
       RETURNING n.space_id, n.id
    ) SELECT space_id, id FROM aged
  LOOP
    p_aged := p_aged + 1;
    PERFORM drive_notify_change(v_row.space_id, v_row.id, 'destroy');
  END LOOP;

  -- tier-2 grace expiry: hard-destroy leaf-first until no progress
  -- (gxp-in-retention rows return false and simply remain — I-16).
  p_destroyed := 0;
  LOOP
    v_pass := 0;
    FOR v_row IN
      SELECT n.space_id, n.id FROM public.drive_nodes n
       WHERE n.space_id = ANY(p_spaces) AND n.purged_at < now() - interval '30 days'
         AND NOT EXISTS (SELECT 1 FROM drive_nodes c WHERE c.parent_id = n.id)
       ORDER BY n.space_id, n.id FOR NO KEY UPDATE OF n
    LOOP
      IF drive_node_destroy_hard(v_row.id) THEN v_pass := v_pass + 1; END IF;
    END LOOP;
    p_destroyed := p_destroyed + v_pass;
    EXIT WHEN v_pass = 0;
  END LOOP;
END;
$$;
REVOKE ALL ON FUNCTION public.drive_sweep_age_trash(bigint[],bigint[]) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.drive_sweep_age_trash(bigint[],bigint[]) TO setjoin_worker;

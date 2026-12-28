-- mailserver/sql/reducers/drive_worm_pending.sql
-- drive_worm_pending: per-space count of gxp chunks whose Object-Lock apply
-- is still pending (G1 admin surface — wormPending is DERIVED state, no
-- queue: reads drive_chunks.worm_pending, a STORED generated column, C3).
-- SECURITY DEFINER, owned by
-- setjoin_worker (BYPASSRLS) via the V115-genre DO block footer (AUTOPLAN
-- batch-2 #1, BLOCKER): drive_chunks' SELECT policy (I-4 anti-oracle) is
-- per-caller (upload-claim ownership or space membership) — an admin who is
-- not a member of every gxp space would silently see '[]' under an
-- un-escalated run, not a true count. Gated on drive.view via P1's
-- drive_has_admin_perm(p_user_id, 'drive.view') helper — NOT an inline
-- admin_assignment_active subquery (that helper's real signature is
-- (p_eligible boolean, p_activated_until timestamptz), not a single
-- admin_role_assignments row; drive_has_admin_perm already applies it
-- internally).
CREATE OR REPLACE FUNCTION drive_worm_pending(p_user_id bigint) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_out jsonb;
BEGIN
  IF p_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
     p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint)
     OR public.drive_has_admin_perm(p_user_id, 'drive.view') IS NOT TRUE THEN
    RAISE EXCEPTION 'drive.view required' USING ERRCODE = 'BZ140',
      HINT = '{"type":"forbidden","detail":"drive.view required"}';
  END IF;

  -- Count an object once per affected space, including when a branch, a
  -- sibling or repeated ordinals point to the same global digest.
  WITH objects AS (
    SELECT s.id AS space_id,c.scope_key,c.sha256,c.created_at
      FROM public.drive_spaces s
      JOIN public.drive_chunks c ON c.scope_key='s'||s.id
     WHERE c.worm_pending
    UNION
    SELECT s.id,c.scope_key,c.sha256,c.created_at
      FROM public.drive_chunks c
      JOIN public.drive_version_chunks vc
        ON vc.scope_key=c.scope_key AND vc.chunk_sha256=c.sha256 AND vc.stream='content'
      JOIN public.drive_file_versions v ON v.id=vc.version_id
      JOIN public.drive_spaces s ON s.id=v.space_id AND s.classification='gxp'
     WHERE c.scope_key='g' AND c.worm_pending
  )
  SELECT coalesce(jsonb_agg(jsonb_build_object(
           'spaceId', t.space_id, 'pending', t.pending, 'oldest', t.oldest)
           ORDER BY t.space_id), '[]'::jsonb)
    INTO v_out
    FROM (SELECT space_id,count(*) AS pending,min(created_at) AS oldest
            FROM objects GROUP BY space_id) t;
  RETURN v_out;
END;
$$;

SELECT apply_worker_ownership('drive_worm_pending(BIGINT)'::regprocedure);

-- The writer already holds the space row. Never acquire the tree from
-- here. Activate only retained content, leaving old unretained keys alone.
CREATE OR REPLACE FUNCTION public.trg_drive_worm_policy_fn() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_chunk record;
  v_until timestamptz;
  v_stronger boolean;
BEGIN
  IF TG_RELID <> 'public.drive_spaces'::regclass OR TG_OP <> 'UPDATE' OR TG_WHEN <> 'AFTER' THEN
    RAISE EXCEPTION 'unexpected policy trigger binding' USING ERRCODE='42501';
  END IF;
  v_stronger := NEW.worm_mode='compliance' AND
    (OLD.classification<>'gxp' OR OLD.worm_mode IS DISTINCT FROM NEW.worm_mode);
  FOR v_chunk IN
    SELECT c.scope_key,c.sha256,c.retain_until FROM public.drive_chunks c
    JOIN (
      SELECT DISTINCT vc.scope_key,vc.chunk_sha256
        FROM public.drive_file_versions v
        JOIN public.drive_version_chunks vc ON vc.version_id=v.id AND vc.stream='content'
       WHERE v.space_id=NEW.id AND vc.scope_key IN ('g','s'||NEW.id)
    ) owned ON owned.scope_key=c.scope_key AND owned.chunk_sha256=c.sha256
    ORDER BY c.scope_key,c.sha256 FOR UPDATE OF c
  LOOP
    -- Check retention only after locking. Another referencing space could
    -- be establishing the first window while this policy change waits.
    CONTINUE WHEN v_chunk.retain_until IS NULL;
    SELECT p.deadline INTO v_until FROM public.drive_worm_policy(
      v_chunk.scope_key,v_chunk.sha256) p;
    IF v_until IS NULL THEN
      RAISE EXCEPTION 'missing retention policy' USING ERRCODE='BZ145',
        HINT='{"type":"immutable","detail":"retention policy unavailable"}';
    END IF;
    UPDATE public.drive_chunks c
       SET retain_until=v_until,
           worm_applied_until=CASE WHEN v_stronger THEN NULL ELSE c.worm_applied_until END
     WHERE c.scope_key=v_chunk.scope_key AND c.sha256=v_chunk.sha256
       AND c.retain_until IS NOT NULL AND v_until>now()
       AND (v_stronger OR v_until>c.retain_until);
  END LOOP;
  RETURN NEW;
END;
$$;

-- Keep the helper's broad default grant and the trigger-only restriction
-- in one statement, including during a standalone fixed-point reload.
DO $policy_owner$
BEGIN
  PERFORM public.apply_worker_ownership('public.trg_drive_worm_policy_fn()'::regprocedure);
  REVOKE ALL ON FUNCTION public.trg_drive_worm_policy_fn() FROM PUBLIC, setjoin_app;
END;
$policy_owner$;
CREATE OR REPLACE TRIGGER trg_drive_worm_policy
AFTER UPDATE OF classification,retention_days,worm_mode ON public.drive_spaces
FOR EACH ROW WHEN (
  NEW.classification='gxp' AND (OLD.classification,OLD.retention_days,OLD.worm_mode)
    IS DISTINCT FROM (NEW.classification,NEW.retention_days,NEW.worm_mode)
) EXECUTE FUNCTION public.trg_drive_worm_policy_fn();

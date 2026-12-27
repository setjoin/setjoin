CREATE OR REPLACE FUNCTION public.trg_drive_version_worm_fn() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_state record;
  v_core_same boolean;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.delete_protected OR NEW.delete_protected_by IS NOT NULL OR NEW.delete_protected_at IS NOT NULL THEN
      RAISE EXCEPTION 'use the version protection reducer' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'DELETE' THEN
    -- Trigger mode verifies L3 coverage without acquiring new locks.
    PERFORM public.drive_version_lock_holds(OLD.space_id, OLD.file_node_id);
  END IF;
  SELECT * INTO v_state FROM public.drive_version_protection_state(
    OLD.space_id, OLD.created_at, OLD.delete_protected, OLD.file_node_id);
  IF NOT FOUND OR (TG_OP = 'DELETE' AND v_state.effective) THEN
    RAISE EXCEPTION 'version protected from deletion' USING ERRCODE='BZ145',
      HINT='{"type":"immutable","detail":"version protected from deletion"}';
  END IF;
  IF TG_OP = 'DELETE' THEN
    -- Establish parent-before-manifest order even for direct DELETE.
    PERFORM 1 FROM public.drive_file_versions WHERE id = OLD.id FOR UPDATE;
    -- A direct unlink can own a child tuple before its trigger asks for
    -- SHARE on this parent. Never wait on that child while cascading.
    BEGIN
      PERFORM 1 FROM public.drive_version_chunks vc
       WHERE vc.version_id = OLD.id ORDER BY vc.stream, vc.ordinal
       FOR UPDATE OF vc NOWAIT;
    EXCEPTION WHEN lock_not_available THEN
      RAISE EXCEPTION 'version manifest busy during destruction' USING ERRCODE='40001';
    END;
    RETURN OLD;
  END IF;

  -- A caller-settable GUC must never authorize a tag change. The worker
  -- reducer owns the transition. Allow the users FK to clear only attribution.
  IF (NEW.delete_protected, NEW.delete_protected_by, NEW.delete_protected_at)
       IS DISTINCT FROM (OLD.delete_protected, OLD.delete_protected_by, OLD.delete_protected_at)
     AND (current_user <> 'setjoin_worker' OR
          current_setting('app.drive_protection_write', true) IS DISTINCT FROM 'on')
     AND NOT (pg_trigger_depth() > 1 AND NEW.delete_protected_by IS NULL
              AND NEW.delete_protected = OLD.delete_protected
              AND NEW.delete_protected_at IS NOT DISTINCT FROM OLD.delete_protected_at) THEN
    RAISE EXCEPTION 'use the version protection reducer' USING ERRCODE = '42501';
  END IF;
  IF NEW.space_id <> OLD.space_id OR NEW.file_node_id <> OLD.file_node_id THEN
    RAISE EXCEPTION 'version cannot move between files' USING ERRCODE='BZ145',
      HINT='{"type":"immutable","detail":"version cannot move between files"}';
  END IF;
  IF v_state.worm_active THEN
    v_core_same := NEW.id = OLD.id AND NEW.file_node_id = OLD.file_node_id
       AND NEW.content_sha256 = OLD.content_sha256 AND NEW.size_bytes = OLD.size_bytes
       AND NEW.parent_version_id IS NOT DISTINCT FROM OLD.parent_version_id
       AND NEW.conflict_of IS NOT DISTINCT FROM OLD.conflict_of
       AND NEW.author_user_id = OLD.author_user_id AND NEW.created_at = OLD.created_at
       AND NEW.note IS NOT DISTINCT FROM OLD.note
       AND NEW.merged_from_version_id IS NOT DISTINCT FROM OLD.merged_from_version_id;
    IF v_core_same AND NEW.branch_id IS NOT DISTINCT FROM OLD.branch_id THEN
      RETURN NEW;
    END IF;
    IF v_core_same AND OLD.branch_id IS NULL AND NEW.branch_id IS NOT NULL
       AND NEW.preview_sha256 IS NOT DISTINCT FROM OLD.preview_sha256
       AND NEW.preview_status IS NOT DISTINCT FROM OLD.preview_status THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION 'gxp version immutable inside retention'
      USING ERRCODE='BZ145', HINT='{"type":"immutable","detail":"record is under retention"}';
  END IF;
  RETURN NEW;
END;
$$;

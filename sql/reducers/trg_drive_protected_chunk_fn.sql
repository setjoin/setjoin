-- Keep the content manifest live even under direct chunk DML. The preview
-- worker may still replace renditions. A parent cascade has no live version.
CREATE OR REPLACE FUNCTION public.trg_drive_protected_chunk_fn() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_version record;
BEGIN
  IF OLD.stream = 'content' OR NOT public.rls_caller_is_privileged() THEN
    SELECT v.space_id, v.file_node_id, v.created_at, v.delete_protected INTO v_version
      FROM public.drive_file_versions v
     WHERE v.id = OLD.version_id AND (public.rls_caller_is_privileged()
        OR public.drive_member_role(v.space_id,
             NULLIF(current_setting('app.current_user_id', true), '')::bigint) IN ('manager','editor'))
     FOR SHARE OF v;
    IF FOUND THEN
      -- The parent SHARE conflicts with the tag writer's NO KEY UPDATE.
      -- Re-read protection after the wait, without acquiring any L3 key.
      PERFORM public.drive_version_lock_holds(v_version.space_id, v_version.file_node_id);
      IF (SELECT effective FROM public.drive_version_protection_state(
            v_version.space_id, v_version.created_at, v_version.delete_protected, v_version.file_node_id)) IS NOT FALSE THEN
        RAISE EXCEPTION 'version content protected' USING ERRCODE='BZ145',
          HINT='{"type":"immutable","detail":"version content protected"}';
      END IF;
    END IF;
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.trg_drive_protected_chunk_fn() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.trg_drive_protected_chunk_fn() TO setjoin_worker, setjoin_owner;

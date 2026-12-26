CREATE OR REPLACE FUNCTION public.notes_notebook_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.kind = 'quick_notes' AND current_user = 'setjoin_app' THEN
      RAISE EXCEPTION 'quick notes container is protected'
        USING ERRCODE = 'BZ342',
              HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW.is_shared IS DISTINCT FROM OLD.is_shared
     OR (NEW.acl_version IS DISTINCT FROM OLD.acl_version AND current_user <> 'setjoin_worker') THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.owner_user_id IS DISTINCT FROM OLD.owner_user_id
     OR NEW.kind IS DISTINCT FROM OLD.kind
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'notes notebook identity/ownership is immutable'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF OLD.kind = 'quick_notes' AND NEW.title IS DISTINCT FROM OLD.title
     AND current_user = 'setjoin_app' THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;
  RETURN NEW;
END;
$$;

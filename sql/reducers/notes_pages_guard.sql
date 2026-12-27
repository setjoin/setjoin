CREATE OR REPLACE FUNCTION public.notes_pages_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_old_kind text;
  v_new_kind text;
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.created_by_user_id := coalesce(NEW.created_by_user_id, NEW.updated_by_user_id, NEW.owner_user_id);
    IF current_user = 'setjoin_app' AND (
        NEW.created_by_user_id IS DISTINCT FROM NEW.owner_user_id
        OR (NEW.updated_by_user_id IS NOT NULL AND NEW.updated_by_user_id <> NEW.owner_user_id)
        OR NEW.owner_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
    ) THEN
      RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
    END IF;
    IF NEW.copied_from_page_id IS NOT NULL AND EXISTS (
      SELECT 1 FROM public.notes_notebooks n WHERE n.id = NEW.notebook_id AND n.is_shared
        AND n.owner_user_id = NEW.owner_user_id
    ) AND NOT EXISTS (
      SELECT 1 FROM public.notes_pages p WHERE p.id = NEW.copied_from_page_id
        AND p.notebook_id = NEW.notebook_id AND p.owner_user_id = NEW.owner_user_id
    ) THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.copied_from_page_id IS NOT NULL AND NEW.copied_from_page_id IS DISTINCT FROM OLD.copied_from_page_id THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF (NEW.created_by_user_id IS DISTINCT FROM OLD.created_by_user_id
      AND NOT (NEW.created_by_user_id IS NULL AND current_user <> 'setjoin_app'))
     OR (current_user = 'setjoin_app' AND NEW.updated_by_user_id IS DISTINCT FROM OLD.updated_by_user_id
         AND NEW.updated_by_user_id IS DISTINCT FROM NEW.owner_user_id) THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.owner_user_id IS DISTINCT FROM OLD.owner_user_id
     OR NEW.notebook_id IS DISTINCT FROM OLD.notebook_id
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'notes page identity/ownership is immutable'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF NEW.parent_page_id IS NOT NULL AND NEW.parent_page_id = NEW.id THEN
    RAISE EXCEPTION 'notes page cannot be its own parent'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;
  SELECT n.kind INTO v_old_kind
    FROM public.notes_sections s
    JOIN public.notes_notebooks n ON n.id = s.notebook_id
   WHERE s.id = OLD.section_id;
  IF NEW.section_id IS DISTINCT FROM OLD.section_id THEN
    SELECT n.kind INTO v_new_kind
      FROM public.notes_sections s
      JOIN public.notes_notebooks n ON n.id = s.notebook_id
     WHERE s.id = NEW.section_id;
  ELSE
    v_new_kind := v_old_kind;
  END IF;
  IF v_old_kind = 'quick_notes' AND (
       NEW.section_id IS DISTINCT FROM OLD.section_id
       OR NEW.parent_page_id IS DISTINCT FROM OLD.parent_page_id
       OR NEW.position IS DISTINCT FROM OLD.position
     ) THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;
  IF v_new_kind = 'quick_notes' AND v_old_kind IS DISTINCT FROM 'quick_notes' THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;
  -- Keep the paired conflict columns consistent when the referenced original
  -- row is detached by ON DELETE SET NULL or a direct UPDATE.
  IF OLD.conflict_of_page_id IS NOT NULL AND NEW.conflict_of_page_id IS NULL THEN
    NEW.conflict_base_revision := NULL;
  END IF;
  RETURN NEW;
END;
$$;

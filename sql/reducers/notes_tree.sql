-- notes_tree.sql — read projections for notebooks tree and page detail (E03).
-- SECURITY INVOKER + explicit notes_notebook_role predicates alongside FORCE
-- RLS. Unauthorized or inactive actors observe NULL (HTTP 404) or empty lists
-- without any resource-existence oracle. Quick notebooks are excluded from the
-- standard tree; quick pages remain readable through page detail and search.
-- audit: READ_ONLY

CREATE OR REPLACE FUNCTION public.notes_iso_utc(p_ts TIMESTAMPTZ)
RETURNS text
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT to_char(p_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
$$;

CREATE OR REPLACE FUNCTION public.notes_tree(
  p_user_id     BIGINT,
  p_notebook_id UUID
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc BIGINT;
  v_out jsonb;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  -- Directory visibility can materialize the GAL. Resolve each distinct
  -- notebook author once for this statement, including repeated editors.
  WITH authors AS MATERIALIZED (
    SELECT a.user_id, public.notes_author_projection(p_user_id, p_notebook_id, a.user_id) AS label
    FROM (
      SELECT DISTINCT actor.user_id FROM public.notes_pages p
      CROSS JOIN LATERAL (VALUES (p.created_by_user_id), (p.updated_by_user_id)) actor(user_id)
       WHERE p.notebook_id = p_notebook_id AND actor.user_id IS NOT NULL
         AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL
    ) a
  )
  SELECT jsonb_build_object(
    'notebook', jsonb_build_object(
      'id', n.id,
      'title', n.title,
      'kind', n.kind,
      'createdAt', public.notes_iso_utc(n.created_at),
      'updatedAt', public.notes_iso_utc(n.updated_at)
    ) || public.notes_permissions(p_user_id, n.id),
    'sections', COALESCE(jsonb_agg(jsonb_build_object(
      'id', s.id,
      'title', s.title,
      'position', s.position,
      'isDefault', s.is_default,
      'treeVersion', s.tree_version,
      'pages', COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
          'id', p.id,
          'parentPageId', p.parent_page_id,
          'title', p.title,
          'position', p.position,
          'revision', p.revision,
          'conflictOfPageId', p.conflict_of_page_id,
          'createdBy', creator.label,
          'updatedBy', editor.label,
          'copiedFromPageId', CASE WHEN NOT n.is_shared THEN p.copied_from_page_id END,
          'updatedAt', public.notes_iso_utc(p.updated_at)
        ) ORDER BY p.position, p.id)
          FROM public.notes_pages p
          LEFT JOIN authors creator ON creator.user_id = p.created_by_user_id
          LEFT JOIN authors editor ON editor.user_id = p.updated_by_user_id
         WHERE p.section_id = s.id
           AND p.notebook_id = n.id
           AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL
      ), '[]'::jsonb)
    ) ORDER BY s.position, s.id) FILTER (WHERE s.id IS NOT NULL), '[]'::jsonb)
  )
    INTO v_out
    FROM public.notes_notebooks n
    LEFT JOIN public.notes_sections s
      ON s.notebook_id = n.id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) IS NOT NULL
   WHERE n.id = p_notebook_id
     AND n.kind = 'standard'
     AND public.notes_notebook_role(p_user_id, n.id) IS NOT NULL
   GROUP BY n.id;
  RETURN v_out;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_get(
  p_user_id BIGINT,
  p_page_id UUID
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc BIGINT;
  v_out jsonb;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  SELECT jsonb_build_object(
    'id', p.id,
    'notebookId', p.notebook_id,
    'sectionId', p.section_id,
    'parentPageId', p.parent_page_id,
    'position', p.position,
    'title', p.title,
    'content', p.content,
    'contentSchemaVersion', p.content_schema_version,
    'revision', p.revision,
    'treeVersion', s.tree_version,
    'createdAt', public.notes_iso_utc(p.created_at),
    'updatedAt', public.notes_iso_utc(p.updated_at),
    'categories', to_jsonb(p.categories),
    'color', p.color,
    'conflictOfPageId', p.conflict_of_page_id,
    'conflictBaseRevision', p.conflict_base_revision,
    'createdBy', public.notes_author_projection(p_user_id, n.id, p.created_by_user_id),
    'updatedBy', public.notes_author_projection(p_user_id, n.id, p.updated_by_user_id),
    'copiedFromPageId', CASE WHEN NOT n.is_shared THEN p.copied_from_page_id END,
    'containerKind', n.kind,
    'mailRefs', public.notes_page_mail_refs_json(p_user_id, p.id)
  ) || public.notes_permissions(p_user_id, n.id)
    || CASE WHEN p.owner_user_id = p_user_id
             AND public.notes_notebook_role(p_user_id,p.notebook_id) = 'owner'
            THEN public.notes_import_origin(p_user_id,p.id) ELSE '{}'::jsonb END
    INTO v_out
    FROM public.notes_pages p
    JOIN public.notes_sections s
      ON s.id = p.section_id AND s.notebook_id = p.notebook_id
    JOIN public.notes_notebooks n
      ON n.id = p.notebook_id
   WHERE p.id = p_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL;
  RETURN v_out;
END;
$$;

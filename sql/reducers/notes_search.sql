-- notes_search.sql — authorized same-source PostgreSQL search (E03 / #999).
-- SECURITY INVOKER (prosecdef=false) + explicit notes_notebook_role predicate
-- alongside FORCE RLS. Searches title and derived search_text of the caller's
-- own quick + standard pages, with optional notebook/section/category filters.
-- Returns items only (no total count) and a stable keyset cursor. Query terms
-- are treated literally (%, _ and \ escaped), never interpolated into SQL.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.notes_search(
  p_user_id     BIGINT,
  p_q           TEXT,
  p_notebook_id UUID DEFAULT NULL,
  p_section_id  UUID DEFAULT NULL,
  p_category    TEXT DEFAULT NULL,
  p_limit       INTEGER DEFAULT 50,
  p_cursor      TEXT DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc       BIGINT;
  v_q         TEXT;
  v_category  TEXT;
  v_pattern   TEXT;
  v_limit     INTEGER := COALESCE(p_limit, 50);
  v_after_ts  TIMESTAMPTZ;
  v_after_id  UUID;
  v_items     jsonb;
  v_next      text;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  v_q := btrim(COALESCE(p_q, ''), E' \t\r\n\f\013');
  IF char_length(v_q) > 200 THEN
    RAISE EXCEPTION 'notes search query is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
  END IF;
  IF v_limit < 1 OR v_limit > 100 THEN
    RAISE EXCEPTION 'notes search limit is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
  END IF;
  IF p_category IS NOT NULL THEN
    v_category := btrim(
      regexp_replace(normalize(p_category, NFC), E'[ \t\r\n\f\013]+', ' ', 'g'),
      E' \t\r\n\f\013'
    );
    IF char_length(v_category) > 64 THEN
      RAISE EXCEPTION 'notes search category is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_category"}';
    END IF;
    v_category := NULLIF(v_category, '');
  END IF;
  IF v_q = '' AND v_category IS NULL THEN
    RAISE EXCEPTION 'notes search query is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
  END IF;
  v_pattern := CASE WHEN v_q <> '' THEN public.notes_like_pattern(v_q) END;

  IF p_cursor IS NOT NULL AND p_cursor <> '' THEN
    IF split_part(p_cursor, '|', 1) <> 'v1' THEN
      RAISE EXCEPTION 'notes search cursor is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
    END IF;
    BEGIN
      v_after_ts := split_part(p_cursor, '|', 2)::timestamptz;
      v_after_id := split_part(p_cursor, '|', 3)::uuid;
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'notes search cursor is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
    END;
    IF v_after_ts IS NULL OR v_after_id IS NULL THEN
      RAISE EXCEPTION 'notes search cursor is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
    END IF;
  END IF;

  WITH matched AS (
    SELECT p.updated_at,
           p.id,
           jsonb_build_object(
             'pageId', p.id,
             'notebookId', p.notebook_id,
             'sectionId', p.section_id,
             'parentPageId', p.parent_page_id,
             'title', p.title,
             'snippet', CASE WHEN p.search_text <> '' THEN left(p.search_text, 160) END,
             'updatedAt', public.notes_iso_utc(p.updated_at),
             'revision', p.revision,
             'conflictOfPageId', p.conflict_of_page_id,
             'containerKind', n.kind,
             'categories', to_jsonb(p.categories),
             'color', p.color,
             'createdAt', public.notes_iso_utc(p.created_at)
           ) || public.notes_permissions(p_user_id, n.id) AS item
      FROM public.notes_pages p
      JOIN public.notes_notebooks n ON n.id = p.notebook_id
     WHERE public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL
       AND (v_pattern IS NULL
            OR p.title ILIKE v_pattern ESCAPE E'\\'
            OR p.search_text ILIKE v_pattern ESCAPE E'\\')
       AND (p_notebook_id IS NULL OR p.notebook_id = p_notebook_id)
       AND (p_section_id IS NULL OR p.section_id = p_section_id)
       AND (v_category IS NULL
            OR public.notes_category_matches(p.categories, v_category))
       AND (v_after_ts IS NULL
            OR (p.updated_at, p.id) < (v_after_ts, v_after_id))
     ORDER BY p.updated_at DESC, p.id DESC
     LIMIT v_limit + 1
  ), numbered AS (
    SELECT updated_at, id, item,
           row_number() OVER (ORDER BY updated_at DESC, id DESC) AS rn,
           count(*) OVER () AS total
      FROM matched
  )
  SELECT COALESCE((
    SELECT jsonb_agg(item ORDER BY updated_at DESC, id DESC)
      FROM numbered WHERE rn <= v_limit
  ), '[]'::jsonb),
  CASE WHEN COALESCE((SELECT max(total) FROM numbered), 0) > v_limit THEN
    (SELECT 'v1|' || public.notes_iso_utc(updated_at) || '|' || id::text
       FROM numbered WHERE rn = v_limit)
  END
  INTO v_items, v_next;

  RETURN jsonb_build_object('items', v_items)
         || CASE WHEN v_next IS NOT NULL
                 THEN jsonb_build_object('nextCursor', v_next)
                 ELSE '{}'::jsonb END;
END;
$$;

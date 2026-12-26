-- notes_helpers.sql — Notes domain helpers (E03 / #999).
--
-- Canonical content v1 validation + search_text derivation, category/title/color
-- normalization, the closed audit action catalogue, and the two ARCH-018
-- FORCE-RLS scope helpers for the `notes` domain:
--   * notes_account_active(bigint)            -> 'active' | NULL
--   * notes_notebook_role(bigint, uuid)       -> 'owner' | 'editor' | 'viewer' | NULL
--
-- Both scope helpers are worker-owned SECURITY DEFINER STABLE with pinned
-- search_path (`pg_catalog, public`), no PUBLIC EXECUTE, and explicit EXECUTE
-- grants for setjoin_app + setjoin_worker. They never consult notes_* tables
-- from a policy recursively: notes_notebook_role alone reads notes_notebooks.

-- Closed audit action catalogue. notes_audit_write rejects any action outside
-- this closed set; the Rust domain mirrors this list in `notes::AUDIT_ACTIONS`.
CREATE OR REPLACE FUNCTION public.notes_audit_actions()
RETURNS text[]
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT ARRAY[
    'notebook.create',
    'notebook.rename',
    'notebook.delete',
    'section.create',
    'section.rename',
    'section.delete',
    'page.create',
    'page.save',
    'page.conflict_copy',
    'page.move',
    'page.copy',
    'page.delete',
    'page.mail_ref_attach',
    'page.mail_ref_detach',
    'notebook.shared_create',
    'member.set',
    'member.revoke',
    'page.share_copy',
    'page.create_attached',
    'attachment.add',
    'attachment.remove',
    'attachment.download',
    'import.batch_create',
    'import.batch_run',
    'import.batch_cancel',
    'import.item_correct',
    'import.item_resolve'
  ]::text[]
$$;

-- Account-level active fact for Notes. Missing users.enabled, a guest account,
-- a missing/disabled feature.notes toggle row, or a missing/disabled explicit
-- user_app_entitlements(app='notes') row all fail closed to NULL. This function
-- never depends on the legacy COALESCE(..., TRUE) default-allow behaviour.
CREATE OR REPLACE FUNCTION public.notes_account_active(p_user_id BIGINT)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT public.notes_account_active_internal(p_user_id)
   WHERE p_user_id IS NOT NULL AND
     (p_user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
      OR public.rls_caller_is_privileged())
$$;

-- Single authorisation seam for notes_notebooks/notes_sections/notes_pages.
CREATE OR REPLACE FUNCTION public.notes_notebook_role(
  p_user_id     BIGINT,
  p_notebook_id UUID
)
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN CASE
    WHEN p_user_id IS NULL OR p_notebook_id IS NULL THEN NULL
    WHEN public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN NULL
    WHEN EXISTS (
      SELECT 1 FROM public.notes_notebooks n
       WHERE n.id = p_notebook_id
         AND n.owner_user_id = p_user_id
    ) THEN 'owner'
    ELSE (
      SELECT m.role
        FROM public.notes_notebook_members m
        JOIN public.notes_notebooks n ON n.id = m.notebook_id
       WHERE m.member_user_id = p_user_id AND m.notebook_id = p_notebook_id
         AND n.is_shared AND n.kind = 'standard'
         AND public.notes_account_active_internal(n.owner_user_id) = 'active'
    )
  END;
END;
$$;

REVOKE ALL ON FUNCTION public.notes_account_active(BIGINT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.notes_notebook_role(BIGINT, UUID) FROM PUBLIC;
DO $notes_scope_ownership$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.notes_account_active(BIGINT) OWNER TO setjoin_worker;
  ALTER FUNCTION public.notes_notebook_role(BIGINT, UUID) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$notes_scope_ownership$;
GRANT EXECUTE ON FUNCTION public.notes_account_active(BIGINT) TO setjoin_app, setjoin_worker;
GRANT EXECUTE ON FUNCTION public.notes_notebook_role(BIGINT, UUID) TO setjoin_app, setjoin_worker;

-- Category normalization: NFC + trim + collapse internal whitespace + drop
-- empty + case-insensitive dedupe preserving the first display spelling, capped
-- at 20 entries of at most 64 characters. Shared by E01 quick-list filtering.
CREATE OR REPLACE FUNCTION public.notes_category_normalize_one(p_raw text)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_norm text;
BEGIN
  IF p_raw IS NULL THEN
    RETURN NULL;
  END IF;
  v_norm := btrim(regexp_replace(normalize(p_raw, NFC), E'[ \t\r\n\f\013]+', ' ', 'g'), E' \t\r\n\f\013');
  IF v_norm = '' THEN
    RETURN NULL;
  END IF;
  IF char_length(v_norm) > 64 THEN
    RAISE EXCEPTION 'notes category is too long'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_category"}';
  END IF;
  RETURN v_norm;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_categories_normalize(p_categories text[])
RETURNS text[]
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_out  text[] := ARRAY[]::text[];
  v_seen text[] := ARRAY[]::text[];
  v_raw  text;
  v_norm text;
  v_idx  integer;
BEGIN
  IF p_categories IS NULL THEN
    RETURN ARRAY[]::text[];
  END IF;
  IF array_ndims(p_categories) > 1 THEN
    RAISE EXCEPTION 'notes categories must be a one-dimensional list'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_category"}';
  END IF;
  IF COALESCE(cardinality(p_categories), 0) > 20 THEN
    RAISE EXCEPTION 'notes categories exceed the limit of 20'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_category"}';
  END IF;
  FOR v_idx IN 1 .. COALESCE(cardinality(p_categories), 0) LOOP
    v_raw := p_categories[v_idx];
    IF v_raw IS NULL THEN
      RAISE EXCEPTION 'notes category must not be null'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_category"}';
    END IF;
    v_norm := public.notes_category_normalize_one(v_raw);
    CONTINUE WHEN v_norm IS NULL;
    IF NOT (lower(v_norm) = ANY(v_seen)) THEN
      IF cardinality(v_out) >= 20 THEN
        RAISE EXCEPTION 'notes categories exceed the limit of 20'
          USING ERRCODE = 'BZ335',
                HINT = '{"type":"invalidArguments","slug":"notes_invalid_category"}';
      END IF;
      v_out := array_append(v_out, v_norm);
      v_seen := array_append(v_seen, lower(v_norm));
    END IF;
  END LOOP;
  RETURN v_out;
END;
$$;

-- Pure state-invariant predicate for the notes_pages.categories CHECK.
CREATE OR REPLACE FUNCTION public.notes_categories_valid(p_categories text[])
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_seen text[] := ARRAY[]::text[];
  v_raw  text;
  v_norm text;
  v_idx  integer;
BEGIN
  IF p_categories IS NULL THEN
    RETURN TRUE;
  END IF;
  IF array_ndims(p_categories) > 1 THEN
    RETURN FALSE;
  END IF;
  IF cardinality(p_categories) > 20 THEN
    RETURN FALSE;
  END IF;
  FOR v_idx IN 1 .. COALESCE(cardinality(p_categories), 0) LOOP
    v_raw := p_categories[v_idx];
    IF v_raw IS NULL OR char_length(v_raw) > 64 OR v_raw = '' THEN
      RETURN FALSE;
    END IF;
    v_norm := btrim(regexp_replace(normalize(v_raw, NFC), E'[ \t\r\n\f\013]+', ' ', 'g'), E' \t\r\n\f\013');
    IF v_norm <> v_raw OR lower(v_norm) = ANY(v_seen) THEN
      RETURN FALSE;
    END IF;
    v_seen := array_append(v_seen, lower(v_norm));
  END LOOP;
  RETURN TRUE;
END;
$$;

-- Shared category match rule (case-insensitive against normalized stored tags).
CREATE OR REPLACE FUNCTION public.notes_category_matches(
  p_categories text[],
  p_category   text
)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT CASE
    WHEN p_category IS NULL OR btrim(p_category, E' \t\r\n\f\013') = '' THEN TRUE
    WHEN p_categories IS NULL THEN FALSE
    ELSE EXISTS (
      SELECT 1
        FROM unnest(p_categories) AS c(value)
       WHERE lower(c.value) = lower(
               btrim(regexp_replace(normalize(btrim(p_category, E' \t\r\n\f\013'), NFC), E'[ \t\r\n\f\013]+', ' ', 'g'), E' \t\r\n\f\013')
             )
    )
  END
$$;

-- Title normalization: NFC + trim + length guard. Empty titles are legal for
-- pages (E01 quick notes compatibility); notebook/section titles reject empty.
CREATE OR REPLACE FUNCTION public.notes_title_normalize(p_title text)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_title text;
BEGIN
  IF p_title IS NULL THEN
    RAISE EXCEPTION 'notes title is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_title"}';
  END IF;
  v_title := btrim(normalize(p_title, NFC), E' \t\r\n\f\013');
  IF char_length(v_title) > 200 THEN
    RAISE EXCEPTION 'notes title exceeds 200 characters'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_title"}';
  END IF;
  RETURN v_title;
END;
$$;

-- Fixed color token palette shared with the Rust domain.
CREATE OR REPLACE FUNCTION public.notes_color_palette()
RETURNS text[]
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT ARRAY['yellow', 'green', 'blue', 'pink', 'purple', 'white']::text[]
$$;

CREATE OR REPLACE FUNCTION public.notes_color_validate(p_color text)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
AS $$
BEGIN
  IF p_color IS NULL THEN
    RETURN NULL;
  END IF;
  IF NOT (p_color = ANY(public.notes_color_palette())) THEN
    RAISE EXCEPTION 'invalid notes color token'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_color"}';
  END IF;
  RETURN p_color;
END;
$$;

-- Link href validation: no control characters, trimmed length 1..2048, no
-- protocol-relative URLs and only http/https/mailto schemes. URL values are
-- never fetched server-side and are not included in search_text.
CREATE OR REPLACE FUNCTION public.notes_link_validate(p_href text)
RETURNS void
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_trim   text;
  v_scheme text;
BEGIN
  IF p_href IS NULL OR jsonb_typeof(to_jsonb(p_href)) <> 'string' THEN
    RAISE EXCEPTION 'notes link href is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_link"}';
  END IF;
  IF p_href ~ '[[:cntrl:]]' OR p_href ~ E'[\u0080-\u009F]' THEN
    RAISE EXCEPTION 'notes link contains control characters'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_link"}';
  END IF;
  v_trim := btrim(p_href, E' \t\r\n\f\013');
  IF v_trim = '' OR char_length(v_trim) > 2048 THEN
    RAISE EXCEPTION 'notes link length is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_link"}';
  END IF;
  IF v_trim ~ E'[ \t\r\n\f\013]' THEN
    RAISE EXCEPTION 'notes link contains whitespace'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_link"}';
  END IF;
  IF left(v_trim, 2) = '//' THEN
    RAISE EXCEPTION 'protocol-relative notes links are forbidden'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_link"}';
  END IF;
  v_scheme := lower(substring(v_trim FROM '^([A-Za-z][A-Za-z0-9+.-]*):'));
  IF v_scheme IS NULL OR NOT (v_scheme = ANY(ARRAY['http', 'https', 'mailto'])) THEN
    RAISE EXCEPTION 'notes link scheme is not allowed'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_link"}';
  END IF;
  IF v_scheme IN ('http', 'https') THEN
    IF v_trim !~* '^https?://[^/]+(/.*)?$' THEN
      RAISE EXCEPTION 'notes http link is malformed'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_link"}';
    END IF;
  ELSIF length(v_trim) <= 7 THEN
    RAISE EXCEPTION 'notes mailto link is malformed'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_link"}';
  END IF;
END;
$$;

-- Canonical content v1 structural validator. Allowed nodes:
-- doc, paragraph, text, bulletList, orderedList, listItem, taskList, taskItem.
-- Marks: bold, italic, link(attrs.href). Attrs: orderedList.start,
-- taskItem.checked. Unknown nodes/attrs/marks or future schema versions fail
-- closed with BZ335; byte/node/text ceilings raise BZ336.
CREATE OR REPLACE FUNCTION public.notes_content_validate_node(
  p_node        jsonb,
  p_depth       integer,
  p_list_depth  integer,
  p_parent_kind text
)
RETURNS integer
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_type      text;
  v_key       text;
  v_child     jsonb;
  v_attr      text;
  v_count     integer := 1;
  v_list_deep integer := p_list_depth;
  v_mark      jsonb;
  v_mark_type text;
  v_mark_key  text;
  v_href      text;
  v_has_para  boolean := FALSE;
  v_start     jsonb;
  v_checked   jsonb;
BEGIN
  IF p_depth > 32 THEN
    RAISE EXCEPTION 'notes document exceeds the maximum depth'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;
  IF p_node IS NULL OR jsonb_typeof(p_node) <> 'object' THEN
    RAISE EXCEPTION 'notes document node must be an object'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;
  v_type := p_node->>'type';
  IF v_type IS NULL OR NOT (v_type = ANY(ARRAY[
    'doc', 'paragraph', 'text', 'bulletList', 'orderedList',
    'listItem', 'taskList', 'taskItem'
  ])) THEN
    RAISE EXCEPTION 'unsupported notes document node'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;

  -- Parent/child grammar.
  IF v_type = 'doc' THEN
    IF p_parent_kind IS NOT NULL THEN
      RAISE EXCEPTION 'doc must be the document root'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
  ELSIF p_parent_kind IS NULL THEN
    RAISE EXCEPTION 'document root must be doc'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  ELSIF v_type = 'text' THEN
    IF p_parent_kind NOT IN ('paragraph', 'listItem', 'taskItem') THEN
      RAISE EXCEPTION 'text node is not allowed here'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
  ELSIF v_type = 'paragraph' THEN
    IF p_parent_kind NOT IN ('doc', 'listItem', 'taskItem') THEN
      RAISE EXCEPTION 'paragraph node is not allowed here'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
  ELSIF v_type IN ('bulletList', 'orderedList') THEN
    IF p_parent_kind NOT IN ('doc', 'listItem', 'taskItem') THEN
      RAISE EXCEPTION 'list node is not allowed here'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
  ELSIF v_type = 'listItem' THEN
    IF p_parent_kind NOT IN ('bulletList', 'orderedList') THEN
      RAISE EXCEPTION 'listItem is only allowed inside a bullet/ordered list'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
  ELSIF v_type = 'taskList' THEN
    IF p_parent_kind NOT IN ('doc', 'listItem', 'taskItem') THEN
      RAISE EXCEPTION 'taskList node is not allowed here'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
  ELSIF v_type = 'taskItem' THEN
    IF p_parent_kind IS DISTINCT FROM 'taskList' THEN
      RAISE EXCEPTION 'taskItem is only allowed inside a taskList'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
  END IF;

  IF v_type IN ('bulletList', 'orderedList', 'taskList') THEN
    v_list_deep := p_list_depth + 1;
    IF v_list_deep > 8 THEN
      RAISE EXCEPTION 'notes list nesting exceeds 8'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
  END IF;

  -- Attribute / mark whitelist.
  FOR v_key IN SELECT jsonb_object_keys(p_node) LOOP
    IF v_key NOT IN ('type', 'attrs', 'content', 'marks', 'text') THEN
      RAISE EXCEPTION 'unknown notes node property'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
    IF v_key = 'attrs' AND v_type NOT IN ('orderedList', 'taskItem') THEN
      RAISE EXCEPTION 'notes node does not allow attrs'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
    IF v_key = 'marks' AND v_type <> 'text' THEN
      RAISE EXCEPTION 'only text nodes may carry marks'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
    IF v_key = 'text' AND v_type <> 'text' THEN
      RAISE EXCEPTION 'only text nodes may carry text'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
    IF v_key = 'content' AND v_type = 'text' THEN
      RAISE EXCEPTION 'text nodes cannot have content'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
  END LOOP;

  IF v_type = 'text' THEN
    IF NOT (p_node ? 'text') OR jsonb_typeof(p_node->'text') <> 'string' THEN
      RAISE EXCEPTION 'text node requires a string text field'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
    IF char_length(p_node->>'text') > 20000 THEN
      RAISE EXCEPTION 'notes text node exceeds 20000 characters'
        USING ERRCODE = 'BZ336',
              HINT = '{"type":"invalidArguments","slug":"notes_document_too_large"}';
    END IF;
    IF p_node ? 'marks' THEN
      IF jsonb_typeof(p_node->'marks') <> 'array' THEN
        RAISE EXCEPTION 'text marks must be an array'
          USING ERRCODE = 'BZ335',
                HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
      END IF;
      FOR v_mark IN SELECT value FROM jsonb_array_elements(p_node->'marks') LOOP
        IF jsonb_typeof(v_mark) <> 'object' THEN
          RAISE EXCEPTION 'mark must be an object'
            USING ERRCODE = 'BZ335',
                  HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
        END IF;
        v_mark_type := v_mark->>'type';
        IF v_mark_type IS NULL OR NOT (v_mark_type = ANY(ARRAY['bold', 'italic', 'link'])) THEN
          RAISE EXCEPTION 'unsupported notes mark'
            USING ERRCODE = 'BZ335',
                  HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
        END IF;
        FOR v_mark_key IN SELECT jsonb_object_keys(v_mark) LOOP
          IF v_mark_key NOT IN ('type', 'attrs') THEN
            RAISE EXCEPTION 'unknown notes mark property'
              USING ERRCODE = 'BZ335',
                    HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
          END IF;
          IF v_mark_key = 'attrs' AND v_mark_type <> 'link' THEN
            RAISE EXCEPTION 'bold/italic marks do not accept attrs'
              USING ERRCODE = 'BZ335',
                    HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
          END IF;
        END LOOP;
        IF v_mark_type = 'link' THEN
          IF NOT (v_mark ? 'attrs') OR jsonb_typeof(v_mark->'attrs') <> 'object'
             OR NOT ((v_mark->'attrs') ? 'href')
             OR jsonb_typeof(v_mark->'attrs'->'href') <> 'string' THEN
            RAISE EXCEPTION 'link mark requires string href'
              USING ERRCODE = 'BZ335',
                    HINT = '{"type":"invalidArguments","slug":"notes_invalid_link"}';
          END IF;
          FOR v_mark_key IN SELECT jsonb_object_keys(v_mark->'attrs') LOOP
            IF v_mark_key <> 'href' THEN
              RAISE EXCEPTION 'unknown notes link mark attribute'
                USING ERRCODE = 'BZ335',
                      HINT = '{"type":"invalidArguments","slug":"notes_invalid_link"}';
            END IF;
          END LOOP;
          v_href := v_mark->'attrs'->>'href';
          PERFORM public.notes_link_validate(v_href);
        ELSIF v_mark ? 'attrs' AND jsonb_typeof(v_mark->'attrs') <> 'object' THEN
          RAISE EXCEPTION 'mark attrs must be an object'
            USING ERRCODE = 'BZ335',
                  HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
        END IF;
      END LOOP;
    END IF;
  END IF;

  IF v_type = 'orderedList' AND p_node ? 'attrs' THEN
    IF jsonb_typeof(p_node->'attrs') <> 'object' THEN
      RAISE EXCEPTION 'orderedList attrs must be an object'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
    FOR v_attr IN SELECT jsonb_object_keys(p_node->'attrs') LOOP
      IF v_attr <> 'start' THEN
        RAISE EXCEPTION 'unknown orderedList attribute'
          USING ERRCODE = 'BZ335',
                HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
      END IF;
    END LOOP;
    IF (p_node->'attrs') ? 'start' THEN
      v_start := p_node->'attrs'->'start';
      IF jsonb_typeof(v_start) <> 'number'
         OR (v_start::text) !~ '^[0-9]+$'
         OR (v_start::text)::numeric < 1
         OR (v_start::text)::numeric > 1000000 THEN
        RAISE EXCEPTION 'orderedList start must be a positive integer'
          USING ERRCODE = 'BZ335',
                HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
      END IF;
    END IF;
  END IF;

  IF v_type = 'taskItem' AND p_node ? 'attrs' THEN
    IF jsonb_typeof(p_node->'attrs') <> 'object' THEN
      RAISE EXCEPTION 'taskItem attrs must be an object'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
    FOR v_attr IN SELECT jsonb_object_keys(p_node->'attrs') LOOP
      IF v_attr <> 'checked' THEN
        RAISE EXCEPTION 'unknown taskItem attribute'
          USING ERRCODE = 'BZ335',
                HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
      END IF;
    END LOOP;
    IF (p_node->'attrs') ? 'checked' THEN
      v_checked := p_node->'attrs'->'checked';
      IF jsonb_typeof(v_checked) <> 'boolean' THEN
        RAISE EXCEPTION 'taskItem checked must be boolean'
          USING ERRCODE = 'BZ335',
                HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
      END IF;
    END IF;
  END IF;

  IF p_node ? 'content' THEN
    IF jsonb_typeof(p_node->'content') <> 'array' THEN
      RAISE EXCEPTION 'notes node content must be an array'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
    END IF;
    FOR v_child IN SELECT value FROM jsonb_array_elements(p_node->'content') LOOP
      IF v_type IN ('bulletList', 'orderedList') THEN
        IF v_child->>'type' IS DISTINCT FROM 'listItem' THEN
          RAISE EXCEPTION 'ordered/bullet lists may only contain listItem'
            USING ERRCODE = 'BZ335',
                  HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
        END IF;
      ELSIF v_type = 'taskList' THEN
        IF v_child->>'type' IS DISTINCT FROM 'taskItem' THEN
          RAISE EXCEPTION 'taskList may only contain taskItem'
            USING ERRCODE = 'BZ335',
                  HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
        END IF;
      ELSIF v_type = 'paragraph' THEN
        IF v_child->>'type' IS DISTINCT FROM 'text' THEN
          RAISE EXCEPTION 'paragraph may only contain text'
            USING ERRCODE = 'BZ335',
                  HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
        END IF;
      ELSIF v_type = 'doc' THEN
        IF v_child->>'type' NOT IN ('paragraph', 'bulletList', 'orderedList', 'taskList') THEN
          RAISE EXCEPTION 'doc may only contain block nodes'
            USING ERRCODE = 'BZ335',
                  HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
        END IF;
      END IF;
      IF v_child->>'type' = 'paragraph' THEN
        v_has_para := TRUE;
      END IF;
      v_count := v_count + public.notes_content_validate_node(
        v_child, p_depth + 1, v_list_deep, v_type
      );
      IF v_count > 2000 THEN
        RAISE EXCEPTION 'notes document exceeds 2000 nodes'
          USING ERRCODE = 'BZ336',
                HINT = '{"type":"invalidArguments","slug":"notes_document_too_large"}';
      END IF;
    END LOOP;
  END IF;

  IF v_type = 'doc' AND NOT (p_node ? 'content') THEN
    RAISE EXCEPTION 'doc requires a content array'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;
  IF v_type IN ('listItem', 'taskItem') AND NOT v_has_para THEN
    RAISE EXCEPTION 'list items require at least one paragraph'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;

  RETURN v_count;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_content_validate(p_content jsonb)
RETURNS void
LANGUAGE plpgsql
IMMUTABLE
AS $$
BEGIN
  IF p_content IS NULL OR jsonb_typeof(p_content) <> 'object' THEN
    RAISE EXCEPTION 'notes document must be a JSON object'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;
  IF octet_length(p_content::text) > 262144 THEN
    RAISE EXCEPTION 'notes document exceeds 256 KiB'
      USING ERRCODE = 'BZ336',
            HINT = '{"type":"invalidArguments","slug":"notes_document_too_large"}';
  END IF;
  PERFORM public.notes_content_validate_node(p_content, 1, 0, NULL);
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_content_collect_text(p_node jsonb)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_type text;
  v_out  text := '';
  v_item jsonb;
BEGIN
  IF p_node IS NULL OR jsonb_typeof(p_node) <> 'object' THEN
    RETURN '';
  END IF;
  v_type := p_node->>'type';
  IF v_type = 'text' THEN
    RETURN COALESCE(p_node->>'text', '');
  END IF;
  IF p_node ? 'content' AND jsonb_typeof(p_node->'content') = 'array' THEN
    FOR v_item IN SELECT value FROM jsonb_array_elements(p_node->'content') LOOP
      v_out := v_out || public.notes_content_collect_text(v_item);
    END LOOP;
  END IF;
  IF v_type IN ('paragraph', 'listItem', 'taskItem') THEN
    v_out := v_out || E'\n';
  END IF;
  RETURN v_out;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_content_search_text(p_content jsonb)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_raw  text;
  v_norm text;
BEGIN
  v_raw := public.notes_content_collect_text(p_content);
  v_norm := btrim(regexp_replace(v_raw, E'[ \t\r\n\f\013]+', ' ', 'g'), E' \t\r\n\f\013');
  IF octet_length(v_norm) > 65536 THEN
    RAISE EXCEPTION 'notes search text exceeds 64 KiB'
      USING ERRCODE = 'BZ336',
            HINT = '{"type":"invalidArguments","slug":"notes_document_too_large"}';
  END IF;
  RETURN v_norm;
END;
$$;

-- Escape a search query as a literal ILIKE pattern (%, _ and \ are literal).
CREATE OR REPLACE FUNCTION public.notes_like_pattern(p_q text)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_q text;
BEGIN
  IF p_q IS NULL THEN
    RETURN NULL;
  END IF;
  v_q := btrim(p_q, E' \t\r\n\f\013');
  v_q := replace(v_q, E'\\', E'\\\\');
  v_q := replace(v_q, '%', '\%');
  v_q := replace(v_q, '_', '\_');
  RETURN '%' || v_q || '%';
END;
$$;

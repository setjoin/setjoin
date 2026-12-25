-- V012 (#999 E03): Notes notebooks, sections, pages, receipts and append-only
-- audit log. Apply once through the direct migration runner in its transaction.
--
-- Scope:
--   * notes_notebooks / notes_sections / notes_pages / notes_operation_receipts /
--     notes_audit_log with FORCE ROW LEVEL SECURITY and explicit ownership.
--   * notes_account_active + notes_notebook_role ARCH-018 scope helpers and the
--     worker-owned notes_audit_write append helper (plan P1-1 option A).
--   * Canonical content v1 codec, category/title/color normalization, same-source
--     PostgreSQL search, optimistic concurrency + conflict copy + idempotency
--     receipts, quick-notes ensure/create seam, worker-only 30-day prune and
--     notes_purge_user account-erasure path.
--   * feature.notes registry projection (explicit false row, new digest,
--     classifier) and fail-closed notes entitlement branch.
--
-- No existing V001 baseline bytes or V002..V011 migrations are modified.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V012 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
        RAISE EXCEPTION 'V012 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V012 requires the owned standard V011 prefix';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app')
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V012 isolated runtime roles required';
    END IF;
    IF to_regclass('public.notes_notebooks') IS NOT NULL
       OR to_regclass('public.notes_sections') IS NOT NULL
       OR to_regclass('public.notes_pages') IS NOT NULL
       OR to_regclass('public.notes_operation_receipts') IS NOT NULL
       OR to_regclass('public.notes_audit_log') IS NOT NULL
       OR to_regprocedure('public.notes_notebook_role(bigint,uuid)') IS NOT NULL THEN
        RAISE EXCEPTION 'V012 notes objects already present';
    END IF;
    IF current_user <> 'setjoin_owner' THEN
        IF (SELECT count(*) FROM pg_catalog.pg_class
            WHERE oid IN ('public.users'::regclass, 'public.mailboxes'::regclass)
              AND relkind IN ('r', 'p') AND relowner = v_owner) <> 2 THEN
            RAISE EXCEPTION 'V012 fresh owned catalog required';
        END IF;
        IF pg_catalog.row_security_active('public.users'::regclass)
           OR pg_catalog.row_security_active('public.mailboxes'::regclass) THEN
            RAISE EXCEPTION 'V012 unrestricted bootstrap visibility required';
        END IF;
        IF EXISTS (SELECT 1 FROM public.users) OR EXISTS (SELECT 1 FROM public.mailboxes) THEN
            RAISE EXCEPTION 'V012 empty bootstrap required';
        END IF;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                        WHERE oid = v_owner AND rolcanlogin
                          AND NOT (rolsuper OR rolbypassrls OR rolcreatedb)) THEN
            RAISE EXCEPTION 'V012 isolated migration owner required';
        END IF;
    END IF;
END;
$preflight$;

-- ---------------------------------------------------------------------------
-- Tables, FKs, constraints, indexes and RLS enable/force posture.
-- Function-dependent CHECKs (categories/color) are added after the codec
-- functions are created below.
-- ---------------------------------------------------------------------------
CREATE TABLE public.notes_notebooks (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    owner_user_id BIGINT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'standard',
    title TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT notes_notebooks_pkey PRIMARY KEY (id),
    CONSTRAINT notes_notebooks_owner_fk FOREIGN KEY (owner_user_id)
        REFERENCES public.users(id) ON DELETE RESTRICT,
    CONSTRAINT notes_notebooks_kind_check CHECK (kind IN ('standard', 'quick_notes')),
    CONSTRAINT notes_notebooks_title_check CHECK (char_length(title) BETWEEN 1 AND 200)
);
CREATE UNIQUE INDEX notes_notebooks_one_quick ON public.notes_notebooks (owner_user_id)
    WHERE kind = 'quick_notes';
CREATE INDEX notes_notebooks_owner_idx ON public.notes_notebooks (owner_user_id);
ALTER TABLE public.notes_notebooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_notebooks FORCE ROW LEVEL SECURITY;

CREATE TABLE public.notes_sections (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    notebook_id UUID NOT NULL,
    title TEXT NOT NULL,
    position BIGINT NOT NULL DEFAULT 0,
    is_default BOOLEAN NOT NULL DEFAULT false,
    tree_version BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT notes_sections_pkey PRIMARY KEY (id),
    CONSTRAINT notes_sections_id_notebook_key UNIQUE (id, notebook_id),
    CONSTRAINT notes_sections_notebook_position_key UNIQUE (notebook_id, position),
    CONSTRAINT notes_sections_notebook_fk FOREIGN KEY (notebook_id)
        REFERENCES public.notes_notebooks(id) ON DELETE RESTRICT,
    CONSTRAINT notes_sections_title_check CHECK (char_length(title) BETWEEN 1 AND 200),
    CONSTRAINT notes_sections_position_check CHECK (position >= 0),
    CONSTRAINT notes_sections_tree_version_check CHECK (tree_version >= 0)
);
CREATE UNIQUE INDEX notes_sections_one_default ON public.notes_sections (notebook_id)
    WHERE is_default;
ALTER TABLE public.notes_sections ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_sections FORCE ROW LEVEL SECURITY;

CREATE TABLE public.notes_pages (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    owner_user_id BIGINT NOT NULL,
    notebook_id UUID NOT NULL,
    section_id UUID NOT NULL,
    parent_page_id UUID,
    position BIGINT NOT NULL DEFAULT 0,
    title TEXT NOT NULL DEFAULT '',
    content JSONB NOT NULL DEFAULT '{"type":"doc","content":[]}'::jsonb,
    content_schema_version SMALLINT NOT NULL DEFAULT 1,
    search_text TEXT NOT NULL DEFAULT '',
    revision BIGINT NOT NULL DEFAULT 1,
    categories TEXT[] NOT NULL DEFAULT ARRAY[]::text[],
    color TEXT,
    conflict_of_page_id UUID,
    conflict_base_revision BIGINT,
    copied_from_page_id UUID,
    updated_by_user_id BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT notes_pages_pkey PRIMARY KEY (id),
    CONSTRAINT notes_pages_id_section_key UNIQUE (id, section_id),
    CONSTRAINT notes_pages_id_notebook_key UNIQUE (id, notebook_id),
    CONSTRAINT notes_pages_id_owner_key UNIQUE (id, owner_user_id),
    CONSTRAINT notes_pages_scope_position_key UNIQUE NULLS NOT DISTINCT
        (section_id, parent_page_id, position) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT notes_pages_owner_fk FOREIGN KEY (owner_user_id)
        REFERENCES public.users(id) ON DELETE RESTRICT,
    CONSTRAINT notes_pages_section_fk FOREIGN KEY (section_id, notebook_id)
        REFERENCES public.notes_sections(id, notebook_id) ON DELETE RESTRICT,
    CONSTRAINT notes_pages_parent_fk FOREIGN KEY (parent_page_id, section_id)
        REFERENCES public.notes_pages(id, section_id)
        ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT notes_pages_conflict_fk FOREIGN KEY (conflict_of_page_id, notebook_id)
        REFERENCES public.notes_pages(id, notebook_id)
        ON DELETE SET NULL (conflict_of_page_id),
    CONSTRAINT notes_pages_copied_fk FOREIGN KEY (copied_from_page_id, owner_user_id)
        REFERENCES public.notes_pages(id, owner_user_id)
        ON DELETE SET NULL (copied_from_page_id),
    CONSTRAINT notes_pages_updated_by_fk FOREIGN KEY (updated_by_user_id)
        REFERENCES public.users(id) ON DELETE SET NULL,
    CONSTRAINT notes_pages_parent_self_check CHECK (parent_page_id IS DISTINCT FROM id),
    CONSTRAINT notes_pages_title_check CHECK (char_length(title) <= 200),
    CONSTRAINT notes_pages_position_check CHECK (position >= 0),
    CONSTRAINT notes_pages_revision_check CHECK (revision >= 1),
    CONSTRAINT notes_pages_schema_version_check CHECK (content_schema_version = 1),
    CONSTRAINT notes_pages_content_object_check CHECK (jsonb_typeof(content) = 'object'),
    CONSTRAINT notes_pages_search_text_check CHECK (octet_length(search_text) <= 65536),
    CONSTRAINT notes_pages_categories_count_check CHECK (cardinality(categories) <= 20),
    CONSTRAINT notes_pages_conflict_pair_check CHECK (
        (conflict_of_page_id IS NULL) = (conflict_base_revision IS NULL)
    ),
    CONSTRAINT notes_pages_conflict_base_check CHECK (
        conflict_base_revision IS NULL OR conflict_base_revision >= 1
    )
);
CREATE INDEX notes_pages_section_notebook_idx ON public.notes_pages (section_id, notebook_id);
CREATE INDEX notes_pages_owner_idx ON public.notes_pages (owner_user_id);
CREATE INDEX notes_pages_parent_section_idx ON public.notes_pages (parent_page_id, section_id);
CREATE INDEX notes_pages_conflict_idx ON public.notes_pages (conflict_of_page_id, notebook_id);
CREATE INDEX notes_pages_copied_idx ON public.notes_pages (copied_from_page_id, owner_user_id);
CREATE INDEX notes_pages_updated_by_idx ON public.notes_pages (updated_by_user_id);
CREATE INDEX notes_pages_title_trgm_idx ON public.notes_pages USING gin (title gin_trgm_ops);
CREATE INDEX notes_pages_search_trgm_idx ON public.notes_pages USING gin (search_text gin_trgm_ops);
ALTER TABLE public.notes_pages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_pages FORCE ROW LEVEL SECURITY;

CREATE TABLE public.notes_operation_receipts (
    owner_user_id BIGINT NOT NULL,
    operation_id UUID NOT NULL,
    operation_kind TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    result_outcome TEXT NOT NULL,
    result_page_id UUID,
    result_revision BIGINT,
    result_current_revision BIGINT,
    result_conflict_page_id UUID,
    result_conflict_revision BIGINT,
    result_notebook_id UUID,
    result_section_id UUID,
    result_parent_page_id UUID,
    result_position BIGINT,
    result_deleted_count BIGINT,
    result_source_tree_version BIGINT,
    result_target_tree_version BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT notes_operation_receipts_pkey PRIMARY KEY (owner_user_id, operation_id),
    CONSTRAINT notes_operation_receipts_owner_fk FOREIGN KEY (owner_user_id)
        REFERENCES public.users(id) ON DELETE RESTRICT,
    CONSTRAINT notes_operation_receipts_kind_check CHECK (operation_kind IN (
        'notebook_create', 'notebook_rename', 'notebook_delete',
        'section_create', 'section_rename', 'section_delete',
        'page_create', 'page_save', 'page_move', 'page_copy', 'page_delete',
        'quick_page_create'
    )),
    CONSTRAINT notes_operation_receipts_digest_check CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT notes_operation_receipts_outcome_check CHECK (result_outcome IN (
        'created', 'renamed', 'deleted', 'saved', 'unchanged', 'moved', 'copied', 'conflict_copy'
    )),
    CONSTRAINT notes_operation_receipts_revision_check CHECK (
        result_revision IS NULL OR result_revision >= 1
    ),
    CONSTRAINT notes_operation_receipts_current_revision_check CHECK (
        result_current_revision IS NULL OR result_current_revision >= 1
    ),
    CONSTRAINT notes_operation_receipts_conflict_revision_check CHECK (
        result_conflict_revision IS NULL OR result_conflict_revision >= 1
    ),
    CONSTRAINT notes_operation_receipts_position_check CHECK (
        result_position IS NULL OR result_position >= 0
    ),
    CONSTRAINT notes_operation_receipts_deleted_count_check CHECK (
        result_deleted_count IS NULL OR result_deleted_count >= 0
    )
);
CREATE INDEX notes_operation_receipts_created_idx
    ON public.notes_operation_receipts (created_at, owner_user_id, operation_id);
ALTER TABLE public.notes_operation_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_operation_receipts FORCE ROW LEVEL SECURITY;

CREATE TABLE public.notes_audit_log (
    id BIGINT GENERATED ALWAYS AS IDENTITY,
    notebook_id UUID,
    actor_user_id BIGINT,
    action TEXT NOT NULL,
    target_type TEXT,
    target_id UUID,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    request_id TEXT,
    operation_id UUID,
    outcome TEXT,
    ip INET,
    CONSTRAINT notes_audit_log_pkey PRIMARY KEY (id),
    CONSTRAINT notes_audit_log_action_check CHECK (char_length(action) BETWEEN 1 AND 64),
    CONSTRAINT notes_audit_log_target_check CHECK (
        target_type IS NULL OR target_type IN ('notebook', 'section', 'page')
    ),
    CONSTRAINT notes_audit_log_outcome_check CHECK (
        outcome IS NULL OR char_length(outcome) BETWEEN 1 AND 32
    )
);
CREATE INDEX notes_audit_log_notebook_idx
    ON public.notes_audit_log (notebook_id, occurred_at);
CREATE INDEX notes_audit_log_actor_idx
    ON public.notes_audit_log (actor_user_id, occurred_at);
ALTER TABLE public.notes_audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_audit_log FORCE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------
-- Embedded PL/pgSQL reducer and helper definitions (also replayed from
-- sql/reducers/notes_*.sql; changed existing reducers are delivered here so
-- upgrades pick up the erasure/entitlement wiring).
-- ---------------------------------------------------------------------------
-- ---- embedded from sql/reducers/notes_helpers.sql ----
-- notes_helpers.sql — Notes domain helpers (E03 / #999).
--
-- Canonical content v1 validation + search_text derivation, category/title/color
-- normalization, the closed audit action catalogue, and the two ARCH-018
-- FORCE-RLS scope helpers for the `notes` domain:
--   * notes_account_active(bigint)            -> 'active' | NULL
--   * notes_notebook_role(bigint, uuid)       -> 'owner' | NULL (E04 extends body)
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
    'page.delete'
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
  SELECT CASE
    WHEN p_user_id IS NULL THEN NULL
    WHEN NOT EXISTS (
      SELECT 1 FROM public.users u
       WHERE u.id = p_user_id AND u.enabled
    ) THEN NULL
    WHEN EXISTS (
      SELECT 1 FROM public.guest_accounts g WHERE g.user_id = p_user_id
    ) THEN NULL
    WHEN NOT EXISTS (
      SELECT 1 FROM public.feature_toggles ft
       WHERE ft.key = 'feature.notes' AND ft.enabled
    ) THEN NULL
    WHEN NOT EXISTS (
      SELECT 1 FROM public.user_app_entitlements e
       WHERE e.user_id = p_user_id AND e.app = 'notes' AND e.enabled
    ) THEN NULL
    ELSE 'active'
  END
$$;

-- Single authorisation seam for notes_notebooks/notes_sections/notes_pages.
-- Returns 'owner' for the notebook owner, 'editor'/'viewer' are reserved for
-- E04 membership rows, and NULL for any inactive/non-member actor. Quick
-- notebooks are always owner-only and never become shareable in E04.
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
    ELSE NULL
  END;
END;
$$;

REVOKE ALL ON FUNCTION public.notes_account_active(BIGINT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.notes_notebook_role(BIGINT, UUID) FROM PUBLIC;
GRANT CREATE ON SCHEMA public TO setjoin_worker;
ALTER FUNCTION public.notes_account_active(BIGINT) OWNER TO setjoin_worker;
ALTER FUNCTION public.notes_notebook_role(BIGINT, UUID) OWNER TO setjoin_worker;
REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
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

-- ---- embedded from sql/reducers/notes_audit_write.sql ----
-- notes_audit_write.sql — worker-owned SECURITY DEFINER append helper for
-- public.notes_audit_log (E03 / #999, plan P1-1 option A).
--
-- notes_audit_log is ENABLE + FORCE RLS with ZERO policies (deny-all). The
-- application role cannot read or write the table directly; reducers call this
-- helper in the SAME transaction so audit failure rolls the business mutation
-- back. The helper accepts metadata only: never title, content, search_text,
-- query text, categories, color or mail source data. actor_user_id,
-- notebook_id and target_id intentionally carry no FK (audit outlives subjects).
-- audit: EXEMPT Notes audit sink is notes_audit_write (same transaction).
CREATE OR REPLACE FUNCTION public.notes_audit_write(
  p_actor_user_id BIGINT,
  p_notebook_id   UUID,
  p_action        TEXT,
  p_target_type   TEXT,
  p_target_id     UUID,
  p_request_id    TEXT,
  p_operation_id  UUID,
  p_outcome       TEXT,
  p_ip            INET
)
RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_id        BIGINT;
  v_actor_guc BIGINT;
  v_outcome   TEXT := COALESCE(NULLIF(btrim(p_outcome, E' \t\r\n\f\013'), ''), 'success');
BEGIN
  IF p_action IS NULL OR NOT (p_action = ANY(public.notes_audit_actions())) THEN
    RAISE EXCEPTION 'unknown notes audit action'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF p_target_type IS NOT NULL
     AND p_target_type NOT IN ('notebook', 'section', 'page') THEN
    RAISE EXCEPTION 'invalid notes audit target type'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  v_actor_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_actor_user_id IS NULL OR p_actor_user_id IS DISTINCT FROM v_actor_guc THEN
    RAISE EXCEPTION 'notes audit actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF p_ip IS NOT NULL AND current_setting('app.current_user_id', true) IS NULL THEN
    RAISE EXCEPTION 'notes audit requires authenticated context'
      USING ERRCODE = '42501';
  END IF;
  INSERT INTO public.notes_audit_log (
    notebook_id, actor_user_id, action, target_type, target_id,
    occurred_at, request_id, operation_id, outcome, ip
  ) VALUES (
    p_notebook_id, p_actor_user_id, p_action, p_target_type, p_target_id,
    now(), NULLIF(left(COALESCE(p_request_id, ''), 128), ''),
    p_operation_id, left(v_outcome, 32), p_ip
  )
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;

REVOKE ALL ON FUNCTION public.notes_audit_write(BIGINT, UUID, TEXT, TEXT, UUID, TEXT, UUID, TEXT, INET) FROM PUBLIC;
GRANT CREATE ON SCHEMA public TO setjoin_worker;
ALTER FUNCTION public.notes_audit_write(BIGINT, UUID, TEXT, TEXT, UUID, TEXT, UUID, TEXT, INET) OWNER TO setjoin_worker;
REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
GRANT EXECUTE ON FUNCTION public.notes_audit_write(BIGINT, UUID, TEXT, TEXT, UUID, TEXT, UUID, TEXT, INET) TO setjoin_app, setjoin_worker;

-- ---- embedded from sql/reducers/notes_receipts.sql ----
-- notes_receipts.sql — idempotency receipt replay helper for Notes operations.
-- Receipts store only a request digest (SHA-256 hex) and identifiers/versions:
-- never title, content, search_text, categories, color or mail source.
-- Replay rebuilds each operation's first-response JSON shape from those
-- columns (plus the current display title / copy source / conflict base while
-- the referenced row is visible) instead of dropping null or derived keys.
-- audit: EXEMPT receipt lookup is a read helper; write reducers audit separately.

CREATE OR REPLACE FUNCTION public.notes_receipt_replay(
  p_owner_user_id BIGINT,
  p_operation_id  UUID,
  p_operation_kind TEXT,
  p_request_digest TEXT
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  v_row RECORD;
  v_out jsonb;
  v_title text;
  v_copied_from uuid;
  v_conflict_base bigint;
BEGIN
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF p_request_digest IS NULL OR p_request_digest !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'notes request digest is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  SELECT * INTO v_row
    FROM public.notes_operation_receipts
   WHERE owner_user_id = p_owner_user_id
     AND operation_id = p_operation_id;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  IF v_row.operation_kind IS DISTINCT FROM p_operation_kind
     OR v_row.request_digest IS DISTINCT FROM p_request_digest THEN
    RAISE EXCEPTION 'notes idempotency key reused with different request'
      USING ERRCODE = 'BZ339',
            HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
  END IF;

  IF v_row.operation_kind IN ('notebook_create', 'notebook_rename') THEN
    SELECT n.title INTO v_title
      FROM public.notes_notebooks n
     WHERE n.id = v_row.result_notebook_id
       AND n.owner_user_id = p_owner_user_id;
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_notebook_id,
      'notebookId', v_row.result_notebook_id,
      'title', COALESCE(v_title, ''),
      'kind', 'standard'
    );
  ELSIF v_row.operation_kind = 'notebook_delete' THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_notebook_id,
      'notebookId', v_row.result_notebook_id
    );
  ELSIF v_row.operation_kind IN ('section_create', 'section_rename') THEN
    SELECT s.title INTO v_title
      FROM public.notes_sections s
      JOIN public.notes_notebooks n ON n.id = s.notebook_id
     WHERE s.id = v_row.result_section_id
       AND n.owner_user_id = p_owner_user_id;
    IF v_row.operation_kind = 'section_create' THEN
      v_out := jsonb_build_object(
        'outcome', v_row.result_outcome,
        'id', v_row.result_section_id,
        'sectionId', v_row.result_section_id,
        'notebookId', v_row.result_notebook_id,
        'title', COALESCE(v_title, ''),
        'position', v_row.result_position,
        'isDefault', false,
        'treeVersion', 0
      );
    ELSE
      v_out := jsonb_build_object(
        'outcome', v_row.result_outcome,
        'id', v_row.result_section_id,
        'sectionId', v_row.result_section_id,
        'notebookId', v_row.result_notebook_id,
        'title', COALESCE(v_title, '')
      );
    END IF;
  ELSIF v_row.operation_kind = 'section_delete' THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_section_id,
      'sectionId', v_row.result_section_id,
      'notebookId', v_row.result_notebook_id
    );
  ELSIF v_row.operation_kind IN ('page_create', 'quick_page_create') THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_page_id,
      'pageId', v_row.result_page_id,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'parentPageId', v_row.result_parent_page_id,
      'position', v_row.result_position,
      'revision', v_row.result_revision,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version
    );
  ELSIF v_row.operation_kind = 'page_save' THEN
    IF v_row.result_outcome = 'conflict_copy' THEN
      SELECT p.conflict_base_revision INTO v_conflict_base
        FROM public.notes_pages p
       WHERE p.id = v_row.result_conflict_page_id
         AND p.owner_user_id = p_owner_user_id;
      v_out := jsonb_build_object(
        'outcome', v_row.result_outcome,
        'pageId', v_row.result_page_id,
        'currentRevision', v_row.result_current_revision,
        'conflictCopyId', v_row.result_conflict_page_id,
        'conflictCopyRevision', v_row.result_conflict_revision,
        'conflictOfPageId', v_row.result_page_id,
        'revision', v_row.result_revision,
        'updatedAt', public.notes_iso_utc(v_row.created_at),
        'sectionId', v_row.result_section_id,
        'notebookId', v_row.result_notebook_id,
        'parentPageId', v_row.result_parent_page_id,
        'position', v_row.result_position,
        'sourceTreeVersion', v_row.result_source_tree_version,
        'targetTreeVersion', v_row.result_target_tree_version
      ) || CASE WHEN v_conflict_base IS NOT NULL
                THEN jsonb_build_object('conflictBaseRevision', v_conflict_base)
                ELSE '{}'::jsonb END;
    ELSE
      v_out := jsonb_build_object(
        'outcome', v_row.result_outcome,
        'pageId', v_row.result_page_id,
        'revision', v_row.result_revision,
        'updatedAt', CASE WHEN v_row.result_outcome = 'saved'
                          THEN public.notes_iso_utc(v_row.created_at)
                          ELSE COALESCE(
                            (SELECT public.notes_iso_utc(p.updated_at)
                               FROM public.notes_pages p
                              WHERE p.id = v_row.result_page_id
                                AND p.owner_user_id = p_owner_user_id),
                            public.notes_iso_utc(v_row.created_at))
                     END,
        'sourceTreeVersion', v_row.result_source_tree_version,
        'targetTreeVersion', v_row.result_target_tree_version,
        'sectionId', v_row.result_section_id,
        'notebookId', v_row.result_notebook_id,
        'parentPageId', v_row.result_parent_page_id,
        'position', v_row.result_position
      );
    END IF;
  ELSIF v_row.operation_kind = 'page_move' THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'pageId', v_row.result_page_id,
      'revision', v_row.result_revision,
      'sectionId', v_row.result_section_id,
      'notebookId', v_row.result_notebook_id,
      'parentPageId', v_row.result_parent_page_id,
      'position', v_row.result_position,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version
    );
  ELSIF v_row.operation_kind = 'page_copy' THEN
    SELECT p.copied_from_page_id INTO v_copied_from
      FROM public.notes_pages p
     WHERE p.id = v_row.result_page_id
       AND p.owner_user_id = p_owner_user_id;
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_page_id,
      'pageId', v_row.result_page_id,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'parentPageId', v_row.result_parent_page_id,
      'position', v_row.result_position,
      'revision', v_row.result_revision,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version
    ) || CASE WHEN v_copied_from IS NOT NULL
              THEN jsonb_build_object('copiedFromPageId', v_copied_from)
              ELSE '{}'::jsonb END;
  ELSIF v_row.operation_kind = 'page_delete' THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'pageId', v_row.result_page_id,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'deletedCount', v_row.result_deleted_count,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version
    );
  ELSE
    v_out := jsonb_strip_nulls(jsonb_build_object(
      'outcome', v_row.result_outcome,
      'pageId', v_row.result_page_id,
      'revision', v_row.result_revision,
      'currentRevision', v_row.result_current_revision,
      'conflictCopyId', v_row.result_conflict_page_id,
      'conflictCopyRevision', v_row.result_conflict_revision,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version,
      'parentPageId', v_row.result_parent_page_id,
      'position', v_row.result_position,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'deletedCount', v_row.result_deleted_count,
      'id', COALESCE(v_row.result_page_id, v_row.result_section_id, v_row.result_notebook_id)
    ));
  END IF;
  RETURN v_out;
END;
$$;

-- ---- embedded from sql/reducers/notes_tree.sql ----
-- notes_tree.sql — read projections for notebooks tree and page detail (E03).
-- SECURITY INVOKER + explicit notes_notebook_role predicates alongside FORCE
-- RLS. Non-owner/unknown/inactive actors observe NULL (HTTP 404) or empty lists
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
  SELECT jsonb_build_object(
    'notebook', jsonb_build_object(
      'id', n.id,
      'title', n.title,
      'kind', n.kind,
      'createdAt', public.notes_iso_utc(n.created_at),
      'updatedAt', public.notes_iso_utc(n.updated_at)
    ),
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
          'copiedFromPageId', p.copied_from_page_id,
          'updatedAt', public.notes_iso_utc(p.updated_at)
        ) ORDER BY p.position, p.id)
          FROM public.notes_pages p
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
    'copiedFromPageId', p.copied_from_page_id,
    'containerKind', n.kind
  )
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

-- ---- embedded from sql/reducers/notes_quick_notes.sql ----
-- notes_quick_notes.sql — per-user quick-notes container ensure and the quick
-- page create seam consumed by E01 (#998). Depends on migration V012 (#999).
-- No ON CONFLICT anywhere: per-user advisory xact lock serializes ensure and
-- plain INSERTs rely on the partial unique indexes only as a defensive backstop.
-- audit: EXEMPT quick page create audits through notes_audit_write in the same transaction.

CREATE OR REPLACE FUNCTION public.notes_quick_notes_ensure(p_user_id BIGINT)
RETURNS TABLE (notebook_id UUID, section_id UUID)
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc        BIGINT;
  v_notebook   UUID;
  v_section    UUID;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  -- Lock order ②: per-user quick ensure advisory lock.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes_quick_ensure:' || p_user_id::text, 0)
  );

  SELECT n.id INTO v_notebook
    FROM public.notes_notebooks n
   WHERE n.owner_user_id = p_user_id
     AND n.kind = 'quick_notes'
   FOR UPDATE;
  IF v_notebook IS NULL THEN
    INSERT INTO public.notes_notebooks (owner_user_id, kind, title)
    VALUES (p_user_id, 'quick_notes', 'Quick Notes')
    RETURNING id INTO v_notebook;
  END IF;

  -- Separate statement so the STABLE definer helper sees the notebook inserted
  -- earlier in this transaction (command counter progression).
  SELECT s.id INTO v_section
    FROM public.notes_sections s
   WHERE s.notebook_id = v_notebook
     AND s.is_default
   FOR UPDATE;
  IF v_section IS NULL THEN
    INSERT INTO public.notes_sections (notebook_id, title, position, is_default)
    VALUES (v_notebook, 'Quick Notes', 0, true)
    RETURNING id INTO v_section;
  END IF;

  RETURN QUERY SELECT v_notebook, v_section;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_quick_page_create(
  p_user_id        BIGINT,
  p_title          TEXT,
  p_content        JSONB,
  p_categories     TEXT[],
  p_color          TEXT,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc           BIGINT;
  v_replay        jsonb;
  v_notebook_id   UUID;
  v_section_id    UUID;
  v_title         TEXT;
  v_categories    TEXT[];
  v_color         TEXT;
  v_search_text   TEXT;
  v_position      BIGINT;
  v_page_id       UUID;
  v_tree_version  BIGINT;
  v_now           TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  -- Lock order ①: (owner, operation_id) advisory xact lock, then receipt lookup.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'quick_page_create', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  PERFORM public.notes_content_validate(p_content);
  v_search_text := public.notes_content_search_text(p_content);
  v_categories := public.notes_categories_normalize(p_categories);
  v_color := public.notes_color_validate(p_color);

  -- Lock order ②: shared quick ensure seam (does not take a notebook lock
  -- beyond the quick notebook row it already owns; no section re-lock order).
  SELECT e.notebook_id, e.section_id
    INTO v_notebook_id, v_section_id
    FROM public.notes_quick_notes_ensure(p_user_id) AS e;

  PERFORM 1 FROM public.notes_sections s
   WHERE s.id = v_section_id
     AND s.notebook_id = v_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  SELECT COALESCE(MAX(p.position), 0) + 1024 INTO v_position
    FROM public.notes_pages p
   WHERE p.section_id = v_section_id
     AND p.parent_page_id IS NULL
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';

  INSERT INTO public.notes_pages (
    owner_user_id, notebook_id, section_id, parent_page_id, position,
    title, content, content_schema_version, search_text, revision,
    categories, color, updated_by_user_id, created_at, updated_at
  ) VALUES (
    p_user_id, v_notebook_id, v_section_id, NULL, v_position,
    v_title, p_content, 1, v_search_text, 1,
    v_categories, v_color, p_user_id, v_now, v_now
  )
  RETURNING id INTO v_page_id;

  UPDATE public.notes_sections s
     SET tree_version = s.tree_version + 1,
         updated_at = v_now
   WHERE s.id = v_section_id
     AND s.notebook_id = v_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
  RETURNING s.tree_version INTO v_tree_version;
  IF v_tree_version IS NULL THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision,
    result_notebook_id, result_section_id, result_parent_page_id, result_position,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'quick_page_create', p_request_digest,
    'created', v_page_id, 1,
    v_notebook_id, v_section_id, NULL, v_position,
    v_tree_version, v_tree_version, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_notebook_id, 'page.create', 'page', v_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.created',
      'pageId', v_page_id,
      'notebookId', v_notebook_id,
      'sectionId', v_section_id,
      'revision', 1,
      'treeVersion', v_tree_version
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'created',
    'id', v_page_id,
    'pageId', v_page_id,
    'notebookId', v_notebook_id,
    'sectionId', v_section_id,
    'parentPageId', NULL,
    'position', v_position,
    'revision', 1,
    'sourceTreeVersion', v_tree_version,
    'targetTreeVersion', v_tree_version
  );
END;
$$;

-- ---- embedded from sql/reducers/notes_notebooks.sql ----
-- notes_notebooks.sql — notebook list/create/rename/delete reducers (E03 / #999).
-- All mutations lock (owner, operation_id) first, write the idempotency receipt,
-- append a content-free audit row via notes_audit_write and emit a content-free
-- pg_notify on notes:{owner_user_id} in the same transaction.
-- audit: EXEMPT Notes audit is written via notes_audit_write in the same transaction.

CREATE OR REPLACE FUNCTION public.notes_notebooks_list(p_user_id BIGINT)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc   BIGINT;
  v_items jsonb;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'id', n.id,
    'title', n.title,
    'kind', n.kind,
    'sectionCount', (
      SELECT count(*)::bigint FROM public.notes_sections s
       WHERE s.notebook_id = n.id
         AND public.notes_notebook_role(p_user_id, s.notebook_id) IS NOT NULL
    )
  ) ORDER BY n.created_at, n.id), '[]'::jsonb)
    INTO v_items
    FROM public.notes_notebooks n
   WHERE n.kind = 'standard'
     AND public.notes_notebook_role(p_user_id, n.id) IS NOT NULL;
  RETURN jsonb_build_object('notebooks', v_items);
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_notebook_create(
  p_user_id        BIGINT,
  p_title          TEXT,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc     BIGINT;
  v_replay  jsonb;
  v_title   TEXT;
  v_id      UUID;
  v_now     TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'notebook_create', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  IF v_title = '' THEN
    RAISE EXCEPTION 'notes notebook title is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_title"}';
  END IF;

  INSERT INTO public.notes_notebooks (owner_user_id, kind, title, created_at, updated_at)
  VALUES (p_user_id, 'standard', v_title, v_now, v_now)
  RETURNING id INTO v_id;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'notebook_create', p_request_digest,
    'created', v_id, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_id, 'notebook.create', 'notebook', v_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object('event', 'notebook.created', 'notebookId', v_id)::text
  );

  RETURN jsonb_build_object(
    'outcome', 'created',
    'id', v_id,
    'notebookId', v_id,
    'title', v_title,
    'kind', 'standard'
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_notebook_rename(
  p_user_id        BIGINT,
  p_notebook_id    UUID,
  p_title          TEXT,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc    BIGINT;
  v_replay jsonb;
  v_title  TEXT;
  v_kind   TEXT;
  v_now    TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'notebook_rename', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  IF v_title = '' THEN
    RAISE EXCEPTION 'notes notebook title is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_title"}';
  END IF;

  SELECT n.kind INTO v_kind
    FROM public.notes_notebooks n
   WHERE n.id = p_notebook_id
     AND n.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  UPDATE public.notes_notebooks n
     SET title = v_title, updated_at = v_now
   WHERE n.id = p_notebook_id
     AND n.owner_user_id = p_user_id
     AND n.kind = 'standard'
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'notebook_rename', p_request_digest,
    'renamed', p_notebook_id, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, p_notebook_id, 'notebook.rename', 'notebook', p_notebook_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object('event', 'notebook.renamed', 'notebookId', p_notebook_id)::text
  );

  RETURN jsonb_build_object(
    'outcome', 'renamed',
    'id', p_notebook_id,
    'notebookId', p_notebook_id,
    'title', v_title,
    'kind', 'standard'
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_notebook_delete(
  p_user_id        BIGINT,
  p_notebook_id    UUID,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc     BIGINT;
  v_replay  jsonb;
  v_kind    TEXT;
  v_sections BIGINT;
  v_now     TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'notebook_delete', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  SELECT n.kind INTO v_kind
    FROM public.notes_notebooks n
   WHERE n.id = p_notebook_id
     AND n.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  SELECT count(*)::bigint INTO v_sections
    FROM public.notes_sections s
   WHERE s.notebook_id = p_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';
  IF v_sections > 0 THEN
    RAISE EXCEPTION 'notes notebook is not empty'
      USING ERRCODE = 'BZ340',
            HINT = '{"type":"conflict","slug":"notes_notebook_not_empty"}';
  END IF;

  DELETE FROM public.notes_notebooks n
   WHERE n.id = p_notebook_id
     AND n.owner_user_id = p_user_id
     AND n.kind = 'standard'
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'notebook_delete', p_request_digest,
    'deleted', p_notebook_id, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, p_notebook_id, 'notebook.delete', 'notebook', p_notebook_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object('event', 'notebook.deleted', 'notebookId', p_notebook_id)::text
  );

  RETURN jsonb_build_object(
    'outcome', 'deleted',
    'id', p_notebook_id,
    'notebookId', p_notebook_id
  );
END;
$$;

-- ---- embedded from sql/reducers/notes_sections.sql ----
-- notes_sections.sql — section create/rename/delete reducers (E03 / #999).
-- Lock order: ① (owner, operation_id) advisory xact lock → ③ notebook row lock
-- for standard-notebook section creation → ④ section row lock. Quick containers
-- (quick notebook / default section) return BZ342 to the owner; non-owners see
-- BZ334 uniformly.
-- audit: EXEMPT Notes audit is written via notes_audit_write in the same transaction.

CREATE OR REPLACE FUNCTION public.notes_section_create(
  p_user_id        BIGINT,
  p_notebook_id    UUID,
  p_title          TEXT,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc        BIGINT;
  v_replay     jsonb;
  v_title      TEXT;
  v_kind       TEXT;
  v_position   BIGINT;
  v_id         UUID;
  v_now        TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'section_create', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  IF v_title = '' THEN
    RAISE EXCEPTION 'notes section title is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_title"}';
  END IF;

  -- Lock order ③: notebook row lock for standard notebook structural writes.
  SELECT n.kind INTO v_kind
    FROM public.notes_notebooks n
   WHERE n.id = p_notebook_id
     AND n.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  SELECT COALESCE(MAX(s.position), 0) + 1024 INTO v_position
    FROM public.notes_sections s
   WHERE s.notebook_id = p_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';

  INSERT INTO public.notes_sections (
    notebook_id, title, position, is_default, created_at, updated_at
  ) VALUES (
    p_notebook_id, v_title, v_position, false, v_now, v_now
  )
  RETURNING id INTO v_id;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_section_id, result_notebook_id,
    result_position, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'section_create', p_request_digest,
    'created', v_id, p_notebook_id, v_position, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, p_notebook_id, 'section.create', 'section', v_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'section.created',
      'notebookId', p_notebook_id,
      'sectionId', v_id
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'created',
    'id', v_id,
    'sectionId', v_id,
    'notebookId', p_notebook_id,
    'title', v_title,
    'position', v_position,
    'isDefault', false,
    'treeVersion', 0
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_section_rename(
  p_user_id        BIGINT,
  p_section_id     UUID,
  p_title          TEXT,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc        BIGINT;
  v_replay     jsonb;
  v_title      TEXT;
  v_notebook   UUID;
  v_is_default boolean;
  v_kind       TEXT;
  v_now        TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'section_rename', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  IF v_title = '' THEN
    RAISE EXCEPTION 'notes section title is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_title"}';
  END IF;

  SELECT s.notebook_id, s.is_default, n.kind
    INTO v_notebook, v_is_default, v_kind
    FROM public.notes_sections s
    JOIN public.notes_notebooks n ON n.id = s.notebook_id
   WHERE s.id = p_section_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
   FOR UPDATE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' OR v_is_default THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  UPDATE public.notes_sections s
     SET title = v_title, updated_at = v_now
   WHERE s.id = p_section_id
     AND s.notebook_id = v_notebook
     AND s.is_default = false
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_section_id, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'section_rename', p_request_digest,
    'renamed', p_section_id, v_notebook, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_notebook, 'section.rename', 'section', p_section_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'section.renamed',
      'notebookId', v_notebook,
      'sectionId', p_section_id
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'renamed',
    'id', p_section_id,
    'sectionId', p_section_id,
    'notebookId', v_notebook,
    'title', v_title
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_section_delete(
  p_user_id        BIGINT,
  p_section_id     UUID,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc        BIGINT;
  v_replay     jsonb;
  v_notebook   UUID;
  v_is_default boolean;
  v_kind       TEXT;
  v_pages      BIGINT;
  v_now        TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'section_delete', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  SELECT s.notebook_id, s.is_default, n.kind
    INTO v_notebook, v_is_default, v_kind
    FROM public.notes_sections s
    JOIN public.notes_notebooks n ON n.id = s.notebook_id
   WHERE s.id = p_section_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
   FOR UPDATE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' OR v_is_default THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  SELECT count(*)::bigint INTO v_pages
    FROM public.notes_pages p
   WHERE p.section_id = p_section_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF v_pages > 0 THEN
    RAISE EXCEPTION 'notes section is not empty'
      USING ERRCODE = 'BZ341',
            HINT = '{"type":"conflict","slug":"notes_section_not_empty"}';
  END IF;

  DELETE FROM public.notes_sections s
   WHERE s.id = p_section_id
     AND s.notebook_id = v_notebook
     AND s.is_default = false
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_section_id, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'section_delete', p_request_digest,
    'deleted', p_section_id, v_notebook, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_notebook, 'section.delete', 'section', p_section_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'section.deleted',
      'notebookId', v_notebook,
      'sectionId', p_section_id
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'deleted',
    'id', p_section_id,
    'sectionId', p_section_id,
    'notebookId', v_notebook
  );
END;
$$;

-- ---- embedded from sql/reducers/notes_page_position.sql ----
-- notes_page_position.sql — server-authoritative page ordering helpers (E03).
-- Positions are BIGINT interval keys (step 1024). Clients never submit raw
-- positions: they submit a before/after anchor or append. Exhausted gaps are
-- rebalanced in the same transaction under the section row lock; the unique
-- scope constraint is DEFERRABLE INITIALLY DEFERRED so the rebalance commits
-- atomically. All helpers are SECURITY INVOKER and keep the explicit
-- notes_notebook_role predicate alongside FORCE RLS.
-- audit: EXEMPT position helpers are invoked inside audited page reducers.

CREATE OR REPLACE FUNCTION public.notes_scope_next_position(
  p_user_id         BIGINT,
  p_section_id      UUID,
  p_parent_page_id  UUID,
  p_exclude_page_id UUID DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
  v_next BIGINT;
BEGIN
  SELECT COALESCE(MAX(p.position), 0) + 1024 INTO v_next
    FROM public.notes_pages p
   WHERE p.section_id = p_section_id
     AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
     AND (p_exclude_page_id IS NULL OR p.id <> p_exclude_page_id)
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  RETURN v_next;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_scope_rebalance(
  p_user_id         BIGINT,
  p_section_id      UUID,
  p_parent_page_id  UUID,
  p_exclude_page_id UUID DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
AS $$
BEGIN
  UPDATE public.notes_pages p
     SET position = x.new_position
    FROM (
      SELECT p2.id,
             (row_number() OVER (ORDER BY p2.position, p2.id) * 1024)::BIGINT AS new_position
        FROM public.notes_pages p2
       WHERE p2.section_id = p_section_id
         AND p2.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
         AND (p_exclude_page_id IS NULL OR p2.id <> p_exclude_page_id)
         AND public.notes_notebook_role(p_user_id, p2.notebook_id) = 'owner'
    ) AS x
   WHERE p.id = x.id
     AND p.section_id = p_section_id
     AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_anchor_position(
  p_user_id         BIGINT,
  p_section_id      UUID,
  p_parent_page_id  UUID,
  p_before_page_id  UUID,
  p_after_page_id   UUID,
  p_exclude_page_id UUID DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
  v_anchor_pos BIGINT;
  v_prev_pos   BIGINT;
  v_next_pos   BIGINT;
BEGIN
  IF p_before_page_id IS NOT NULL AND p_after_page_id IS NOT NULL THEN
    RAISE EXCEPTION 'notes move accepts at most one anchor'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;
  IF p_before_page_id IS NULL AND p_after_page_id IS NULL THEN
    RETURN public.notes_scope_next_position(
      p_user_id, p_section_id, p_parent_page_id, p_exclude_page_id
    );
  END IF;

  IF p_before_page_id IS NOT NULL THEN
    SELECT p.position INTO v_anchor_pos
      FROM public.notes_pages p
     WHERE p.id = p_before_page_id
       AND p.section_id = p_section_id
       AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
       AND (p_exclude_page_id IS NULL OR p.id <> p_exclude_page_id)
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes move anchor is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    SELECT p.position INTO v_prev_pos
      FROM public.notes_pages p
     WHERE p.section_id = p_section_id
       AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
       AND (p_exclude_page_id IS NULL OR p.id <> p_exclude_page_id)
       AND (p.position < v_anchor_pos
            OR (p.position = v_anchor_pos AND p.id < p_before_page_id))
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     ORDER BY p.position DESC, p.id DESC
     LIMIT 1;
    IF v_prev_pos IS NULL THEN
      IF v_anchor_pos > 1 THEN
        RETURN v_anchor_pos / 2;
      END IF;
    ELSIF v_anchor_pos - v_prev_pos > 1 THEN
      RETURN v_prev_pos + ((v_anchor_pos - v_prev_pos) / 2);
    END IF;
    PERFORM public.notes_scope_rebalance(
      p_user_id, p_section_id, p_parent_page_id, p_exclude_page_id
    );
    RETURN public.notes_page_anchor_position(
      p_user_id, p_section_id, p_parent_page_id,
      p_before_page_id, p_after_page_id, p_exclude_page_id
    );
  END IF;

  -- after anchor
  SELECT p.position INTO v_anchor_pos
    FROM public.notes_pages p
   WHERE p.id = p_after_page_id
     AND p.section_id = p_section_id
     AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
     AND (p_exclude_page_id IS NULL OR p.id <> p_exclude_page_id)
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes move anchor is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;
  SELECT p.position INTO v_next_pos
    FROM public.notes_pages p
   WHERE p.section_id = p_section_id
     AND p.parent_page_id IS NOT DISTINCT FROM p_parent_page_id
     AND (p_exclude_page_id IS NULL OR p.id <> p_exclude_page_id)
     AND (p.position > v_anchor_pos
          OR (p.position = v_anchor_pos AND p.id > p_after_page_id))
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
   ORDER BY p.position ASC, p.id ASC
   LIMIT 1;
  IF v_next_pos IS NULL THEN
    IF v_anchor_pos <= 9223372036854774783 THEN
      RETURN v_anchor_pos + 1024;
    END IF;
  ELSIF v_next_pos - v_anchor_pos > 1 THEN
    RETURN v_anchor_pos + ((v_next_pos - v_anchor_pos) / 2);
  END IF;
  PERFORM public.notes_scope_rebalance(
    p_user_id, p_section_id, p_parent_page_id, p_exclude_page_id
  );
  RETURN public.notes_page_anchor_position(
    p_user_id, p_section_id, p_parent_page_id,
    p_before_page_id, p_after_page_id, p_exclude_page_id
  );
END;
$$;

-- Ordered ancestor ids (nearest parent first) bounded to 64 levels; used for
-- cycle rejection and depth measurement.
CREATE OR REPLACE FUNCTION public.notes_page_ancestor_ids(
  p_user_id BIGINT,
  p_page_id UUID
)
RETURNS UUID[]
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
  RETURN (
    WITH RECURSIVE ancestors AS (
      SELECT p.id, p.parent_page_id, 1 AS depth
        FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL
      UNION ALL
      SELECT parent.id, parent.parent_page_id, a.depth + 1
        FROM ancestors a
        JOIN public.notes_pages parent ON parent.id = a.parent_page_id
       WHERE a.depth < 64
         AND public.notes_notebook_role(p_user_id, parent.notebook_id) IS NOT NULL
    )
    SELECT COALESCE(array_agg(id ORDER BY depth), ARRAY[]::uuid[])
      FROM ancestors
     WHERE depth > 1
  );
END;
$$;

-- All page ids in the subtree rooted at p_page_id (root included), within the
-- same notebook, bounded by the 1000-page subtree ceiling + 1 to fail closed.
CREATE OR REPLACE FUNCTION public.notes_page_descendant_ids(
  p_user_id BIGINT,
  p_page_id UUID
)
RETURNS UUID[]
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
  RETURN (
    WITH RECURSIVE tree AS (
      SELECT p.id, 1 AS depth
        FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL
      UNION ALL
      SELECT child.id, t.depth + 1
        FROM tree t
        JOIN public.notes_pages child ON child.parent_page_id = t.id
       WHERE t.depth < 1001
         AND public.notes_notebook_role(p_user_id, child.notebook_id) IS NOT NULL
    )
    SELECT COALESCE(array_agg(id), ARRAY[]::uuid[])
      FROM (SELECT id FROM tree LIMIT 1001) AS bounded
  );
END;
$$;

-- ---- embedded from sql/reducers/notes_pages.sql ----
-- notes_pages.sql — page create/save/move/copy/delete reducers (E03 / #999).
-- Global lock order (plan §3.2 L): ① (owner, operation_id) advisory xact lock
-- → ② quick ensure per-user advisory lock (quick path only) → ④ every section
-- row lock touched by the operation, in ascending UUID order → ⑤ page/parent/
-- subtree/referencing page row locks in ascending UUID order → ⑥ receipt/audit/
-- notify. PATCH reads the page unlocked for its section id, locks that section,
-- then re-reads the page FOR UPDATE and rechecks section_id/revision; a
-- concurrent move is reported as retryable BZ338 instead of upgrading locks.
-- Move tree-version expectations (including the same-section shorthand) are
-- resolved inside the transaction after receipt replay and row locks. Content
-- save never bumps tree_version.
-- audit: EXEMPT Notes audit is written via notes_audit_write in the same transaction.

CREATE OR REPLACE FUNCTION public.notes_page_create(
  p_user_id             BIGINT,
  p_section_id          UUID,
  p_title               TEXT,
  p_content             JSONB,
  p_parent_page_id      UUID,
  p_before_page_id      UUID,
  p_after_page_id       UUID,
  p_operation_id        UUID,
  p_request_digest      TEXT,
  p_request_id          TEXT DEFAULT NULL,
  p_ip                  INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc          BIGINT;
  v_replay       jsonb;
  v_title        TEXT;
  v_content      JSONB;
  v_search_text  TEXT;
  v_notebook_id  UUID;
  v_kind         TEXT;
  v_is_default   boolean;
  v_tree_version BIGINT;
  v_parent_depth integer := 0;
  v_position     BIGINT;
  v_page_id      UUID;
  v_now          TIMESTAMPTZ := now();
  v_lock_id      UUID;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'page_create', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  v_title := public.notes_title_normalize(p_title);
  v_content := COALESCE(p_content, '{"type":"doc","content":[]}'::jsonb);
  PERFORM public.notes_content_validate(v_content);
  v_search_text := public.notes_content_search_text(v_content);

  -- Lock order ④: section row lock.
  SELECT s.notebook_id, n.kind, s.is_default, s.tree_version
    INTO v_notebook_id, v_kind, v_is_default, v_tree_version
    FROM public.notes_sections s
    JOIN public.notes_notebooks n ON n.id = s.notebook_id
   WHERE s.id = p_section_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
   FOR UPDATE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' OR v_is_default THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  IF p_before_page_id IS NOT NULL AND p_after_page_id IS NOT NULL THEN
    RAISE EXCEPTION 'notes move accepts at most one anchor'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;

  -- Lock order ⑤: parent/anchor page rows in ascending UUID order.
  FOR v_lock_id IN
    SELECT p.id FROM public.notes_pages p
     WHERE p.id = ANY(ARRAY[p_parent_page_id, p_before_page_id, p_after_page_id])
       AND p.id IS NOT NULL
       AND p.section_id = p_section_id
       AND p.notebook_id = v_notebook_id
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     ORDER BY p.id
     FOR UPDATE
  LOOP
    NULL;
  END LOOP;

  IF p_parent_page_id IS NOT NULL THEN
    IF NOT EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_parent_page_id
         AND p.section_id = p_section_id
         AND p.notebook_id = v_notebook_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) THEN
      RAISE EXCEPTION 'notes parent page is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    v_parent_depth := COALESCE(cardinality(
      public.notes_page_ancestor_ids(p_user_id, p_parent_page_id)
    ), 0) + 1;
    IF v_parent_depth + 1 > 8 THEN
      RAISE EXCEPTION 'notes tree depth limit exceeded'
        USING ERRCODE = 'BZ343',
              HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
    END IF;
  END IF;

  v_position := public.notes_page_anchor_position(
    p_user_id, p_section_id, p_parent_page_id,
    p_before_page_id, p_after_page_id, NULL
  );

  INSERT INTO public.notes_pages (
    owner_user_id, notebook_id, section_id, parent_page_id, position,
    title, content, content_schema_version, search_text, revision,
    categories, color, updated_by_user_id, created_at, updated_at
  ) VALUES (
    p_user_id, v_notebook_id, p_section_id, p_parent_page_id, v_position,
    v_title, v_content, 1, v_search_text, 1,
    ARRAY[]::text[], NULL, p_user_id, v_now, v_now
  )
  RETURNING id INTO v_page_id;

  UPDATE public.notes_sections s
     SET tree_version = s.tree_version + 1, updated_at = v_now
   WHERE s.id = p_section_id
     AND s.notebook_id = v_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
  RETURNING s.tree_version INTO v_tree_version;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision,
    result_notebook_id, result_section_id, result_parent_page_id, result_position,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'page_create', p_request_digest,
    'created', v_page_id, 1,
    v_notebook_id, p_section_id, p_parent_page_id, v_position,
    v_tree_version, v_tree_version, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_notebook_id, 'page.create', 'page', v_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.created',
      'pageId', v_page_id,
      'notebookId', v_notebook_id,
      'sectionId', p_section_id,
      'revision', 1,
      'treeVersion', v_tree_version
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'created',
    'id', v_page_id,
    'pageId', v_page_id,
    'notebookId', v_notebook_id,
    'sectionId', p_section_id,
    'parentPageId', p_parent_page_id,
    'position', v_position,
    'revision', 1,
    'sourceTreeVersion', v_tree_version,
    'targetTreeVersion', v_tree_version
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_save(
  p_user_id        BIGINT,
  p_page_id        UUID,
  p_base_revision  BIGINT,
  p_title          TEXT,
  p_content        JSONB,
  p_categories     TEXT[],
  p_color          TEXT,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc            BIGINT;
  v_replay         jsonb;
  v_section_id     UUID;
  v_notebook_id    UUID;
  v_tree_version   BIGINT;
  v_cur            RECORD;
  v_title          TEXT;
  v_content        JSONB;
  v_search_text    TEXT;
  v_categories     TEXT[];
  v_color          TEXT;
  v_new_revision   BIGINT;
  v_new_updated    TIMESTAMPTZ;
  v_conflict_id    UUID;
  v_conflict_pos   BIGINT;
  v_conflict_time  TIMESTAMPTZ;
  v_new_tree       BIGINT;
  v_now            TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF p_base_revision IS NULL OR p_base_revision < 1 THEN
    RAISE EXCEPTION 'notes base revision is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'page_save', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  IF p_content IS NULL OR p_categories IS NULL THEN
    RAISE EXCEPTION 'notes save requires a full editable snapshot'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  v_title := public.notes_title_normalize(p_title);
  PERFORM public.notes_content_validate(p_content);
  v_content := p_content;
  v_search_text := public.notes_content_search_text(v_content);
  v_categories := public.notes_categories_normalize(p_categories);
  v_color := public.notes_color_validate(p_color);

  -- Lock order: unlocked section lookup → section row lock → page FOR UPDATE
  -- re-read and recheck (never page → section lock upgrade).
  SELECT p.section_id INTO v_section_id
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT s.tree_version, s.notebook_id
    INTO v_tree_version, v_notebook_id
    FROM public.notes_sections s
   WHERE s.id = v_section_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) IN ('owner', 'editor')
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT * INTO v_cur
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.section_id = v_section_id
     AND p.notebook_id = v_notebook_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IN ('owner', 'editor')
   FOR UPDATE;
  IF NOT FOUND THEN
    IF EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) IN ('owner', 'editor')
    ) THEN
      RAISE EXCEPTION 'notes page moved concurrently'
        USING ERRCODE = 'BZ338',
              HINT = jsonb_build_object(
                'type', 'conflict',
                'slug', 'notes_tree_conflict',
                'currentSourceTreeVersion', v_tree_version,
                'currentTargetTreeVersion', v_tree_version
              )::text;
    END IF;
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_base_revision > v_cur.revision THEN
    RAISE EXCEPTION 'notes base revision is ahead of current revision'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;

  IF v_cur.title = v_title
     AND v_cur.content = v_content
     AND v_cur.categories = v_categories
     AND v_cur.color IS NOT DISTINCT FROM v_color THEN
    INSERT INTO public.notes_operation_receipts (
      owner_user_id, operation_id, operation_kind, request_digest,
      result_outcome, result_page_id, result_revision, result_current_revision,
      result_notebook_id, result_section_id, result_parent_page_id, result_position,
      result_source_tree_version, result_target_tree_version, created_at
    ) VALUES (
      p_user_id, p_operation_id, 'page_save', p_request_digest,
      'unchanged', p_page_id, v_cur.revision, v_cur.revision,
      v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_cur.position,
      v_tree_version, v_tree_version, v_now
    );
    RETURN jsonb_build_object(
      'outcome', 'unchanged',
      'pageId', p_page_id,
      'revision', v_cur.revision,
      'updatedAt', public.notes_iso_utc(v_cur.updated_at),
      'sourceTreeVersion', v_tree_version,
      'targetTreeVersion', v_tree_version,
      'sectionId', v_cur.section_id,
      'notebookId', v_cur.notebook_id,
      'parentPageId', v_cur.parent_page_id,
      'position', v_cur.position
    );
  END IF;

  IF p_base_revision = v_cur.revision THEN
    UPDATE public.notes_pages p
       SET title = v_title,
           content = v_content,
           content_schema_version = 1,
           search_text = v_search_text,
           categories = v_categories,
           color = v_color,
           revision = p.revision + 1,
           updated_at = v_now,
           updated_by_user_id = p_user_id
     WHERE p.id = p_page_id
       AND p.notebook_id = v_cur.notebook_id
       AND p.section_id = v_cur.section_id
       AND public.notes_notebook_role(p_user_id, p.notebook_id) IN ('owner', 'editor')
    RETURNING p.revision, p.updated_at INTO v_new_revision, v_new_updated;
    IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;

    INSERT INTO public.notes_operation_receipts (
      owner_user_id, operation_id, operation_kind, request_digest,
      result_outcome, result_page_id, result_revision, result_current_revision,
      result_notebook_id, result_section_id, result_parent_page_id, result_position,
      result_source_tree_version, result_target_tree_version, created_at
    ) VALUES (
      p_user_id, p_operation_id, 'page_save', p_request_digest,
      'saved', p_page_id, v_new_revision, v_new_revision,
      v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_cur.position,
      v_tree_version, v_tree_version, v_now
    );

    PERFORM public.notes_audit_write(
      p_user_id, v_cur.notebook_id, 'page.save', 'page', p_page_id,
      p_request_id, p_operation_id, 'success', p_ip
    );
    PERFORM public.app_notify(
      'notes:' || p_user_id::text,
      jsonb_build_object(
        'event', 'page.saved',
        'pageId', p_page_id,
        'notebookId', v_cur.notebook_id,
        'sectionId', v_cur.section_id,
        'revision', v_new_revision,
        'treeVersion', v_tree_version
      )::text
    );

    RETURN jsonb_build_object(
      'outcome', 'saved',
      'pageId', p_page_id,
      'revision', v_new_revision,
      'updatedAt', public.notes_iso_utc(v_new_updated),
      'sourceTreeVersion', v_tree_version,
      'targetTreeVersion', v_tree_version,
      'sectionId', v_cur.section_id,
      'notebookId', v_cur.notebook_id,
      'parentPageId', v_cur.parent_page_id,
      'position', v_cur.position
    );
  END IF;

  -- Stale revision: keep both versions. The head page is untouched (revision
  -- unchanged); append a conflict copy in the same scope and bump tree_version.
  v_conflict_pos := public.notes_scope_next_position(
    p_user_id, v_cur.section_id, v_cur.parent_page_id, NULL
  );
  INSERT INTO public.notes_pages (
    owner_user_id, notebook_id, section_id, parent_page_id, position,
    title, content, content_schema_version, search_text, revision,
    categories, color, conflict_of_page_id, conflict_base_revision,
    copied_from_page_id, updated_by_user_id, created_at, updated_at
  ) VALUES (
    p_user_id, v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_conflict_pos,
    v_title, v_content, 1, v_search_text, 1,
    v_categories, v_color, p_page_id, p_base_revision,
    NULL, p_user_id, v_now, v_now
  )
  RETURNING id, updated_at INTO v_conflict_id, v_conflict_time;

  UPDATE public.notes_sections s
     SET tree_version = s.tree_version + 1, updated_at = v_now
   WHERE s.id = v_cur.section_id
     AND s.notebook_id = v_cur.notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) IN ('owner', 'editor')
  RETURNING s.tree_version INTO v_new_tree;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision, result_current_revision,
    result_conflict_page_id, result_conflict_revision,
    result_notebook_id, result_section_id, result_parent_page_id, result_position,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'page_save', p_request_digest,
    'conflict_copy', p_page_id, v_cur.revision, v_cur.revision,
    v_conflict_id, 1,
    v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_conflict_pos,
    v_new_tree, v_new_tree, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_cur.notebook_id, 'page.conflict_copy', 'page', v_conflict_id,
    p_request_id, p_operation_id, 'conflict', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.conflict_copy',
      'pageId', p_page_id,
      'conflictCopyId', v_conflict_id,
      'conflictCopyRevision', 1,
      'currentRevision', v_cur.revision,
      'notebookId', v_cur.notebook_id,
      'sectionId', v_cur.section_id,
      'treeVersion', v_new_tree
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'conflict_copy',
    'pageId', p_page_id,
    'currentRevision', v_cur.revision,
    'conflictCopyId', v_conflict_id,
    'conflictCopyRevision', 1,
    'conflictOfPageId', p_page_id,
    'conflictBaseRevision', p_base_revision,
    'revision', v_cur.revision,
    'updatedAt', public.notes_iso_utc(v_conflict_time),
    'sectionId', v_cur.section_id,
    'notebookId', v_cur.notebook_id,
    'parentPageId', v_cur.parent_page_id,
    'position', v_conflict_pos,
    'sourceTreeVersion', v_new_tree,
    'targetTreeVersion', v_new_tree
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_move(
  p_user_id                        BIGINT,
  p_page_id                        UUID,
  p_target_section_id              UUID,
  p_target_parent_page_id          UUID,
  p_before_page_id                 UUID,
  p_after_page_id                  UUID,
  p_expected_source_tree_version   BIGINT,
  p_expected_target_tree_version   BIGINT,
  p_operation_id                   UUID,
  p_request_digest                 TEXT,
  p_request_id                     TEXT DEFAULT NULL,
  p_ip                             INET DEFAULT NULL,
  p_expected_tree_version          BIGINT DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc               BIGINT;
  v_replay            jsonb;
  v_source_section    UUID;
  v_page_nb           UUID;
  v_target_section    UUID := p_target_section_id;
  v_source_nb         UUID;
  v_target_nb         UUID;
  v_source_tree       BIGINT;
  v_target_tree       BIGINT;
  v_expected_source   BIGINT;
  v_expected_target   BIGINT;
  v_source_kind       TEXT;
  v_target_kind       TEXT;
  v_source_default    boolean;
  v_target_default    boolean;
  v_locked_source     boolean := FALSE;
  v_locked_target     boolean := FALSE;
  v_sec               RECORD;
  v_page              RECORD;
  v_desc_ids          UUID[];
  v_lock_ids          UUID[];
  v_lock_id           UUID;
  v_parent_depth      integer := 0;
  v_subtree_height    integer := 1;
  v_ancestors         UUID[];
  v_new_position      BIGINT;
  v_same_container    boolean;
  v_prev_sib          UUID;
  v_next_sib          UUID;
  v_unchanged         boolean := FALSE;
  v_new_source_tree   BIGINT;
  v_new_target_tree   BIGINT;
  v_now               TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF p_target_section_id IS NULL THEN
    RAISE EXCEPTION 'notes move requires a target section'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'page_move', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  IF p_before_page_id IS NOT NULL AND p_after_page_id IS NOT NULL THEN
    RAISE EXCEPTION 'notes move accepts at most one anchor'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;

  -- Unlocked read only to discover the source section for the ascending
  -- section lock order; the page is re-read FOR UPDATE after locking.
  SELECT p.section_id, p.notebook_id INTO v_source_section, v_page_nb
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  FOR v_sec IN
    SELECT s.id, s.notebook_id, s.tree_version, s.is_default, n.kind
      FROM public.notes_sections s
      JOIN public.notes_notebooks n ON n.id = s.notebook_id
     WHERE s.id = ANY(ARRAY[v_source_section, v_target_section])
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
     ORDER BY s.id
     FOR UPDATE OF s
  LOOP
    IF v_sec.id = v_source_section THEN
      v_source_nb := v_sec.notebook_id;
      v_source_tree := v_sec.tree_version;
      v_source_kind := v_sec.kind;
      v_source_default := v_sec.is_default;
      v_locked_source := TRUE;
    END IF;
    IF v_sec.id = v_target_section THEN
      v_target_nb := v_sec.notebook_id;
      v_target_tree := v_sec.tree_version;
      v_target_kind := v_sec.kind;
      v_target_default := v_sec.is_default;
      v_locked_target := TRUE;
    END IF;
  END LOOP;
  IF NOT v_locked_source OR NOT v_locked_target THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_target_nb IS DISTINCT FROM v_source_nb OR v_page_nb IS DISTINCT FROM v_source_nb THEN
    RAISE EXCEPTION 'notes pages cannot move across notebooks'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
  END IF;
  IF v_source_kind = 'quick_notes' OR v_source_default
     OR v_target_kind = 'quick_notes' OR v_target_default THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;

  SELECT * INTO v_page
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.section_id = v_source_section
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    IF EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) THEN
      RAISE EXCEPTION 'notes page moved concurrently'
        USING ERRCODE = 'BZ338',
              HINT = jsonb_build_object(
                'type', 'conflict',
                'slug', 'notes_tree_conflict',
                'currentSourceTreeVersion', v_source_tree,
                'currentTargetTreeVersion', v_target_tree
              )::text;
    END IF;
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  v_expected_source := COALESCE(p_expected_source_tree_version, p_expected_tree_version);
  IF v_expected_source IS NULL THEN
    RAISE EXCEPTION 'notes move requires an expected source tree version'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF v_target_section = v_source_section THEN
    v_expected_target := COALESCE(p_expected_target_tree_version, p_expected_tree_version);
  ELSE
    v_expected_target := p_expected_target_tree_version;
  END IF;
  IF v_expected_target IS NULL THEN
    RAISE EXCEPTION 'notes move requires an explicit target tree version across sections'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF v_expected_source IS DISTINCT FROM v_source_tree
     OR v_expected_target IS DISTINCT FROM v_target_tree THEN
    RAISE EXCEPTION 'notes tree version conflict'
      USING ERRCODE = 'BZ338',
            HINT = jsonb_build_object(
              'type', 'conflict',
              'slug', 'notes_tree_conflict',
              'currentSourceTreeVersion', v_source_tree,
              'currentTargetTreeVersion', v_target_tree
            )::text;
  END IF;

  v_parent_depth := 0;
  IF p_target_parent_page_id IS NOT NULL THEN
    IF p_target_parent_page_id = p_page_id THEN
      RAISE EXCEPTION 'notes page cannot be its own parent'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_target_parent_page_id
         AND p.section_id = v_target_section
         AND p.notebook_id = v_source_nb
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) THEN
      RAISE EXCEPTION 'notes target parent is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    v_ancestors := public.notes_page_ancestor_ids(p_user_id, p_target_parent_page_id);
    IF p_page_id = ANY(v_ancestors) THEN
      RAISE EXCEPTION 'notes page cannot move into its own descendant'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    v_parent_depth := COALESCE(cardinality(v_ancestors), 0) + 1;
  END IF;

  v_desc_ids := public.notes_page_descendant_ids(p_user_id, p_page_id);
  IF COALESCE(cardinality(v_desc_ids), 0) > 1000 THEN
    RAISE EXCEPTION 'notes subtree exceeds 1000 pages'
      USING ERRCODE = 'BZ343',
            HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
  END IF;

  WITH RECURSIVE st AS (
    SELECT p.id, 1 AS rel_depth
      FROM public.notes_pages p
     WHERE p.id = p_page_id
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    UNION ALL
    SELECT c.id, st.rel_depth + 1
      FROM st
      JOIN public.notes_pages c ON c.parent_page_id = st.id
     WHERE st.rel_depth < 1000
       AND public.notes_notebook_role(p_user_id, c.notebook_id) = 'owner'
  )
  SELECT COALESCE(MAX(rel_depth), 1) INTO v_subtree_height FROM st;
  IF v_parent_depth + v_subtree_height > 8 THEN
    RAISE EXCEPTION 'notes tree depth limit exceeded'
      USING ERRCODE = 'BZ343',
            HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
  END IF;

  -- Lock order ⑤: all affected page rows in ascending UUID order.
  v_lock_ids := v_desc_ids;
  IF p_target_parent_page_id IS NOT NULL THEN
    v_lock_ids := array_append(v_lock_ids, p_target_parent_page_id);
  END IF;
  IF p_before_page_id IS NOT NULL THEN
    v_lock_ids := array_append(v_lock_ids, p_before_page_id);
  END IF;
  IF p_after_page_id IS NOT NULL THEN
    v_lock_ids := array_append(v_lock_ids, p_after_page_id);
  END IF;
  FOR v_lock_id IN
    SELECT p.id FROM public.notes_pages p
     WHERE p.id = ANY(v_lock_ids)
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
       AND (
         (p.id = ANY(v_desc_ids)
          AND p.section_id = v_source_section
          AND p.notebook_id = v_source_nb)
         OR (p.id = ANY(ARRAY[p_target_parent_page_id, p_before_page_id, p_after_page_id])
             AND p.id IS NOT NULL
             AND p.section_id = v_target_section
             AND p.notebook_id = v_target_nb)
       )
     ORDER BY p.id
     FOR UPDATE
  LOOP
    NULL;
  END LOOP;

  -- Unchanged detection: container same and the requested anchor is already
  -- satisfied (append while last / before immediate next / after immediate prev).
  v_same_container := (v_target_section = v_source_section
    AND p_target_parent_page_id IS NOT DISTINCT FROM v_page.parent_page_id);
  IF v_same_container THEN
    SELECT p.id INTO v_prev_sib
      FROM public.notes_pages p
     WHERE p.section_id = v_source_section
       AND p.parent_page_id IS NOT DISTINCT FROM v_page.parent_page_id
       AND p.id <> p_page_id
       AND (p.position < v_page.position
            OR (p.position = v_page.position AND p.id < p_page_id))
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     ORDER BY p.position DESC, p.id DESC
     LIMIT 1;
    SELECT p.id INTO v_next_sib
      FROM public.notes_pages p
     WHERE p.section_id = v_source_section
       AND p.parent_page_id IS NOT DISTINCT FROM v_page.parent_page_id
       AND p.id <> p_page_id
       AND (p.position > v_page.position
            OR (p.position = v_page.position AND p.id > p_page_id))
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     ORDER BY p.position ASC, p.id ASC
     LIMIT 1;
    v_unchanged :=
      (p_before_page_id IS NULL AND p_after_page_id IS NULL AND v_next_sib IS NULL)
      OR (p_before_page_id IS NOT NULL AND p_after_page_id IS NULL
          AND p_before_page_id = v_next_sib)
      OR (p_after_page_id IS NOT NULL AND p_before_page_id IS NULL
          AND p_after_page_id = v_prev_sib);
    IF v_unchanged THEN
      INSERT INTO public.notes_operation_receipts (
        owner_user_id, operation_id, operation_kind, request_digest,
        result_outcome, result_page_id, result_revision,
        result_notebook_id, result_section_id, result_parent_page_id, result_position,
        result_source_tree_version, result_target_tree_version, created_at
      ) VALUES (
        p_user_id, p_operation_id, 'page_move', p_request_digest,
        'unchanged', p_page_id, v_page.revision,
        v_source_nb, v_source_section, v_page.parent_page_id, v_page.position,
        v_source_tree, v_target_tree, v_now
      );
      RETURN jsonb_build_object(
        'outcome', 'unchanged',
        'pageId', p_page_id,
        'revision', v_page.revision,
        'sectionId', v_source_section,
        'notebookId', v_source_nb,
        'parentPageId', v_page.parent_page_id,
        'position', v_page.position,
        'sourceTreeVersion', v_source_tree,
        'targetTreeVersion', v_target_tree
      );
    END IF;
  END IF;

  v_new_position := public.notes_page_anchor_position(
    p_user_id, v_target_section, p_target_parent_page_id,
    p_before_page_id, p_after_page_id, p_page_id
  );

  -- Update the moving root, then all descendants (same notebook, possibly new
  -- section). The deferred composite FKs validate the final subtree state.
  UPDATE public.notes_pages p
     SET section_id = v_target_section,
         parent_page_id = p_target_parent_page_id,
         position = v_new_position,
         updated_by_user_id = p_user_id
   WHERE p.id = p_page_id
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_target_section IS DISTINCT FROM v_source_section THEN
    UPDATE public.notes_pages p
       SET section_id = v_target_section,
           updated_by_user_id = p_user_id
     WHERE p.id = ANY(v_desc_ids)
       AND p.id <> p_page_id
       AND p.notebook_id = v_source_nb
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  END IF;

  IF v_target_section = v_source_section THEN
    UPDATE public.notes_sections s
       SET tree_version = s.tree_version + 1, updated_at = v_now
     WHERE s.id = v_source_section
       AND s.notebook_id = v_source_nb
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
    RETURNING s.tree_version INTO v_new_source_tree;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
        USING ERRCODE = 'BZ334',
              HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
    v_new_target_tree := v_new_source_tree;
  ELSE
    UPDATE public.notes_sections s
       SET tree_version = s.tree_version + 1, updated_at = v_now
     WHERE s.id = v_source_section
       AND s.notebook_id = v_source_nb
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
    RETURNING s.tree_version INTO v_new_source_tree;
    UPDATE public.notes_sections s
       SET tree_version = s.tree_version + 1, updated_at = v_now
     WHERE s.id = v_target_section
       AND s.notebook_id = v_target_nb
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
    RETURNING s.tree_version INTO v_new_target_tree;
    IF v_new_source_tree IS NULL OR v_new_target_tree IS NULL THEN
      RAISE EXCEPTION 'notes not found'
        USING ERRCODE = 'BZ334',
              HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision,
    result_notebook_id, result_section_id, result_parent_page_id, result_position,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'page_move', p_request_digest,
    'moved', p_page_id, v_page.revision,
    v_source_nb, v_target_section, p_target_parent_page_id, v_new_position,
    v_new_source_tree, v_new_target_tree, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_source_nb, 'page.move', 'page', p_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.moved',
      'pageId', p_page_id,
      'notebookId', v_source_nb,
      'sectionId', v_target_section,
      'sourceTreeVersion', v_new_source_tree,
      'targetTreeVersion', v_new_target_tree
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'moved',
    'pageId', p_page_id,
    'revision', v_page.revision,
    'notebookId', v_source_nb,
    'sectionId', v_target_section,
    'parentPageId', p_target_parent_page_id,
    'position', v_new_position,
    'sourceTreeVersion', v_new_source_tree,
    'targetTreeVersion', v_new_target_tree
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_copy(
  p_user_id              BIGINT,
  p_page_id              UUID,
  p_target_section_id    UUID,
  p_target_parent_page_id UUID,
  p_title                TEXT,
  p_operation_id         UUID,
  p_request_digest       TEXT,
  p_request_id           TEXT DEFAULT NULL,
  p_ip                   INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc           BIGINT;
  v_replay        jsonb;
  v_source_section UUID;
  v_page_nb       UUID;
  v_target_section UUID := p_target_section_id;
  v_source_nb     UUID;
  v_target_nb     UUID;
  v_source_kind   TEXT;
  v_target_kind   TEXT;
  v_target_default boolean;
  v_source_tree   BIGINT;
  v_target_tree   BIGINT;
  v_locked_source boolean := FALSE;
  v_locked_target boolean := FALSE;
  v_sec           RECORD;
  v_src           RECORD;
  v_title         TEXT;
  v_position      BIGINT;
  v_new_id        UUID;
  v_new_tree      BIGINT;
  v_parent_depth  integer := 0;
  v_lock_id       UUID;
  v_now           TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF p_target_section_id IS NULL THEN
    RAISE EXCEPTION 'notes copy requires a target section'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'page_copy', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  SELECT p.section_id, p.notebook_id INTO v_source_section, v_page_nb
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  FOR v_sec IN
    SELECT s.id, s.notebook_id, s.tree_version, s.is_default, n.kind
      FROM public.notes_sections s
      JOIN public.notes_notebooks n ON n.id = s.notebook_id
     WHERE s.id = ANY(ARRAY[v_source_section, v_target_section])
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
     ORDER BY s.id
     FOR UPDATE OF s
  LOOP
    IF v_sec.id = v_source_section THEN
      v_source_nb := v_sec.notebook_id;
      v_source_kind := v_sec.kind;
      v_source_tree := v_sec.tree_version;
      v_locked_source := TRUE;
    END IF;
    IF v_sec.id = v_target_section THEN
      v_target_nb := v_sec.notebook_id;
      v_target_kind := v_sec.kind;
      v_target_default := v_sec.is_default;
      v_target_tree := v_sec.tree_version;
      v_locked_target := TRUE;
    END IF;
  END LOOP;
  IF NOT v_locked_source OR NOT v_locked_target THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_target_kind = 'quick_notes' OR v_target_default THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;
  IF v_target_section IS DISTINCT FROM v_source_section
     AND v_target_nb IS DISTINCT FROM v_source_nb THEN
    -- Cross-notebook copy into another own standard notebook is allowed.
    NULL;
  END IF;

  -- Lock order ⑤: source page and target parent in ascending UUID order.
  FOR v_lock_id IN
    SELECT p.id FROM public.notes_pages p
     WHERE p.id = ANY(ARRAY[p_page_id, p_target_parent_page_id])
       AND p.id IS NOT NULL
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
       AND (
         (p.id = p_page_id
          AND p.section_id = v_source_section
          AND p.notebook_id = v_source_nb)
         OR (p.id = p_target_parent_page_id
             AND p.section_id = v_target_section
             AND p.notebook_id = v_target_nb)
       )
     ORDER BY p.id
     FOR UPDATE
  LOOP
    NULL;
  END LOOP;
  SELECT * INTO v_src
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.section_id = v_source_section
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF NOT FOUND THEN
    IF EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) THEN
      RAISE EXCEPTION 'notes page moved concurrently'
        USING ERRCODE = 'BZ338',
              HINT = jsonb_build_object(
                'type', 'conflict',
                'slug', 'notes_tree_conflict',
                'currentSourceTreeVersion', v_source_tree,
                'currentTargetTreeVersion', v_target_tree
              )::text;
    END IF;
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  IF p_title IS NULL THEN
    v_title := v_src.title;
  ELSE
    v_title := public.notes_title_normalize(p_title);
  END IF;

  IF p_target_parent_page_id IS NOT NULL THEN
    PERFORM 1 FROM public.notes_pages p
     WHERE p.id = p_target_parent_page_id
       AND p.section_id = v_target_section
       AND p.notebook_id = v_target_nb
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes target parent is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
    END IF;
    v_parent_depth := COALESCE(cardinality(
      public.notes_page_ancestor_ids(p_user_id, p_target_parent_page_id)
    ), 0) + 1;
    IF v_parent_depth + 1 > 8 THEN
      RAISE EXCEPTION 'notes tree depth limit exceeded'
        USING ERRCODE = 'BZ343',
              HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
    END IF;
  END IF;

  v_position := public.notes_scope_next_position(
    p_user_id, v_target_section, p_target_parent_page_id, NULL
  );

  INSERT INTO public.notes_pages (
    owner_user_id, notebook_id, section_id, parent_page_id, position,
    title, content, content_schema_version, search_text, revision,
    categories, color, conflict_of_page_id, conflict_base_revision,
    copied_from_page_id, updated_by_user_id, created_at, updated_at
  ) VALUES (
    p_user_id, v_target_nb, v_target_section, p_target_parent_page_id, v_position,
    v_title, v_src.content, 1, v_src.search_text, 1,
    v_src.categories, v_src.color, NULL, NULL,
    p_page_id, p_user_id, v_now, v_now
  )
  RETURNING id INTO v_new_id;

  UPDATE public.notes_sections s
     SET tree_version = s.tree_version + 1, updated_at = v_now
   WHERE s.id = v_target_section
     AND s.notebook_id = v_target_nb
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
  RETURNING s.tree_version INTO v_new_tree;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision,
    result_notebook_id, result_section_id, result_parent_page_id, result_position,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'page_copy', p_request_digest,
    'copied', v_new_id, 1,
    v_target_nb, v_target_section, p_target_parent_page_id, v_position,
    CASE WHEN v_target_section = v_source_section THEN v_new_tree ELSE v_source_tree END,
    v_new_tree, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_target_nb, 'page.copy', 'page', v_new_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.copied',
      'pageId', v_new_id,
      'copiedFromPageId', p_page_id,
      'notebookId', v_target_nb,
      'sectionId', v_target_section,
      'revision', 1,
      'treeVersion', v_new_tree
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'copied',
    'id', v_new_id,
    'pageId', v_new_id,
    'copiedFromPageId', p_page_id,
    'notebookId', v_target_nb,
    'sectionId', v_target_section,
    'parentPageId', p_target_parent_page_id,
    'position', v_position,
    'revision', 1,
    'sourceTreeVersion', CASE WHEN v_target_section = v_source_section THEN v_new_tree ELSE v_source_tree END,
    'targetTreeVersion', v_new_tree
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_delete(
  p_user_id        BIGINT,
  p_page_id        UUID,
  p_operation_id   UUID,
  p_request_digest TEXT,
  p_request_id     TEXT DEFAULT NULL,
  p_ip             INET DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc            BIGINT;
  v_replay         jsonb;
  v_source_section UUID;
  v_source_nb      UUID;
  v_source_tree    BIGINT;
  v_page           RECORD;
  v_desc_ids       UUID[];
  v_section_ids    UUID[];
  v_ref_ids        UUID[];
  v_page_lock_ids  UUID[];
  v_unlocked_ref   boolean := FALSE;
  v_locked_source  boolean := FALSE;
  v_lock_id        UUID;
  v_deleted        BIGINT := 0;
  v_new_tree       BIGINT;
  v_now            TIMESTAMPTZ := now();
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'page_delete', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  -- Unlocked read only to discover the source section for ascending section
  -- lock order; the page is re-read FOR UPDATE after all sections are locked.
  SELECT p.section_id, p.notebook_id INTO v_source_section, v_source_nb
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  -- Pre-compute the subtree and every affected section (the source section plus
  -- sections holding pages with conflict_of_page_id/copied_from_page_id into
  -- the subtree) so section locks are acquired in ascending UUID order (④)
  -- before any page row lock (⑤), avoiding cross-section delete deadlocks.
  v_desc_ids := public.notes_page_descendant_ids(p_user_id, p_page_id);
  IF COALESCE(cardinality(v_desc_ids), 0) = 0 THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF cardinality(v_desc_ids) > 1000 THEN
    RAISE EXCEPTION 'notes subtree exceeds 1000 pages'
      USING ERRCODE = 'BZ343',
            HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
  END IF;
  SELECT COALESCE(array_agg(affected.sid ORDER BY affected.sid), ARRAY[]::uuid[])
    INTO v_section_ids
    FROM (
      SELECT v_source_section AS sid
      UNION
      SELECT p.section_id
        FROM public.notes_pages p
       WHERE (p.conflict_of_page_id = ANY(v_desc_ids)
              OR p.copied_from_page_id = ANY(v_desc_ids))
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) AS affected;

  FOR v_lock_id IN
    SELECT s.id
      FROM public.notes_sections s
     WHERE s.id = ANY(v_section_ids)
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
     ORDER BY s.id
     FOR UPDATE
  LOOP
    IF v_lock_id = v_source_section THEN
      v_locked_source := TRUE;
    END IF;
  END LOOP;
  IF NOT v_locked_source THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT s.tree_version INTO v_source_tree
    FROM public.notes_sections s
   WHERE s.id = v_source_section
     AND s.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  SELECT * INTO v_page
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.section_id = v_source_section
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    IF EXISTS (
      SELECT 1 FROM public.notes_pages p
       WHERE p.id = p_page_id
         AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
    ) THEN
      RAISE EXCEPTION 'notes page moved concurrently'
        USING ERRCODE = 'BZ338',
              HINT = jsonb_build_object(
                'type', 'conflict',
                'slug', 'notes_tree_conflict',
                'currentSourceTreeVersion', v_source_tree,
                'currentTargetTreeVersion', v_source_tree
              )::text;
    END IF;
      RAISE EXCEPTION 'notes not found'
        USING ERRCODE = 'BZ334',
              HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  -- Recompute the subtree under the source section lock and verify that every
  -- referencing page lives in a section locked above.
  v_desc_ids := public.notes_page_descendant_ids(p_user_id, p_page_id);
  IF COALESCE(cardinality(v_desc_ids), 0) = 0 THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF cardinality(v_desc_ids) > 1000 THEN
    RAISE EXCEPTION 'notes subtree exceeds 1000 pages'
      USING ERRCODE = 'BZ343',
            HINT = '{"type":"conflict","slug":"notes_subtree_limit"}';
  END IF;
  SELECT COALESCE(array_agg(p.id ORDER BY p.id), ARRAY[]::uuid[]),
         COALESCE(bool_or(NOT (p.section_id = ANY(v_section_ids))), FALSE)
    INTO v_ref_ids, v_unlocked_ref
    FROM public.notes_pages p
   WHERE (p.conflict_of_page_id = ANY(v_desc_ids)
          OR p.copied_from_page_id = ANY(v_desc_ids))
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF v_unlocked_ref THEN
    RAISE EXCEPTION 'notes page delete raced with a concurrent reference'
      USING ERRCODE = 'BZ338',
            HINT = jsonb_build_object(
              'type', 'conflict',
              'slug', 'notes_tree_conflict',
              'currentSourceTreeVersion', v_source_tree,
              'currentTargetTreeVersion', v_source_tree
            )::text;
  END IF;

  -- Lock order ⑤: descendants plus every referencing page in ascending UUID.
  v_page_lock_ids := v_desc_ids || COALESCE(v_ref_ids, ARRAY[]::uuid[]);
  FOR v_lock_id IN
    SELECT p.id FROM public.notes_pages p
     WHERE p.id = ANY(v_page_lock_ids)
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     ORDER BY p.id
     FOR UPDATE
  LOOP
    NULL;
  END LOOP;

  -- Clear both conflict metadata columns together before the FK can null only
  -- conflict_of_page_id (notes_pages_conflict_pair_check).
  UPDATE public.notes_pages p
     SET conflict_of_page_id = NULL,
         conflict_base_revision = NULL
   WHERE p.conflict_of_page_id = ANY(v_desc_ids)
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';

  DELETE FROM public.notes_pages p
   WHERE p.id = ANY(v_desc_ids)
     AND p.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  IF v_deleted = 0 THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  UPDATE public.notes_sections s
     SET tree_version = s.tree_version + 1, updated_at = v_now
   WHERE s.id = v_source_section
     AND s.notebook_id = v_source_nb
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
  RETURNING s.tree_version INTO v_new_tree;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision,
    result_notebook_id, result_section_id, result_deleted_count,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'page_delete', p_request_digest,
    'deleted', p_page_id, v_page.revision,
    v_source_nb, v_source_section, v_deleted,
    v_new_tree, v_new_tree, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_source_nb, 'page.delete', 'page', p_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.deleted',
      'pageId', p_page_id,
      'notebookId', v_source_nb,
      'sectionId', v_source_section,
      'deletedCount', v_deleted,
      'treeVersion', v_new_tree
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'deleted',
    'pageId', p_page_id,
    'notebookId', v_source_nb,
    'sectionId', v_source_section,
    'deletedCount', v_deleted,
    'sourceTreeVersion', v_new_tree,
    'targetTreeVersion', v_new_tree
  );
END;
$$;

-- ---- embedded from sql/reducers/notes_search.sql ----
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
  IF v_q = '' OR char_length(v_q) > 200 THEN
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
  END IF;
  v_pattern := public.notes_like_pattern(v_q);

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
             'containerKind', n.kind
           ) AS item
      FROM public.notes_pages p
      JOIN public.notes_notebooks n ON n.id = p.notebook_id
     WHERE public.notes_notebook_role(p_user_id, p.notebook_id) IS NOT NULL
       AND (p.title ILIKE v_pattern ESCAPE E'\\' OR p.search_text ILIKE v_pattern ESCAPE E'\\')
       AND (p_notebook_id IS NULL OR p.notebook_id = p_notebook_id)
       AND (p_section_id IS NULL OR p.section_id = p_section_id)
       AND (v_category IS NULL OR v_category = ''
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

-- ---- embedded from sql/reducers/notes_purge_user.sql ----
-- notes_purge_user.sql — the single account-erasure purge path for Notes
-- (plan §3.2 F / §6.5 #11). SECURITY INVOKER, worker-only EXECUTE
-- (scripts/provision-roles.sql revokes app EXECUTE). Invoked by
-- rust_admin_user_delete and scim_delete_user BEFORE DELETE FROM users; every
-- Notes ownership/structure FK into users(id) is ON DELETE RESTRICT, so a
-- missed purge fails closed at user deletion.
--
-- Deletion order: pages → sections → notebooks → operation receipts. The
-- append-only notes_audit_log is intentionally retained (no FK to users).
-- audit: EXEMPT account erasure purge is called inside audited user deletion.
CREATE OR REPLACE FUNCTION public.notes_purge_user(p_user_id BIGINT)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_user_id IS NULL THEN
    RETURN;
  END IF;
  -- Clear self/conflict references before DELETE so account erasure does not
  -- depend on FK delete actions (parent_page_id) and never leaves a half-null
  -- conflict pair from an ON DELETE SET NULL update.
  WITH doomed AS (
    SELECT x.id
      FROM public.notes_pages x
     WHERE x.owner_user_id = p_user_id
        OR x.notebook_id IN (
             SELECT n.id FROM public.notes_notebooks n
              WHERE n.owner_user_id = p_user_id
           )
  )
  UPDATE public.notes_pages p
     SET conflict_of_page_id = CASE
           WHEN p.conflict_of_page_id IN (SELECT id FROM doomed) THEN NULL
           ELSE p.conflict_of_page_id
         END,
         conflict_base_revision = CASE
           WHEN p.conflict_of_page_id IN (SELECT id FROM doomed) THEN NULL
           ELSE p.conflict_base_revision
         END,
         parent_page_id = CASE
           WHEN p.parent_page_id IN (SELECT id FROM doomed) THEN NULL
           ELSE p.parent_page_id
         END
   WHERE p.conflict_of_page_id IN (SELECT id FROM doomed)
      OR p.parent_page_id IN (SELECT id FROM doomed);
  DELETE FROM public.notes_pages p
   WHERE p.owner_user_id = p_user_id
      OR p.notebook_id IN (
           SELECT n.id FROM public.notes_notebooks n WHERE n.owner_user_id = p_user_id
         );
  DELETE FROM public.notes_sections s
   WHERE s.notebook_id IN (
           SELECT n.id FROM public.notes_notebooks n WHERE n.owner_user_id = p_user_id
         );
  DELETE FROM public.notes_notebooks n
   WHERE n.owner_user_id = p_user_id;
  DELETE FROM public.notes_operation_receipts r
   WHERE r.owner_user_id = p_user_id;
END;
$$;

REVOKE ALL ON FUNCTION public.notes_purge_user(BIGINT) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_purge_user(BIGINT) TO setjoin_worker;

-- ---- embedded from sql/reducers/notes_prune_operation_receipts.sql ----
-- notes_prune_operation_receipts.sql — bounded oldest-first 30-day retention
-- sweep for public.notes_operation_receipts (plan §3.2 P / §6.5 #8).
-- SECURITY INVOKER with worker-only EXECUTE; setjoin_app keeps only
-- SELECT/INSERT on the receipt table (no UPDATE/DELETE policy or grant).
-- Matches the prune_rust_operation_receipts.sql precedent (BZ040 refusal of
-- invalid batch sizes and zero/negative/non-integer retention config).
-- audit: EXEMPT retention sweep is worker-only maintenance.
CREATE OR REPLACE FUNCTION public.notes_prune_operation_receipts(p_batch_size integer DEFAULT 5000)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_days    integer;
  v_cutoff  timestamptz;
  v_deleted bigint;
BEGIN
  IF p_batch_size IS NULL OR p_batch_size < 1 OR p_batch_size > 50000 THEN
    RAISE EXCEPTION 'notes_prune_operation_receipts: p_batch_size must be between 1 and 50000 (got %)',
      COALESCE(p_batch_size::text, 'NULL')
      USING ERRCODE = 'BZ040',
            HINT = '{"type":"invalidArguments","param":"p_batch_size"}'::TEXT;
  END IF;

  v_days := cron_retention_days('notes_operation_receipts_retain_days', 30);
  v_cutoff := now() - make_interval(days => v_days);

  WITH victims AS (
    SELECT r.owner_user_id, r.operation_id
      FROM public.notes_operation_receipts r
     WHERE r.created_at < v_cutoff
     ORDER BY r.created_at, r.owner_user_id, r.operation_id
     LIMIT p_batch_size
  ), deleted AS (
    DELETE FROM public.notes_operation_receipts r
     USING victims v
     WHERE r.owner_user_id = v.owner_user_id
       AND r.operation_id = v.operation_id
    RETURNING 1
  )
  SELECT count(*)::bigint INTO v_deleted FROM deleted;

  RETURN v_deleted;
END;
$$;

REVOKE ALL ON FUNCTION public.notes_prune_operation_receipts(INTEGER) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_prune_operation_receipts(INTEGER) TO setjoin_worker;

COMMENT ON FUNCTION public.notes_prune_operation_receipts(INTEGER) IS
  'Bounded oldest-first retention sweep for public.notes_operation_receipts (#999): '
  'deletes up to p_batch_size (1..=50000, default 5000) rows older than '
  'system_config notes_operation_receipts_retain_days (default 30, BZ040 refusal of '
  'zero/negative/non-integer). SECURITY INVOKER; worker-only EXECUTE and table DELETE '
  '(setjoin_app denied EXECUTE and retains only SELECT/INSERT).';

-- ---- embedded from sql/reducers/check_user_app_entitlement.sql ----
-- check_user_app_entitlement.sql -- User-id app entitlement authority (Guest G2).
-- SECURITY DEFINER is required because mailbox-less guests are hidden by the
-- FORCE-RLS guest_accounts policy from an unscoped app-pool lookup.
CREATE OR REPLACE FUNCTION check_user_app_entitlement(
    p_user_id BIGINT,
    p_app     TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE
    v_toggle_key     TEXT;
    v_toggle_enabled BOOLEAN;
    v_is_guest       BOOLEAN;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = p_user_id) THEN
        RETURN FALSE;
    END IF;

    CASE p_app
    WHEN 'mail'     THEN v_toggle_key := NULL;
    WHEN 'calendar' THEN v_toggle_key := 'feature.caldav';
    WHEN 'contacts' THEN v_toggle_key := 'feature.carddav';
    WHEN 'tasks'    THEN v_toggle_key := 'feature.tasks';
    WHEN 'drive'    THEN v_toggle_key := 'feature.drive';
    WHEN 'chat'     THEN v_toggle_key := 'feature.chat';
    WHEN 'meet'     THEN v_toggle_key := 'feature.meet';
    WHEN 'notes'    THEN v_toggle_key := 'feature.notes';
    ELSE RETURN FALSE;
    END CASE;

    -- Notes is fail-closed: an explicit enabled user_app_entitlements row is
    -- required (no default-allow), the feature toggle row must exist and be
    -- enabled, the user must be enabled, and Guest accounts never receive Notes.
    IF v_toggle_key = 'feature.notes' THEN
        RETURN EXISTS (SELECT 1 FROM users u WHERE u.id = p_user_id AND u.enabled)
            AND NOT COALESCE(is_guest_account(p_user_id), TRUE)
            AND COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'feature.notes'), FALSE)
            AND COALESCE((SELECT enabled FROM user_app_entitlements
                           WHERE user_id = p_user_id AND app = 'notes'), FALSE);
    END IF;

    v_toggle_enabled := v_toggle_key IS NULL OR COALESCE(
        (SELECT enabled FROM feature_toggles WHERE key = v_toggle_key),
        TRUE
    );

    v_is_guest := COALESCE(is_guest_account(p_user_id), TRUE);

    -- The Guest Accounts program toggle is an independent runtime belt. A
    -- pre-existing guest identity and its derived entitlement rows must become
    -- inert immediately when the program is disabled; member access is
    -- intentionally unaffected by that toggle.
    IF v_is_guest AND NOT COALESCE(
        (SELECT enabled FROM feature_toggles WHERE key = 'feature.guest_accounts'),
        FALSE
    ) THEN
        RETURN FALSE;
    END IF;

    RETURN v_toggle_enabled AND COALESCE(
        (SELECT enabled FROM user_app_entitlements
          WHERE user_id = p_user_id AND app = p_app),
        NOT v_is_guest
    );
END;
$$;

-- ---- embedded from sql/reducers/effective_capabilities.sql ----
-- effective_capabilities.sql
-- Resolves per-account effective app access and feature flags for /jmap/session.
--
-- Logic: effective = global_toggle_on AND per_user_entitlement_allowed
--
-- Calls check_user_app_entitlement(v_user_id, ...) directly for the resolved user.
--
-- Gate map:
--   mail      → always TRUE (no org toggle; honors per-user entitlement)
--   calendar  → feature.caldav
--   contacts  → feature.carddav
--   tasks     → feature.tasks
--   drive     → feature.drive
--   chat      → feature.chat
--   meet      → feature.meet
--   approvals → member with a personal request or a pending assignment
--
-- Features map (Boolean flags for non-app features in the capabilities payload):
--   device_lockdown → feature.device_lockdown (absent = FALSE; restriction, not grant)
--   external_labels → feature.external_sender_warn ∧ users.external_sender_warning
--   guest_accounts  → feature.guest_accounts (absent = FALSE)
--   guest_invite    → feature.guest_accounts ∧ approval.guest_invite (absent = FALSE)
--
-- This function is STABLE (read-only; result depends only on DB state within
-- the current transaction). No jmap_*_state bump; no pg_notify.
--
-- p_mailbox_id: the mailbox id (primary mailbox of the authenticated user).
--               Ownership is scoped via mailboxes → users, satisfying R1 without
--               a direct message-table scan.

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION effective_capabilities(
    p_mailbox_id BIGINT
) RETURNS JSONB AS $$
DECLARE
    v_user_id                BIGINT;
    v_lockdown_toggle        BOOLEAN;
    v_external_labels_toggle BOOLEAN;
    v_external_labels_user   BOOLEAN;
    v_guest_accounts_toggle  BOOLEAN;
    v_guest_invite_toggle    BOOLEAN;
    v_apps                   JSONB;
    v_features               JSONB;
BEGIN
    -- R1: derive user_id from the authenticated account's mailbox via the resolver seam.
    SELECT s.user_id INTO v_user_id
      FROM account_scope(p_mailbox_id) s;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account mailbox % not found', p_mailbox_id
            USING ERRCODE = 'BZ001',
                  HINT    = jsonb_build_object(
                                'type',       'not_found',
                                'account_id', p_mailbox_id
                            )::TEXT;
    END IF;

    -- device_lockdown defaults FALSE (it is a restriction, not a feature grant)
    SELECT COALESCE(
        (SELECT enabled FROM feature_toggles WHERE key = 'feature.device_lockdown'), FALSE
    ) INTO v_lockdown_toggle;

    SELECT COALESCE(
        (SELECT enabled FROM feature_toggles WHERE key = 'feature.external_sender_warn'), TRUE
    ) INTO v_external_labels_toggle;

    SELECT COALESCE(external_sender_warning, TRUE)
      INTO v_external_labels_user
      FROM users
     WHERE id = v_user_id;

    -- Guest invite capabilities are security-sensitive grants: missing rows
    -- fail CLOSED. guest_invite is the effective AND used by the client.
    SELECT COALESCE((SELECT enabled FROM feature_toggles
                      WHERE key = 'feature.guest_accounts'), FALSE)
      INTO v_guest_accounts_toggle;
    SELECT v_guest_accounts_toggle AND COALESCE((SELECT enabled FROM feature_toggles
                      WHERE key = 'approval.guest_invite'), FALSE)
      INTO v_guest_invite_toggle;

    -- App access: delegate directly to check_user_app_entitlement(v_user_id, ...).
    v_apps := jsonb_build_object(
        'mail',      check_user_app_entitlement(v_user_id, 'mail'),
        'calendar',  check_user_app_entitlement(v_user_id, 'calendar'),
        'contacts',  check_user_app_entitlement(v_user_id, 'contacts'),
        'tasks',     check_user_app_entitlement(v_user_id, 'tasks'),
        'drive',     check_user_app_entitlement(v_user_id, 'drive'),
        'chat',      check_user_app_entitlement(v_user_id, 'chat'),
        'meet',      check_user_app_entitlement(v_user_id, 'meet'),
        'notes',     check_user_app_entitlement(v_user_id, 'notes'),
        -- Mirror the Mine and Pending views in /api/me/approvals. Admin
        -- visibility alone does not make a request a personal assignment.
        'approvals', v_user_id IS NOT NULL AND NOT is_guest_account(v_user_id)
            AND (EXISTS (
                    SELECT 1 FROM approval_requests r
                     WHERE r.requester_user_id = v_user_id
                       AND public.approval_personal_consumer(r.consumer_type)
                ) OR EXISTS (
                    SELECT 1 FROM approval_requests r
                     WHERE r.status = 'pending' AND r.expires_at > statement_timestamp()
                       AND public.approval_personal_consumer(r.consumer_type)
                       AND r.requester_user_id IS DISTINCT FROM v_user_id
                       AND r.approver_kind = 'user'
                       AND r.approver_ref = v_user_id
                ) OR EXISTS (
                    SELECT 1 FROM admin_role_assignments a
                    JOIN approval_requests r ON r.approver_kind = 'role_group'
                                            AND r.approver_ref = a.role_group_id
                     WHERE a.user_id = v_user_id
                       AND (a.expires_at IS NULL OR a.expires_at > now())
                       AND admin_assignment_active(a.eligible, a.activated_until)
                       AND r.status = 'pending' AND r.expires_at > statement_timestamp()
                       AND public.approval_personal_consumer(r.consumer_type)
                       AND r.requester_user_id IS DISTINCT FROM v_user_id
                ))
    );

    -- Features: non-app capabilities.
    v_features := jsonb_build_object(
        'device_lockdown', v_lockdown_toggle,
        'external_labels', v_external_labels_toggle AND COALESCE(v_external_labels_user, TRUE),
        'guest_accounts',  v_guest_accounts_toggle,
        'guest_invite',    v_guest_invite_toggle
    );

    RETURN jsonb_build_object('apps', v_apps, 'features', v_features);
END;
$$ LANGUAGE plpgsql STABLE;

-- Device-aware overload (#2a): the offline block needs the device id, which the
-- session handler resolves server-side (DeviceClaim.ID string → fingerprint_hash
-- → user_devices.id, F3). Returns the base capabilities payload plus an
-- `offline` block from offline_effective_policy. STABLE. deps: offline_effective_policy
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION effective_capabilities(
    p_mailbox_id BIGINT,
    p_device_id  BIGINT
) RETURNS JSONB AS $$
BEGIN
    RETURN effective_capabilities(p_mailbox_id)
        || jsonb_build_object('offline',
             offline_effective_policy(p_mailbox_id, p_device_id));
END;
$$ LANGUAGE plpgsql STABLE;

-- ---- embedded from sql/reducers/rust_admin_user_delete.sql ----
-- Admin user Delete transaction on the worker credential: reach (domain scope,
-- then OU narrowing), delete protection check, the user.deleted publication,
-- then the cascade. Missing user ids return 404 (consistent with Update; #177).
-- Returns {status,detail|queued}; the adapter rolls back every non-204 status.
-- admin_protection_check errors propagate (adapter audits the denial).
-- audit: EXEMPT legacy compatibility user deletion when mailbox_lifecycle_enabled=false
CREATE OR REPLACE FUNCTION rust_admin_user_delete(
 p_actor bigint,p_id bigint,p_domain_scope bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_domain bigint; v_queued boolean;
BEGIN
 PERFORM admin_authority_fence();
 IF p_domain_scope>0 THEN
  SELECT domain_id INTO v_domain FROM users WHERE id=p_id AND domain_id=p_domain_scope FOR UPDATE;
  IF NOT FOUND THEN
   RETURN jsonb_build_object('status',404,'detail','user not found');
  END IF;
 ELSE
  PERFORM 1 FROM users WHERE id=p_id FOR UPDATE;
  IF NOT FOUND THEN
   RETURN jsonb_build_object('status',404,'detail','user not found');
  END IF;
 END IF;
 IF NOT admin_can_manage(p_actor,p_id) THEN
  RETURN jsonb_build_object('status',404,'detail','user not found');
 END IF;
 PERFORM admin_protection_check(p_actor,p_id,'delete',NULL);
 PERFORM 1 FROM mailboxes WHERE user_id=p_id ORDER BY id FOR UPDATE;
 v_queued:=webhook_user_deleted_publish(p_actor,p_id);
 DELETE FROM admin_role_assignments WHERE user_id=p_id;
 DELETE FROM aliases WHERE mailbox_id IN (SELECT id FROM mailboxes WHERE user_id=p_id);
 DELETE FROM message_attachments WHERE message_id IN (
  SELECT id FROM messages WHERE mailbox_id IN (SELECT id FROM mailboxes WHERE user_id=p_id));
 DELETE FROM messages WHERE mailbox_id IN (SELECT id FROM mailboxes WHERE user_id=p_id);
 DELETE FROM folders WHERE mailbox_id IN (SELECT id FROM mailboxes WHERE user_id=p_id);
 DELETE FROM mailboxes WHERE user_id=p_id;
 DELETE FROM sessions WHERE user_id=p_id;
 PERFORM notes_purge_user(p_id);
 DELETE FROM users WHERE id=p_id;
 RETURN jsonb_build_object('status',204,'queued',v_queued);
END;
$$;

-- ---- embedded from sql/reducers/scim_delete_user.sql ----
-- scim_delete_user: Deprovision a user by SCIM external ID.
-- Soft delete (p_hard_delete=FALSE): calls scim_disable_user.
-- Hard delete (p_hard_delete=TRUE): DELETE FROM users (cascades to mailboxes, aliases, etc.)
-- Session revocation is the Go gateway's job (revokeSessions → authserver), not an
-- in-DB notify. (The former pg_notify('user_deleted') channel had no subscriber.)

CREATE OR REPLACE FUNCTION scim_delete_user(p_external_id TEXT, p_hard_delete BOOL DEFAULT FALSE) RETURNS VOID AS $$
DECLARE
  v_user_id BIGINT;
BEGIN
  -- Fence before resolving/deleting the user row; nested soft-disable is reentrant.
  PERFORM admin_authority_fence();

  SELECT id INTO v_user_id FROM users WHERE scim_external_id = p_external_id;
  IF v_user_id IS NULL THEN
    RAISE EXCEPTION 'User not found for external_id: %', p_external_id
      USING ERRCODE = 'BZ002', HINT = jsonb_build_object('type', 'not_found', 'external_id', p_external_id)::TEXT;
  END IF;

  IF p_hard_delete IS TRUE THEN
    PERFORM 1 FROM users WHERE id = v_user_id FOR UPDATE;
    PERFORM 1 FROM mailboxes WHERE user_id = v_user_id ORDER BY id FOR UPDATE;
    DELETE FROM aliases WHERE mailbox_id IN (SELECT id FROM mailboxes WHERE user_id = v_user_id);
    DELETE FROM message_attachments WHERE message_id IN (
      SELECT id FROM messages WHERE mailbox_id IN (SELECT id FROM mailboxes WHERE user_id = v_user_id));
    DELETE FROM messages WHERE mailbox_id IN (SELECT id FROM mailboxes WHERE user_id = v_user_id);
    DELETE FROM folders WHERE mailbox_id IN (SELECT id FROM mailboxes WHERE user_id = v_user_id);
    DELETE FROM mailboxes WHERE user_id = v_user_id;
    PERFORM notes_purge_user(v_user_id);
    DELETE FROM users WHERE id = v_user_id;

    -- WP3/astra P2-5: a hard delete is the terminal lifecycle transition —
    -- audited BEFORE the row disappears (after_state would have no row to
    -- describe). The soft arm audits inside scim_disable_user.
    PERFORM audit_write(
      NULL, 'scim_delete_user', 'user', v_user_id,
      jsonb_build_object('hard_delete', TRUE),
      jsonb_build_object('deleted', TRUE),
      NULL, 'scim', 'core');
  ELSE
    PERFORM scim_disable_user(p_external_id);
  END IF;
END;
$$ LANGUAGE plpgsql;

-- ---------------------------------------------------------------------------
-- Function-dependent state CHECKs (single-row state invariants only).
-- ---------------------------------------------------------------------------
ALTER TABLE public.notes_pages
    ADD CONSTRAINT notes_pages_categories_valid_check
    CHECK (public.notes_categories_valid(categories));
ALTER TABLE public.notes_pages
    ADD CONSTRAINT notes_pages_color_check
    CHECK (color IS NULL OR color = ANY(public.notes_color_palette()));

-- ---------------------------------------------------------------------------
-- Triggers: immutable identity/ownership, quick container protection, content
-- codec re-derivation, append-only audit log.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.notes_audit_log_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  RAISE EXCEPTION 'notes audit log is append-only'
    USING ERRCODE = '42501';
END;
$$;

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

CREATE OR REPLACE FUNCTION public.notes_section_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_kind text;
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.is_default AND current_user = 'setjoin_app' THEN
      RAISE EXCEPTION 'quick notes container is protected'
        USING ERRCODE = 'BZ342',
              HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
    END IF;
    RETURN OLD;
  END IF;
  SELECT n.kind INTO v_kind
    FROM public.notes_notebooks n
   WHERE n.id = NEW.notebook_id;
  IF NOT FOUND THEN
    -- Invisible/foreign notebook: let RLS WITH CHECK (42501) / FK decide so a
    -- cross-tenant insert fails closed without an existence oracle.
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF v_kind = 'quick_notes' THEN
      IF NEW.is_default IS NOT TRUE THEN
        RAISE EXCEPTION 'quick notes container is protected'
          USING ERRCODE = 'BZ342',
                HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
      END IF;
      IF EXISTS (SELECT 1 FROM public.notes_sections s WHERE s.notebook_id = NEW.notebook_id) THEN
        RAISE EXCEPTION 'quick notes container is protected'
          USING ERRCODE = 'BZ342',
                HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
      END IF;
    ELSIF NEW.is_default THEN
      RAISE EXCEPTION 'only quick notes notebooks may have a default section'
        USING ERRCODE = 'BZ342',
              HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.notebook_id IS DISTINCT FROM OLD.notebook_id
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'notes section identity/ownership is immutable'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF OLD.is_default THEN
    IF NEW.is_default IS DISTINCT FROM OLD.is_default
       OR NEW.title IS DISTINCT FROM OLD.title
       OR NEW.position IS DISTINCT FROM OLD.position THEN
      RAISE EXCEPTION 'quick notes container is protected'
        USING ERRCODE = 'BZ342',
              HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
    END IF;
  ELSIF NEW.is_default THEN
    RAISE EXCEPTION 'only quick notes notebooks may have a default section'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;
  IF v_kind = 'quick_notes' AND NEW.title IS DISTINCT FROM OLD.title
     AND current_user = 'setjoin_app' THEN
    RAISE EXCEPTION 'quick notes container is protected'
      USING ERRCODE = 'BZ342',
            HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_pages_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_old_kind text;
  v_new_kind text;
BEGIN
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

CREATE OR REPLACE FUNCTION public.notes_pages_content_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    PERFORM public.notes_content_validate(NEW.content);
    NEW.search_text := public.notes_content_search_text(NEW.content);
  ELSIF NEW.content IS DISTINCT FROM OLD.content
     OR NEW.search_text IS DISTINCT FROM OLD.search_text THEN
    PERFORM public.notes_content_validate(NEW.content);
    NEW.search_text := public.notes_content_search_text(NEW.content);
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER notes_audit_log_guard_trg
    BEFORE UPDATE OR DELETE ON public.notes_audit_log
    FOR EACH ROW EXECUTE FUNCTION public.notes_audit_log_guard();
CREATE TRIGGER notes_notebook_guard_trg
    BEFORE UPDATE OR DELETE ON public.notes_notebooks
    FOR EACH ROW EXECUTE FUNCTION public.notes_notebook_guard();
CREATE TRIGGER notes_section_guard_trg
    BEFORE INSERT OR UPDATE OR DELETE ON public.notes_sections
    FOR EACH ROW EXECUTE FUNCTION public.notes_section_guard();
CREATE TRIGGER notes_pages_guard_trg
    BEFORE UPDATE ON public.notes_pages
    FOR EACH ROW EXECUTE FUNCTION public.notes_pages_guard();
CREATE TRIGGER notes_pages_content_guard_trg
    BEFORE INSERT OR UPDATE ON public.notes_pages
    FOR EACH ROW EXECUTE FUNCTION public.notes_pages_content_guard();

-- ---------------------------------------------------------------------------
-- Row Level Security policies. notes_audit_log intentionally has ZERO policies
-- (deny-all) and is only reachable via the worker-owned notes_audit_write.
-- ---------------------------------------------------------------------------
CREATE POLICY notes_notebooks_select ON public.notes_notebooks FOR SELECT TO setjoin_app
    USING ((owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active')
        OR public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), id) IS NOT NULL);
CREATE POLICY notes_notebooks_insert ON public.notes_notebooks FOR INSERT TO setjoin_app
    WITH CHECK (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active');
CREATE POLICY notes_notebooks_update ON public.notes_notebooks FOR UPDATE TO setjoin_app
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), id) = 'owner'
        AND owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint))
    WITH CHECK (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), id) = 'owner'
        AND owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint));
CREATE POLICY notes_notebooks_delete ON public.notes_notebooks FOR DELETE TO setjoin_app
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), id) = 'owner'
        AND owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND kind = 'standard');

CREATE POLICY notes_sections_select ON public.notes_sections FOR SELECT TO setjoin_app
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) IS NOT NULL);
CREATE POLICY notes_sections_insert ON public.notes_sections FOR INSERT TO setjoin_app
    WITH CHECK (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) IN ('owner', 'editor'));
CREATE POLICY notes_sections_update ON public.notes_sections FOR UPDATE TO setjoin_app
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) IN ('owner', 'editor'))
    WITH CHECK (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) IN ('owner', 'editor'));
CREATE POLICY notes_sections_delete ON public.notes_sections FOR DELETE TO setjoin_app
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) IN ('owner', 'editor')
        AND is_default = false);

CREATE POLICY notes_pages_select ON public.notes_pages FOR SELECT TO setjoin_app
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) IS NOT NULL);
CREATE POLICY notes_pages_insert ON public.notes_pages FOR INSERT TO setjoin_app
    WITH CHECK (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) IN ('owner', 'editor')
        AND owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint));
CREATE POLICY notes_pages_update ON public.notes_pages FOR UPDATE TO setjoin_app
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) IN ('owner', 'editor'))
    WITH CHECK (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) IN ('owner', 'editor'));
CREATE POLICY notes_pages_delete ON public.notes_pages FOR DELETE TO setjoin_app
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) IN ('owner', 'editor'));

CREATE POLICY notes_operation_receipts_select ON public.notes_operation_receipts FOR SELECT TO setjoin_app
    USING (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active');
CREATE POLICY notes_operation_receipts_insert ON public.notes_operation_receipts FOR INSERT TO setjoin_app
    WITH CHECK (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active');

-- ---------------------------------------------------------------------------
-- Feature registry projection: feature.notes is explicitly OFF by default and
-- the registry digest/classifier are rotated to V335.
-- ---------------------------------------------------------------------------
-- Code generated by feature-registry; DO NOT EDIT.
-- registry-digest: ec5efd043d1476237a775674d19818a803f81df037d0a7de754799be446836fe
CREATE OR REPLACE FUNCTION public.feature_registry_classify(p_key text)
RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
  SELECT CASE WHEN p_key = ANY (ARRAY[
    'approval.group_moderation',
    'approval.guest_invite',
    'approval.mail_external',
    'approval.rbac',
    'chat.chain_notary',
    'chat.channel_creation',
    'dengbao.sod_mode',
    'drive.space_creation',
    'feature.ad_sync',
    'feature.agent_access',
    'feature.antiphish_contact_graph',
    'feature.antiphish_display_name',
    'feature.antiphish_lookalike',
    'feature.antiphish_strict_mode',
    'feature.app_passwords',
    'feature.arc',
    'feature.biometric_unlock',
    'feature.booking_pages',
    'feature.caldav',
    'feature.captcha',
    'feature.carddav',
    'feature.chat',
    'feature.chat_compliance',
    'feature.clamav',
    'feature.conditional_access',
    'feature.dane',
    'feature.device_lockdown',
    'feature.device_telemetry',
    'feature.device_trust_enforcement',
    'feature.directory_group_authority',
    'feature.disable_basic_auth',
    'feature.dkim',
    'feature.dlp',
    'feature.dmarc',
    'feature.dmarc_reporting',
    'feature.dnssec',
    'feature.drive',
    'feature.drive_access_governance',
    'feature.drive_compliance',
    'feature.drive_emergency_access',
    'feature.exchange_replacement_assessment',
    'feature.external_sender_first_time',
    'feature.external_sender_name_spoof',
    'feature.external_sender_warn',
    'feature.federation',
    'feature.forgot_password',
    'feature.forgot_password_push',
    'feature.gal_carddav',
    'feature.geo_block',
    'feature.greylisting',
    'feature.guest_accounts',
    'feature.imap',
    'feature.journaling',
    'feature.kerberos',
    'feature.ldap_gal',
    'feature.link_protect_rewrite',
    'feature.link_protect_safebrowsing',
    'feature.link_protect_spamhaus',
    'feature.link_protect_strict_mode',
    'feature.mailbox_lifecycle_retention',
    'feature.mdm',
    'feature.meet',
    'feature.meet_breakouts',
    'feature.meet_captions',
    'feature.meet_document_presentation',
    'feature.meet_local_recording',
    'feature.meet_recording',
    'feature.meet_semantic_recording',
    'feature.ml_spam',
    'feature.mta_sts',
    'feature.notes',
    'feature.office_editing',
    'feature.office_local_open',
    'feature.office_managed_delivery',
    'feature.oidc',
    'feature.oidc_op',
    'feature.rate_limit',
    'feature.rbl',
    'feature.require_mfa',
    'feature.retention',
    'feature.saml',
    'feature.smime_verify',
    'feature.smtp_inbound',
    'feature.smtp_submission',
    'feature.spam_ml_detectors',
    'feature.spam_scoring',
    'feature.spf',
    'feature.spray_detect',
    'feature.tarpit',
    'feature.tasks',
    'feature.threat_feed',
    'feature.tls_rpt',
    'feature.token_binding',
    'feature.user_risk',
    'feature.windows_sso_unlock',
    'meet.guest_access',
    'rbac.jit',
    'sharing.defaults'
  ]::text[]) THEN 'known' ELSE 'unknown' END
$$;

UPDATE public.feature_toggle_registry_state
   SET registry_digest = 'ec5efd043d1476237a775674d19818a803f81df037d0a7de754799be446836fe',
       updated_at = now()
 WHERE singleton;

INSERT INTO public.feature_toggles (key, enabled, description, updated_at)
VALUES ('feature.notes', false, 'Notes notebooks, sections, pages and search (#999). Seeded OFF; default-closed.', now())
ON CONFLICT (key) DO UPDATE
   SET enabled = false,
       description = EXCLUDED.description,
       updated_at = now();

-- Fail-closed entitlement vocabulary: user_app_entitlements accepts 'notes'.
ALTER TABLE public.user_app_entitlements
    DROP CONSTRAINT IF EXISTS user_app_entitlements_app_check;
ALTER TABLE public.user_app_entitlements
    ADD CONSTRAINT user_app_entitlements_app_check CHECK (app = ANY (ARRAY[
        'mail'::text, 'calendar'::text, 'contacts'::text, 'tasks'::text,
        'chat'::text, 'drive'::text, 'meet'::text, 'notes'::text
    ]));

-- ---------------------------------------------------------------------------
-- Explicit runtime ACLs (upgrade path: provision-roles ran before V012).
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE public.notes_notebooks, public.notes_sections, public.notes_pages
    FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE
    ON TABLE public.notes_notebooks, public.notes_sections, public.notes_pages
    TO setjoin_app, setjoin_worker;

REVOKE ALL ON TABLE public.notes_operation_receipts FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT, INSERT ON TABLE public.notes_operation_receipts TO setjoin_app;
GRANT SELECT, INSERT, DELETE ON TABLE public.notes_operation_receipts TO setjoin_worker;

REVOKE ALL ON TABLE public.notes_audit_log FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT, INSERT ON TABLE public.notes_audit_log TO setjoin_worker;
REVOKE ALL ON SEQUENCE public.notes_audit_log_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT USAGE, SELECT ON SEQUENCE public.notes_audit_log_id_seq TO setjoin_worker;

REVOKE ALL ON FUNCTION public.notes_audit_actions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_audit_actions() TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_categories_normalize(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_categories_normalize(text[]) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_category_normalize_one(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_category_normalize_one(text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_categories_valid(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_categories_valid(text[]) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_category_matches(text[], text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_category_matches(text[], text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_title_normalize(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_title_normalize(text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_color_palette() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_color_palette() TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_color_validate(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_color_validate(text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_link_validate(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_link_validate(text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_content_validate_node(jsonb, integer, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_content_validate_node(jsonb, integer, integer, text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_content_validate(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_content_validate(jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_content_collect_text(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_content_collect_text(jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_content_search_text(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_content_search_text(jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_like_pattern(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_like_pattern(text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_account_active(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_account_active(bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebook_role(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_notebook_role(bigint, uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_audit_write(bigint, uuid, text, text, uuid, text, uuid, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_audit_write(bigint, uuid, text, text, uuid, text, uuid, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_receipt_replay(bigint, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_receipt_replay(bigint, uuid, text, text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_quick_notes_ensure(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_quick_notes_ensure(bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_quick_page_create(bigint, text, jsonb, text[], text, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_quick_page_create(bigint, text, jsonb, text[], text, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebooks_list(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_notebooks_list(bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebook_create(bigint, text, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_notebook_create(bigint, text, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebook_rename(bigint, uuid, text, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_notebook_rename(bigint, uuid, text, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebook_delete(bigint, uuid, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_notebook_delete(bigint, uuid, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_section_create(bigint, uuid, text, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_section_create(bigint, uuid, text, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_section_rename(bigint, uuid, text, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_section_rename(bigint, uuid, text, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_section_delete(bigint, uuid, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_section_delete(bigint, uuid, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_scope_next_position(bigint, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_scope_next_position(bigint, uuid, uuid, uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_scope_rebalance(bigint, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_scope_rebalance(bigint, uuid, uuid, uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_anchor_position(bigint, uuid, uuid, uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_anchor_position(bigint, uuid, uuid, uuid, uuid, uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_ancestor_ids(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_ancestor_ids(bigint, uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_descendant_ids(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_descendant_ids(bigint, uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_iso_utc(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_iso_utc(timestamptz) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_tree(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_tree(bigint, uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_get(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_get(bigint, uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_create(bigint, uuid, text, jsonb, uuid, uuid, uuid, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_create(bigint, uuid, text, jsonb, uuid, uuid, uuid, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_save(bigint, uuid, bigint, text, jsonb, text[], text, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_save(bigint, uuid, bigint, text, jsonb, text[], text, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_move(bigint, uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, text, text, inet, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_move(bigint, uuid, uuid, uuid, uuid, uuid, bigint, bigint, uuid, text, text, inet, bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_copy(bigint, uuid, uuid, uuid, text, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_copy(bigint, uuid, uuid, uuid, text, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_delete(bigint, uuid, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_delete(bigint, uuid, uuid, text, text, inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_search(bigint, text, uuid, uuid, text, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_search(bigint, text, uuid, uuid, text, integer, text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_purge_user(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_purge_user(bigint) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_prune_operation_receipts(integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_prune_operation_receipts(integer) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_audit_log_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.notes_notebook_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.notes_section_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.notes_pages_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.notes_pages_content_guard() FROM PUBLIC, setjoin_app;

-- ---------------------------------------------------------------------------
-- Postcondition assertions.
-- ---------------------------------------------------------------------------
DO $postcondition$
DECLARE
    v_owner oid := current_user::regrole;
    v_count integer;
    v_has_record boolean;
BEGIN
    IF current_user <> session_user THEN
        RAISE EXCEPTION 'V012 direct migration login required';
    END IF;
    IF (SELECT count(*) FROM pg_catalog.pg_class
         WHERE oid IN (
           'public.notes_notebooks'::regclass,
           'public.notes_sections'::regclass,
           'public.notes_pages'::regclass,
           'public.notes_operation_receipts'::regclass,
           'public.notes_audit_log'::regclass
         )
           AND relkind = 'r'
           AND relowner = v_owner
           AND relrowsecurity
           AND relforcerowsecurity) <> 5 THEN
        RAISE EXCEPTION 'V012 notes tables FORCE RLS posture not confirmed';
    END IF;

    IF (SELECT count(*) FROM pg_catalog.pg_proc p
         WHERE p.oid IN (
           'public.notes_account_active(bigint)'::regprocedure,
           'public.notes_notebook_role(bigint,uuid)'::regprocedure
         )
           AND p.proowner = 'setjoin_worker'::regrole
           AND p.prosecdef
           AND p.provolatile = 's'
           AND p.proconfig @> ARRAY['search_path=pg_catalog, public']
           AND NOT pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
           AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')) <> 2 THEN
        RAISE EXCEPTION 'V012 scope helpers delivery not confirmed';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc p
         WHERE p.oid = 'public.notes_audit_write(bigint,uuid,text,text,uuid,text,uuid,text,inet)'::regprocedure
           AND p.proowner = 'setjoin_worker'::regrole
           AND p.prosecdef
           AND p.provolatile = 'v'
           AND p.proconfig @> ARRAY['search_path=pg_catalog, public']
           AND NOT pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
           AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
    ) THEN
        RAISE EXCEPTION 'V012 notes audit writer delivery not confirmed';
    END IF;
    IF pg_catalog.has_function_privilege('setjoin_app', 'public.notes_audit_actions()', 'EXECUTE') IS NOT TRUE
       OR pg_catalog.has_function_privilege('setjoin_app', 'public.notes_search(bigint,text,uuid,uuid,text,integer,text)', 'EXECUTE') IS NOT TRUE THEN
        RAISE EXCEPTION 'V012 application function grants not confirmed';
    END IF;
    IF pg_catalog.has_function_privilege('setjoin_app', 'public.notes_purge_user(bigint)', 'EXECUTE')
       OR pg_catalog.has_function_privilege('setjoin_app', 'public.notes_prune_operation_receipts(integer)', 'EXECUTE')
       OR NOT pg_catalog.has_function_privilege('setjoin_worker', 'public.notes_purge_user(bigint)', 'EXECUTE')
       OR NOT pg_catalog.has_function_privilege('setjoin_worker', 'public.notes_prune_operation_receipts(integer)', 'EXECUTE') THEN
        RAISE EXCEPTION 'V012 worker-only function grants not confirmed';
    END IF;

    IF pg_catalog.has_table_privilege('setjoin_app', 'public.notes_audit_log', 'SELECT')
       OR pg_catalog.has_table_privilege('setjoin_app', 'public.notes_audit_log', 'INSERT')
       OR pg_catalog.has_table_privilege('setjoin_app', 'public.notes_audit_log', 'UPDATE')
       OR pg_catalog.has_table_privilege('setjoin_app', 'public.notes_audit_log', 'DELETE')
       OR NOT pg_catalog.has_table_privilege('setjoin_worker', 'public.notes_audit_log', 'SELECT')
       OR NOT pg_catalog.has_table_privilege('setjoin_worker', 'public.notes_audit_log', 'INSERT') THEN
        RAISE EXCEPTION 'V012 audit table ACL not confirmed';
    END IF;
    IF NOT pg_catalog.has_table_privilege('setjoin_app', 'public.notes_operation_receipts', 'SELECT')
       OR NOT pg_catalog.has_table_privilege('setjoin_app', 'public.notes_operation_receipts', 'INSERT')
       OR pg_catalog.has_table_privilege('setjoin_app', 'public.notes_operation_receipts', 'UPDATE')
       OR pg_catalog.has_table_privilege('setjoin_app', 'public.notes_operation_receipts', 'DELETE')
       OR NOT pg_catalog.has_table_privilege('setjoin_worker', 'public.notes_operation_receipts', 'DELETE') THEN
        RAISE EXCEPTION 'V012 receipt table ACL not confirmed';
    END IF;
    SELECT count(*) INTO v_count FROM pg_catalog.pg_policy
     WHERE polrelid = 'public.notes_audit_log'::regclass;
    IF v_count <> 0 THEN
        RAISE EXCEPTION 'V012 notes audit table must have zero policies';
    END IF;

    SELECT EXISTS (
        SELECT 1 FROM public.feature_toggles
         WHERE key = 'feature.notes' AND enabled = false
    ) INTO v_has_record;
    IF NOT v_has_record THEN
        RAISE EXCEPTION 'V012 feature.notes explicit false row missing';
    END IF;
    IF (SELECT registry_digest FROM public.feature_toggle_registry_state WHERE singleton)
           IS DISTINCT FROM 'ec5efd043d1476237a775674d19818a803f81df037d0a7de754799be446836fe' THEN
        RAISE EXCEPTION 'V012 registry digest not confirmed';
    END IF;
    IF public.feature_registry_classify('feature.notes') IS DISTINCT FROM 'known' THEN
        RAISE EXCEPTION 'V012 feature.notes classifier not confirmed';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
         WHERE conrelid = 'public.user_app_entitlements'::regclass
           AND conname = 'user_app_entitlements_app_check'
           AND pg_catalog.pg_get_constraintdef(oid) LIKE '%notes%'
    ) THEN
        RAISE EXCEPTION 'V012 notes entitlement constraint not confirmed';
    END IF;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (12);

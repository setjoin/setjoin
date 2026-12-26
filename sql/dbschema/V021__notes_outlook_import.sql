-- V021 (#1036) Outlook Notes import. Apply in the direct migration transaction.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V021 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
       OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21850) THEN
        RAISE EXCEPTION 'V021 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V021 requires the owned standard V020 prefix';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                     AND NOT (rolsuper OR rolbypassrls OR rolcreaterole))
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                        AND rolbypassrls AND NOT rolsuper)
       OR NOT pg_catalog.pg_has_role(current_user, 'setjoin_worker', 'USAGE')
       OR NOT pg_catalog.pg_has_role(current_user, 'setjoin_worker', 'SET')
       OR pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V021 isolated runtime roles required';
    END IF;
    IF current_user <> 'setjoin_owner' THEN
        IF (SELECT count(*) FROM pg_catalog.pg_class
            WHERE oid IN ('public.users'::regclass, 'public.mailboxes'::regclass)
              AND relkind IN ('r', 'p') AND relowner = v_owner) <> 2 THEN
            RAISE EXCEPTION 'V021 fresh owned catalog required';
        END IF;
        IF pg_catalog.row_security_active('public.users'::regclass)
           OR pg_catalog.row_security_active('public.mailboxes'::regclass) THEN
            RAISE EXCEPTION 'V021 unrestricted bootstrap visibility required';
        END IF;
        LOCK TABLE public.users, public.mailboxes IN SHARE MODE;
        IF EXISTS (SELECT 1 FROM public.users) OR EXISTS (SELECT 1 FROM public.mailboxes) THEN
            RAISE EXCEPTION 'V021 empty bootstrap required';
        END IF;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                        WHERE oid = v_owner AND rolcanlogin
                          AND NOT (rolsuper OR rolbypassrls OR rolcreatedb)) THEN
            RAISE EXCEPTION 'V021 isolated migration owner required';
        END IF;
    END IF;
END;
$preflight$;

CREATE TABLE public.notes_import_batches (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_user_id bigint NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    CONSTRAINT notes_import_batches_id_owner_key UNIQUE (id, owner_user_id),
    package_sha256 text NOT NULL CHECK (package_sha256 ~ '^[0-9a-f]{64}$'),
    target_mode text NOT NULL CHECK (target_mode IN ('quick_notes', 'section')),
    target_notebook_id uuid,
    target_section_id uuid,
    CHECK ((target_mode = 'quick_notes' AND target_notebook_id IS NULL AND target_section_id IS NULL)
        OR (target_mode = 'section' AND target_notebook_id IS NOT NULL AND target_section_id IS NOT NULL)),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    status text NOT NULL DEFAULT 'staged' CHECK (status IN
        ('staged','running','paused','completed','completed_with_errors','cancelled')),
    raw_bytes_total integer NOT NULL CHECK (raw_bytes_total BETWEEN 0 AND 2097152),
    total_items integer NOT NULL CHECK (total_items BETWEEN 1 AND 500),
    imported_count integer NOT NULL DEFAULT 0,
    duplicate_count integer NOT NULL DEFAULT 0,
    conflict_count integer NOT NULL DEFAULT 0,
    invalid_count integer NOT NULL DEFAULT 0,
    skipped_count integer NOT NULL DEFAULT 0,
    resolved_count integer NOT NULL DEFAULT 0,
    pending_count integer NOT NULL,
    CHECK (least(imported_count, duplicate_count, conflict_count, invalid_count,
                 skipped_count, resolved_count, pending_count) >= 0 AND
           imported_count + duplicate_count + conflict_count + invalid_count +
           skipped_count + resolved_count + pending_count = total_items),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (status IN ('staged','running','paused') OR
           (pending_count + conflict_count + invalid_count = 0 AND raw_bytes_total = 0))
);
CREATE INDEX notes_import_batches_owner_idx ON public.notes_import_batches (owner_user_id, created_at DESC, id DESC);
CREATE INDEX notes_import_batches_retention_idx ON public.notes_import_batches (updated_at, id)
    WHERE status IN ('completed','completed_with_errors','cancelled');

CREATE TABLE public.notes_page_import_sources (
    page_id uuid PRIMARY KEY,
    owner_user_id bigint NOT NULL,
    source_account_key text NOT NULL CHECK (octet_length(source_account_key) BETWEEN 1 AND 512),
    source_item_id text NOT NULL CHECK (octet_length(source_item_id) BETWEEN 1 AND 512),
    source_created_at timestamptz,
    source_modified_at timestamptz,
    source_payload_digest text NOT NULL CHECK (source_payload_digest ~ '^[0-9a-f]{64}$'),
    last_imported_revision bigint NOT NULL CHECK (last_imported_revision > 0),
    last_import_batch_id uuid,
    UNIQUE (owner_user_id, source_account_key, source_item_id),
    FOREIGN KEY (page_id, owner_user_id) REFERENCES public.notes_pages(id, owner_user_id) ON DELETE CASCADE,
    FOREIGN KEY (last_import_batch_id, owner_user_id) REFERENCES public.notes_import_batches(id, owner_user_id)
        ON DELETE SET NULL (last_import_batch_id)
);
CREATE INDEX notes_page_import_sources_page_idx ON public.notes_page_import_sources (page_id, owner_user_id);
CREATE INDEX notes_page_import_sources_batch_idx ON public.notes_page_import_sources (last_import_batch_id, owner_user_id);

CREATE TABLE public.notes_import_items (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_user_id bigint NOT NULL,
    batch_id uuid NOT NULL,
    ordinal integer NOT NULL CHECK (ordinal BETWEEN 1 AND 500),
    UNIQUE (batch_id, ordinal),
    FOREIGN KEY (batch_id, owner_user_id) REFERENCES public.notes_import_batches(id, owner_user_id) ON DELETE CASCADE,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN
        ('pending','missing_identity','invalid_record','conflict_diff','imported','duplicate',
         'resolved_updated','resolved_kept','resolved_copied','skipped','cancelled')),
    raw_payload jsonb CHECK (octet_length(raw_payload::text) <= 262144),
    CHECK ((raw_payload IS NOT NULL) = (state IN ('pending','missing_identity','invalid_record','conflict_diff'))),
    reason text CHECK (reason IN ('missing_identity','invalid_record','invalid_timestamp','mail_ref_forbidden')),
    page_id uuid,
    page_revision bigint,
    diff_summary jsonb
);
CREATE INDEX notes_import_items_batch_idx ON public.notes_import_items (batch_id, owner_user_id, state, ordinal);
CREATE INDEX notes_import_items_owner_idx ON public.notes_import_items (owner_user_id);

ALTER TABLE public.notes_import_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_import_batches FORCE ROW LEVEL SECURITY;
CREATE POLICY notes_import_batches_select ON public.notes_import_batches
    FOR SELECT TO setjoin_app USING (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active');
CREATE POLICY notes_import_batches_insert ON public.notes_import_batches
    FOR INSERT TO setjoin_app WITH CHECK (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active');
CREATE POLICY notes_import_batches_update ON public.notes_import_batches
    FOR UPDATE TO setjoin_app USING (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active')
    WITH CHECK (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active');

ALTER TABLE public.notes_page_import_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_page_import_sources FORCE ROW LEVEL SECURITY;
CREATE POLICY notes_page_import_sources_select ON public.notes_page_import_sources
    FOR SELECT TO setjoin_app USING (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active'
        AND EXISTS (SELECT 1 FROM public.notes_pages p
                     WHERE p.id = notes_page_import_sources.page_id
                       AND p.owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
                       AND public.notes_notebook_role(p.owner_user_id, p.notebook_id) = 'owner'));
CREATE POLICY notes_page_import_sources_insert ON public.notes_page_import_sources
    FOR INSERT TO setjoin_app WITH CHECK (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active'
        AND EXISTS (SELECT 1 FROM public.notes_pages p
                     WHERE p.id = notes_page_import_sources.page_id
                       AND p.owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
                       AND public.notes_notebook_role(p.owner_user_id, p.notebook_id) = 'owner'));
CREATE POLICY notes_page_import_sources_update ON public.notes_page_import_sources
    FOR UPDATE TO setjoin_app USING (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active'
        AND EXISTS (SELECT 1 FROM public.notes_pages p
                     WHERE p.id = notes_page_import_sources.page_id
                       AND p.owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
                       AND public.notes_notebook_role(p.owner_user_id, p.notebook_id) = 'owner'))
    WITH CHECK (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active'
        AND EXISTS (SELECT 1 FROM public.notes_pages p
                     WHERE p.id = notes_page_import_sources.page_id
                       AND p.owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
                       AND public.notes_notebook_role(p.owner_user_id, p.notebook_id) = 'owner'));

ALTER TABLE public.notes_import_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_import_items FORCE ROW LEVEL SECURITY;
CREATE POLICY notes_import_items_select ON public.notes_import_items
    FOR SELECT TO setjoin_app USING (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active');
CREATE POLICY notes_import_items_insert ON public.notes_import_items
    FOR INSERT TO setjoin_app WITH CHECK (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active');
CREATE POLICY notes_import_items_update ON public.notes_import_items
    FOR UPDATE TO setjoin_app USING (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active')
    WITH CHECK (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active');

REVOKE ALL ON TABLE public.notes_import_batches FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT, INSERT, UPDATE ON TABLE public.notes_import_batches TO setjoin_app;
GRANT SELECT, DELETE ON TABLE public.notes_import_batches TO setjoin_worker;
REVOKE ALL ON TABLE public.notes_page_import_sources FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT, INSERT, UPDATE ON TABLE public.notes_page_import_sources TO setjoin_app;
GRANT SELECT, DELETE ON TABLE public.notes_page_import_sources TO setjoin_worker;
REVOKE ALL ON TABLE public.notes_import_items FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT, INSERT, UPDATE ON TABLE public.notes_import_items TO setjoin_app;
GRANT SELECT, DELETE ON TABLE public.notes_import_items TO setjoin_worker;

ALTER TABLE public.notes_operation_receipts
    ADD COLUMN result_batch_id uuid,
    ADD COLUMN result_item_id uuid,
    ADD COLUMN result_item_revision bigint CHECK (result_item_revision > 0),
    ADD COLUMN result_batch_status text CHECK (result_batch_status IN
        ('staged','running','paused','completed','completed_with_errors','cancelled')),
    DROP CONSTRAINT notes_operation_receipts_kind_check,
    ADD CONSTRAINT notes_operation_receipts_kind_check CHECK (operation_kind IN (
        'notebook_create', 'notebook_rename', 'notebook_delete',
        'section_create', 'section_rename', 'section_delete',
        'page_create', 'page_save', 'page_move', 'page_copy', 'page_delete',
        'quick_page_create', 'quick_page_from_mail', 'page_mail_ref_attach', 'page_mail_ref_detach',
        'shared_notebook_create', 'member_set', 'member_revoke', 'page_share_copy',
        'page_create_attached', 'attachment_add', 'attachment_remove',
        'import_batch_create', 'import_batch_run', 'import_batch_cancel', 'import_item_correct', 'import_item_resolve'
    )),
    DROP CONSTRAINT notes_operation_receipts_outcome_check,
    ADD CONSTRAINT notes_operation_receipts_outcome_check CHECK (result_outcome IN (
        'created','renamed','deleted','saved','unchanged','moved','copied','conflict_copy',
        'existing','attached','detached','granted','changed','revoked',
        'staged','completed','completed_with_errors','resolved','cancelled'
    ));
ALTER TABLE public.notes_audit_log
    DROP CONSTRAINT notes_audit_log_target_check,
    ADD CONSTRAINT notes_audit_log_target_check CHECK (
        target_type IS NULL OR target_type IN ('notebook','section','page','attachment','member','import_batch','import_item')
    );

-- Embedded reducers

-- From sql/reducers/notes_helpers.sql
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

-- From sql/reducers/notes_audit_write.sql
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
     AND p_target_type NOT IN ('notebook', 'section', 'page', 'attachment', 'member', 'import_batch', 'import_item') THEN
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
DO $ownership$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.notes_audit_write(BIGINT, UUID, TEXT, TEXT, UUID, TEXT, UUID, TEXT, INET) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$ownership$;
GRANT EXECUTE ON FUNCTION public.notes_audit_write(BIGINT, UUID, TEXT, TEXT, UUID, TEXT, UUID, TEXT, INET) TO setjoin_app, setjoin_worker;

-- From sql/reducers/notes_receipts.sql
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
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_row RECORD;
  v_role text;
  v_grant uuid;
  v_out jsonb;
  v_title text;
  v_copied_from uuid;
  v_conflict_base bigint;
BEGIN
  IF p_owner_user_id IS NULL OR p_owner_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_owner_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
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
  -- Import receipts belong to the active owner and carry no notebook grant.
  IF v_row.operation_kind IN ('import_batch_create','import_batch_run','import_batch_cancel',
                               'import_item_correct','import_item_resolve') THEN
    IF v_row.operation_kind IS DISTINCT FROM p_operation_kind
       OR v_row.request_digest IS DISTINCT FROM p_request_digest
       OR v_row.actor_grant_id IS NOT NULL THEN
      RAISE EXCEPTION 'notes idempotency key reused with different request'
        USING ERRCODE = 'BZ339', HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
    END IF;
    -- Never reconstruct an earlier response from mutable (or pruned) batch rows.
    RETURN jsonb_strip_nulls(jsonb_build_object(
      'batchId', v_row.result_batch_id, 'revision', v_row.result_revision,
      'status', v_row.result_batch_status, 'outcome', v_row.result_outcome,
      'itemId', v_row.result_item_id, 'itemRevision', v_row.result_item_revision,
      'pageId', v_row.result_page_id
    ));
  END IF;
  v_role := public.notes_notebook_role(p_owner_user_id, v_row.result_notebook_id);
  IF v_role IS NULL OR (v_role <> 'owner' AND (
      v_role <> 'editor' OR v_row.operation_kind NOT IN ('page_save','attachment_add','attachment_remove')
      OR (v_row.operation_kind <> 'page_save'
          AND NOT public.notes_attachment_access(p_owner_user_id, v_row.result_notebook_id))
  )) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_role = 'editor' THEN
    SELECT m.grant_id INTO v_grant FROM public.notes_notebook_members m
     WHERE m.member_user_id = p_owner_user_id AND m.notebook_id = v_row.result_notebook_id;
  END IF;
  IF v_row.result_page_id IS NOT NULL AND v_row.operation_kind <> 'page_delete' AND NOT EXISTS (
    SELECT 1 FROM public.notes_pages p
     WHERE p.id = v_row.result_page_id AND p.notebook_id = v_row.result_notebook_id
       AND public.notes_notebook_role(p_owner_user_id, p.notebook_id) = v_role
  ) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF (v_role = 'editor' AND v_grant IS NULL)
     OR (v_row.operation_kind IN ('page_save','attachment_add','attachment_remove','page_create_attached',
                                  'page_share_copy','page_create','page_move','page_copy','quick_page_create',
                                  'quick_page_from_mail','page_mail_ref_attach','page_mail_ref_detach')
         AND (v_row.result_page_id IS NULL OR v_row.result_revision IS NULL))
     OR (v_row.result_outcome = 'conflict_copy' AND NOT EXISTS (
       SELECT 1 FROM public.notes_pages p WHERE p.id = v_row.result_conflict_page_id
         AND p.notebook_id = v_row.result_notebook_id AND p.conflict_of_page_id = v_row.result_page_id
         AND public.notes_notebook_role(p_owner_user_id,p.notebook_id) = v_role
     ))
     OR v_row.actor_grant_id IS DISTINCT FROM v_grant OR v_row.operation_kind IS DISTINCT FROM p_operation_kind
     OR v_row.request_digest IS DISTINCT FROM p_request_digest THEN
    RAISE EXCEPTION 'notes idempotency key reused with different request'
      USING ERRCODE = 'BZ339',
            HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
  END IF;

  IF v_row.operation_kind IN ('member_set','member_revoke') THEN
    RETURN jsonb_build_object('outcome', v_row.result_outcome, 'notebookId', v_row.result_notebook_id,
      'aclVersion', v_row.result_acl_version::text, 'memberScopeId', v_row.result_member_scope_id::text);
  ELSIF v_row.operation_kind IN ('page_share_copy','page_create_attached','attachment_add','attachment_remove') THEN
    RETURN jsonb_build_object('outcome', v_row.result_outcome, 'pageId', v_row.result_page_id,
      'notebookId', v_row.result_notebook_id, 'sectionId', v_row.result_section_id,
      'revision', v_row.result_revision, 'attachmentIds', coalesce(v_row.result_attachment_ids, ARRAY[]::uuid[]));
  ELSIF v_row.operation_kind IN ('notebook_create', 'notebook_rename', 'shared_notebook_create') THEN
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
    IF v_row.operation_kind = 'shared_notebook_create' THEN
      v_out := v_out || jsonb_build_object('isShared', true, 'aclVersion', '0');
    END IF;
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
         AND p.notebook_id = v_row.result_notebook_id AND public.notes_notebook_role(p_owner_user_id, p.notebook_id) = v_role;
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
                                AND p.notebook_id = v_row.result_notebook_id AND public.notes_notebook_role(p_owner_user_id, p.notebook_id) = v_role),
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
       AND p.notebook_id = v_row.result_notebook_id AND public.notes_notebook_role(p_owner_user_id, p.notebook_id) = v_role;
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
  ELSIF v_row.operation_kind = 'quick_page_from_mail' THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_page_id,
      'pageId', v_row.result_page_id,
      'refId', v_row.result_ref_id,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'parentPageId', v_row.result_parent_page_id,
      'position', v_row.result_position,
      'revision', v_row.result_revision,
      'sourceTreeVersion', v_row.result_source_tree_version,
      'targetTreeVersion', v_row.result_target_tree_version
    );
  ELSIF v_row.operation_kind IN ('page_mail_ref_attach', 'page_mail_ref_detach') THEN
    v_out := jsonb_build_object(
      'outcome', v_row.result_outcome,
      'id', v_row.result_ref_id,
      'refId', v_row.result_ref_id,
      'pageId', v_row.result_page_id,
      'notebookId', v_row.result_notebook_id,
      'sectionId', v_row.result_section_id,
      'revision', v_row.result_revision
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

-- From sql/reducers/notes_authorized_replay.sql
-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_authorized_replay(
  p_user_id bigint, p_operation_id uuid, p_kind text, p_digest text, p_target jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_keys text[];
  v_page uuid := (p_target->>'pageId')::uuid;
  v_section uuid := (p_target->>'sectionId')::uuid;
  v_notebook uuid := (p_target->>'notebookId')::uuid;
  v_source uuid;
  v_target uuid;
  v_anchor uuid;
  v_replay jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  v_keys := CASE p_kind
    -- Check import targets against receipt IDs even after the batch is pruned.
    WHEN 'import_batch_create' THEN ARRAY[]::text[]
    WHEN 'import_batch_run' THEN ARRAY['batchId']::text[]
    WHEN 'import_batch_cancel' THEN ARRAY['batchId']::text[]
    WHEN 'import_item_correct' THEN ARRAY['batchId','itemId']::text[]
    WHEN 'import_item_resolve' THEN ARRAY['batchId','itemId']::text[]
    WHEN 'notebook_create' THEN ARRAY[]::text[]
    WHEN 'notebook_rename' THEN ARRAY['notebookId']::text[]
    WHEN 'notebook_delete' THEN ARRAY['notebookId']::text[]
    WHEN 'section_create' THEN ARRAY['notebookId']::text[]
    WHEN 'section_rename' THEN ARRAY['sectionId']::text[]
    WHEN 'section_delete' THEN ARRAY['sectionId']::text[]
    WHEN 'page_create' THEN ARRAY['sectionId','parent','before','after']::text[]
    WHEN 'page_move' THEN ARRAY['sectionId','pageId','parent','before','after']::text[]
    WHEN 'page_copy' THEN ARRAY['sectionId','pageId','parent']::text[]
    WHEN 'page_delete' THEN ARRAY['pageId']::text[]
    WHEN 'quick_page_create' THEN ARRAY[]::text[]
    WHEN 'quick_page_from_mail' THEN ARRAY['mailbox','message','received']::text[]
    WHEN 'page_mail_ref_attach' THEN ARRAY['mailbox','message','received','pageId']::text[]
    WHEN 'page_mail_ref_detach' THEN ARRAY['pageId','refId']::text[]
    WHEN 'page_create_attached' THEN ARRAY['sectionId']::text[]
    WHEN 'attachment_add' THEN ARRAY['pageId']::text[]
  END;
  IF v_keys IS NULL OR p_target IS NULL OR jsonb_typeof(p_target) <> 'object'
     OR NOT (p_target ?& v_keys) OR p_target - v_keys <> '{}'::jsonb THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_target ? 'notebookId' AND public.notes_notebook_role(p_user_id, v_notebook) IS DISTINCT FROM 'owner' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_target ? 'pageId' THEN
    SELECT p.notebook_id INTO v_source FROM public.notes_pages p
     WHERE p.id = v_page AND (
       (p.owner_user_id = p_user_id AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner')
       OR (p_kind = 'attachment_add' AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'editor'
           AND public.notes_attachment_access(p_user_id, p.notebook_id)));
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  END IF;
  IF p_target ? 'sectionId' THEN
    SELECT s.notebook_id INTO v_target FROM public.notes_sections s
     WHERE s.id = v_section AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
    IF p_kind = 'page_move' AND v_source <> v_target THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    IF p_kind = 'page_copy' AND v_source <> v_target AND EXISTS (
      SELECT 1 FROM public.notes_notebooks WHERE id = v_target AND owner_user_id = p_user_id AND is_shared
    ) THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    FOREACH v_anchor IN ARRAY ARRAY[(p_target->>'parent')::uuid, (p_target->>'before')::uuid,
                                     (p_target->>'after')::uuid] LOOP
      IF v_anchor IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.notes_pages p
         WHERE p.id = v_anchor AND p.section_id = v_section AND p.owner_user_id = p_user_id
           AND p.notebook_id = v_target
      ) THEN
        RAISE EXCEPTION 'notes anchor or parent is invalid'
          USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_move"}';
      END IF;
    END LOOP;
  END IF;
  IF p_target ? 'mailbox' AND public.notes_mail_ref_can_read(p_user_id,
      (p_target->>'mailbox')::bigint, (p_target->>'message')::bigint,
      (p_target->>'received')::timestamptz) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_kind = 'page_mail_ref_detach' AND NOT EXISTS (
    SELECT 1 FROM public.notes_page_email_refs r WHERE r.owner_user_id = p_user_id
      AND r.id = (p_target->>'refId')::uuid AND r.page_id = v_page
  ) AND NOT EXISTS (
    SELECT 1 FROM public.notes_operation_receipts r WHERE r.owner_user_id = p_user_id
      AND r.operation_id = p_operation_id AND r.operation_kind = p_kind
      AND r.result_page_id = v_page AND r.result_ref_id = (p_target->>'refId')::uuid
  ) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  v_replay := public.notes_receipt_replay(p_user_id, p_operation_id, p_kind, p_digest);
  IF v_replay IS NOT NULL AND (
      (p_target ? 'batchId' AND v_replay->>'batchId' IS DISTINCT FROM p_target->>'batchId')
      OR (p_target ? 'itemId' AND v_replay->>'itemId' IS DISTINCT FROM p_target->>'itemId')
      OR (v_page IS NOT NULL AND p_kind <> 'page_copy' AND (v_replay->>'pageId')::uuid IS DISTINCT FROM v_page)
      OR (v_section IS NOT NULL AND (v_replay->>'sectionId')::uuid IS DISTINCT FROM v_section)
      OR (v_notebook IS NOT NULL AND (v_replay->>'notebookId')::uuid IS DISTINCT FROM v_notebook)
      OR (p_kind = 'page_copy' AND (v_replay->>'copiedFromPageId')::uuid IS DISTINCT FROM v_page)
      OR (p_kind = 'page_mail_ref_detach' AND v_replay->>'refId' IS DISTINCT FROM p_target->>'refId')
      OR (p_target ? 'mailbox' AND NOT EXISTS (
        SELECT 1 FROM public.notes_page_email_refs r
         WHERE r.owner_user_id = p_user_id AND r.id = (v_replay->>'refId')::uuid
           AND r.page_id = (v_replay->>'pageId')::uuid
           AND r.source_mailbox_id = (p_target->>'mailbox')::bigint
           AND r.source_message_id = (p_target->>'message')::bigint
           AND r.source_received_at = (p_target->>'received')::timestamptz))
  ) THEN
    RAISE EXCEPTION 'notes idempotency conflict'
      USING ERRCODE = 'BZ339', HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
  END IF;
  RETURN v_replay;
END;
$$;

-- From sql/reducers/notes_purge_user.sql
-- notes_purge_user.sql — the single account-erasure purge path for Notes
-- (plan §3.2 F / §6.5 #11). SECURITY INVOKER, worker-only EXECUTE
-- (scripts/provision-roles.sql revokes app EXECUTE). Invoked by
-- rust_admin_user_delete and scim_delete_user BEFORE DELETE FROM users; every
-- Notes ownership/structure FK into users(id) is ON DELETE RESTRICT, so a
-- missed purge fails closed at user deletion.
--
-- Revoke memberships and delete doomed roots before pages and receipts.
-- Clear surviving attribution. Retain audit and revocation history.
-- Remove import items, batches and sources before deleting pages.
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
  PERFORM 1 FROM public.notes_notebooks n
   WHERE n.owner_user_id = p_user_id OR EXISTS (
     SELECT 1 FROM public.notes_notebook_members m
      WHERE m.notebook_id = n.id AND m.member_user_id = p_user_id
   ) ORDER BY n.id FOR UPDATE;
  PERFORM 1 FROM public.notes_notebook_members m
   WHERE m.member_user_id = p_user_id OR m.notebook_id IN (
     SELECT id FROM public.notes_notebooks WHERE owner_user_id = p_user_id
   ) ORDER BY m.notebook_id, m.scope_id FOR UPDATE;
  DELETE FROM public.notes_notebook_members m
   WHERE m.member_user_id = p_user_id OR m.notebook_id IN (
     SELECT id FROM public.notes_notebooks WHERE owner_user_id = p_user_id
   );
  DELETE FROM public.notes_page_attachments a
   WHERE a.page_id IN (SELECT id FROM public.notes_pages WHERE owner_user_id = p_user_id)
      OR a.notebook_id IN (SELECT id FROM public.notes_notebooks WHERE owner_user_id = p_user_id);
  DELETE FROM public.notes_import_items WHERE owner_user_id = p_user_id;
  DELETE FROM public.notes_import_batches WHERE owner_user_id = p_user_id;
  DELETE FROM public.notes_page_import_sources WHERE owner_user_id = p_user_id;
  DELETE FROM public.notes_page_email_refs r
   WHERE r.owner_user_id = p_user_id
      OR r.page_id IN (
           SELECT x.id
             FROM public.notes_pages x
            WHERE x.owner_user_id = p_user_id
               OR x.notebook_id IN (
                    SELECT n.id FROM public.notes_notebooks n WHERE n.owner_user_id = p_user_id
                  )
         );
  UPDATE public.notes_pages SET created_by_user_id = NULL WHERE created_by_user_id = p_user_id;
  UPDATE public.notes_pages SET updated_by_user_id = NULL WHERE updated_by_user_id = p_user_id;
  UPDATE public.notes_page_attachments SET uploaded_by_user_id = NULL WHERE uploaded_by_user_id = p_user_id;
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

-- From sql/reducers/notes_import_check_json.sql
-- PostgreSQL jsonb rejects U+0000 at input. Check decoded keys and values too.
CREATE OR REPLACE FUNCTION public.notes_import_check_json(p_value jsonb, p_depth integer DEFAULT 1)
RETURNS void LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_key text;
  v_child jsonb;
BEGIN
  IF p_depth > 16 THEN
    RAISE EXCEPTION 'import nesting limit' USING ERRCODE = 'BZ335',
      HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;
  IF jsonb_typeof(p_value) = 'object' THEN
    FOR v_key, v_child IN SELECT * FROM jsonb_each(p_value) LOOP
      IF v_key ~ E'[[:cntrl:]\u007F-\u009F]' THEN
        RAISE EXCEPTION 'invalid key' USING ERRCODE = 'BZ335',
          HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
      END IF;
      PERFORM public.notes_import_check_json(v_child, p_depth + 1);
    END LOOP;
  ELSIF jsonb_typeof(p_value) = 'array' THEN
    FOR v_child IN SELECT value FROM jsonb_array_elements(p_value) LOOP
      PERFORM public.notes_import_check_json(v_child, p_depth + 1);
    END LOOP;
  ELSIF jsonb_typeof(p_value) = 'string' AND (p_value #>> '{}') ~ E'[[:cntrl:]\u007F-\u009F]' THEN
    RAISE EXCEPTION 'invalid text' USING ERRCODE = 'BZ335',
      HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;
END;
$$;

-- From sql/reducers/notes_import_normalize.sql
-- Record-level errors stay recoverable. No external error text enters item metadata.
CREATE OR REPLACE FUNCTION public.notes_import_normalize(p_raw jsonb)
RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_account text := btrim(p_raw->>'sourceAccountKey');
  v_item text := btrim(p_raw->>'sourceItemId');
  v_field text;
  v_categories text[];
  v_payload jsonb;
BEGIN
  IF jsonb_typeof(p_raw) IS DISTINCT FROM 'object' THEN
    RETURN '{"reason":"invalid_record"}';
  END IF;
  IF p_raw ?| ARRAY['mailRefs','emailRefs','mailRef','mailboxId','messageId','receivedAt','sourceMailboxId','sourceMessageId'] THEN
    RETURN '{"reason":"mail_ref_forbidden"}';
  END IF;
  -- Closed record shape: no owner overrides, HTML bodies, attachments or file paths.
  IF p_raw - ARRAY['sourceAccountKey','sourceItemId','sourceCreatedAt','sourceModifiedAt',
                   'title','content','categories','color'] <> '{}' THEN
    RETURN '{"reason":"invalid_record"}';
  END IF;
  IF coalesce(v_account,'') = '' OR coalesce(v_item,'') = '' THEN
    RETURN '{"reason":"missing_identity"}';
  END IF;
  IF jsonb_typeof(p_raw->'sourceAccountKey') <> 'string' OR jsonb_typeof(p_raw->'sourceItemId') <> 'string'
     OR octet_length(v_account) > 512 OR octet_length(v_item) > 512
     OR jsonb_typeof(p_raw->'title') <> 'string'
     OR jsonb_typeof(p_raw->'color') NOT IN ('string','null')
     OR jsonb_typeof(p_raw->'categories') <> 'array' THEN
    RETURN '{"reason":"invalid_record"}';
  END IF;
  FOREACH v_field IN ARRAY ARRAY['sourceCreatedAt','sourceModifiedAt'] LOOP
    IF p_raw->>v_field IS NOT NULL THEN
      IF p_raw->>v_field !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]([.][0-9]{1,9})?(Z|[-+][0-9]{2}:[0-5][0-9])$' THEN
        RETURN '{"reason":"invalid_timestamp"}';
      END IF;
      PERFORM (p_raw->>v_field)::timestamptz;
    END IF;
  END LOOP;
  IF EXISTS (SELECT FROM jsonb_array_elements(p_raw->'categories') WHERE jsonb_typeof(value) <> 'string') THEN
    RETURN '{"reason":"invalid_record"}';
  END IF;
  v_categories := public.notes_categories_normalize(ARRAY(SELECT jsonb_array_elements_text(p_raw->'categories')));
  PERFORM public.notes_content_validate(p_raw->'content');
  PERFORM public.notes_content_search_text(p_raw->'content');
  v_payload := jsonb_build_object('title', public.notes_title_normalize(coalesce(p_raw->>'title','')),
    'content', p_raw->'content', 'categories', v_categories, 'color', public.notes_color_validate(p_raw->>'color'));
  -- Canonical text is always rendered as text. Quarantine tag-like markup in
  -- individual display strings without interpreting HTML or rewriting content.
  IF EXISTS (
    SELECT FROM jsonb_path_query(v_payload, 'strict $.** ? (@.type() == "string")') AS field(value)
     WHERE (value #>> '{}') ~ '<[!?/A-Za-z][^<>]*>'
  ) THEN
    RETURN '{"reason":"invalid_record"}';
  END IF;
  RETURN v_payload || jsonb_build_object('sourceAccountKey', v_account, 'sourceItemId', v_item,
    'sourceCreatedAt', p_raw->>'sourceCreatedAt', 'sourceModifiedAt', p_raw->>'sourceModifiedAt',
    'digest', encode(sha256(convert_to(v_payload::text, 'UTF8')), 'hex'));
EXCEPTION
  WHEN invalid_datetime_format OR datetime_field_overflow OR invalid_time_zone_displacement_value THEN
    RETURN '{"reason":"invalid_timestamp"}';
  WHEN SQLSTATE 'BZ335' OR SQLSTATE 'BZ336' OR data_exception THEN
    RETURN '{"reason":"invalid_record"}';
END;
$$;

-- From sql/reducers/notes_import_source_lock.sql
CREATE OR REPLACE FUNCTION public.notes_import_source_lock(p_user_id bigint, p_raw jsonb)
RETURNS bigint LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public AS $$
  SELECT hashtextextended('notes_import_source:' || p_user_id || ':' ||
    jsonb_build_array(btrim(p_raw->>'sourceAccountKey'), btrim(p_raw->>'sourceItemId'))::text, 0)
$$;

-- From sql/reducers/notes_import_begin.sql
-- Serialize replays before the batch or quota lock. No row lock before page locks.
CREATE OR REPLACE FUNCTION public.notes_import_begin(
  p_user_id bigint, p_operation_id uuid, p_kind text, p_digest text, p_batch_id uuid,
  p_item_id uuid DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_operation_id IS NULL OR p_operation_id = '00000000-0000-0000-0000-000000000000'::uuid THEN
    RAISE EXCEPTION 'invalid import operation' USING ERRCODE = 'BZ335',
      HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('notes:' || p_user_id || ':' || p_operation_id, 0));
  v_result := public.notes_authorized_replay(p_user_id, p_operation_id, p_kind, p_digest,
    jsonb_strip_nulls(jsonb_build_object('batchId', p_batch_id, 'itemId', p_item_id)));
  IF v_result IS NULL THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('notes_import_batch:' || p_user_id || ':' ||
      coalesce(p_batch_id::text, 'quota'), 0));
  END IF;
  RETURN v_result;
END;
$$;

-- From sql/reducers/notes_import_batch_open.sql
CREATE OR REPLACE FUNCTION public.notes_import_batch_open(
  p_user_id bigint, p_batch_id uuid, p_expected_revision bigint
) RETURNS public.notes_import_batches LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_batch public.notes_import_batches;
BEGIN
  SELECT * INTO v_batch FROM public.notes_import_batches
   WHERE owner_user_id = p_user_id AND id = p_batch_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_batch.status NOT IN ('staged','running','paused')
     OR v_batch.revision IS DISTINCT FROM p_expected_revision THEN
    RAISE EXCEPTION 'stale batch' USING ERRCODE = 'BZ337', HINT = '{"type":"conflict","slug":"notes_revision_conflict"}';
  END IF;
  RETURN v_batch;
END;
$$;

-- From sql/reducers/notes_import_item_open.sql
CREATE OR REPLACE FUNCTION public.notes_import_item_open(
  p_user_id bigint, p_batch_id uuid, p_item_id uuid, p_expected_revision bigint
) RETURNS public.notes_import_items LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_item public.notes_import_items;
BEGIN
  SELECT * INTO v_item FROM public.notes_import_items
   WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = p_item_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_item.revision IS DISTINCT FROM p_expected_revision THEN
    RAISE EXCEPTION 'stale item' USING ERRCODE = 'BZ337', HINT = '{"type":"conflict","slug":"notes_revision_conflict"}';
  END IF;
  RETURN v_item;
END;
$$;

-- From sql/reducers/notes_import_finish.sql
-- Recount at most 500 rows. Cancelled records count as skipped. Unresolved
-- quarantined records always keep a batch open, including after its last chunk.
CREATE OR REPLACE FUNCTION public.notes_import_finish(
  p_user_id bigint, p_batch_id uuid, p_kind text, p_operation_id uuid, p_digest text,
  p_request_id text, p_ip inet, p_item_id uuid DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_batch public.notes_import_batches;
  v_item public.notes_import_items;
  v_outcome text;
  v_action text;
BEGIN
  WITH counts AS (
    SELECT count(*) FILTER (WHERE state = 'imported') AS imported,
           count(*) FILTER (WHERE state = 'duplicate') AS duplicates,
           count(*) FILTER (WHERE state = 'conflict_diff') AS conflicts,
           count(*) FILTER (WHERE state IN ('missing_identity','invalid_record')) AS invalid,
           count(*) FILTER (WHERE state IN ('skipped','cancelled')) AS skipped,
           count(*) FILTER (WHERE state IN ('resolved_updated','resolved_kept','resolved_copied')) AS resolved,
           count(*) FILTER (WHERE state = 'pending') AS pending,
           coalesce(sum(octet_length(raw_payload::text)),0) AS bytes
      FROM public.notes_import_items WHERE owner_user_id = p_user_id AND batch_id = p_batch_id
  )
  UPDATE public.notes_import_batches b SET
    revision = b.revision + CASE WHEN p_kind = 'import_batch_create' THEN 0 ELSE 1 END,
    updated_at = now(), raw_bytes_total = c.bytes, imported_count = c.imported,
    duplicate_count = c.duplicates, conflict_count = c.conflicts, invalid_count = c.invalid,
    skipped_count = c.skipped, resolved_count = c.resolved, pending_count = c.pending,
    status = CASE WHEN p_kind = 'import_batch_cancel' THEN 'cancelled'
                  WHEN p_kind = 'import_batch_create' THEN 'staged'
                  WHEN c.pending > 0 THEN 'running'
                  WHEN c.conflicts + c.invalid > 0 THEN 'paused'
                  WHEN c.skipped > 0 THEN 'completed_with_errors'
                  ELSE 'completed' END
  FROM counts c WHERE b.id = p_batch_id AND b.owner_user_id = p_user_id RETURNING b.* INTO STRICT v_batch;
  IF p_item_id IS NOT NULL THEN
    SELECT * INTO STRICT v_item FROM public.notes_import_items
     WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = p_item_id;
  END IF;
  v_action := CASE p_kind
    WHEN 'import_batch_create' THEN 'import.batch_create'
    WHEN 'import_batch_run' THEN 'import.batch_run'
    WHEN 'import_batch_cancel' THEN 'import.batch_cancel'
    WHEN 'import_item_correct' THEN 'import.item_correct'
    WHEN 'import_item_resolve' THEN 'import.item_resolve' END;
  v_outcome := CASE WHEN p_kind = 'import_item_resolve' THEN 'resolved'
                    WHEN v_batch.status IN ('running','paused') THEN 'staged'
                    ELSE v_batch.status END;
  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest, result_outcome,
    result_batch_id, result_revision, result_batch_status, result_item_id, result_item_revision, result_page_id
  ) VALUES (p_user_id,p_operation_id,p_kind,p_digest,v_outcome,
            p_batch_id,v_batch.revision,v_batch.status,p_item_id,v_item.revision,v_item.page_id);
  PERFORM public.notes_audit_write(p_user_id,v_batch.target_notebook_id,v_action,
    CASE WHEN p_item_id IS NULL THEN 'import_batch' ELSE 'import_item' END,
    coalesce(p_item_id,p_batch_id),p_request_id,p_operation_id,v_outcome,p_ip);
  PERFORM public.app_notify('notes:' || p_user_id, jsonb_build_object(
    'event',v_action,'batchId',p_batch_id,'revision',v_batch.revision,'status',v_batch.status)::text);
  -- Only creation returns a new batch ID without a corresponding path ID.
  RETURN public.notes_authorized_replay(p_user_id,p_operation_id,p_kind,p_digest,
    jsonb_strip_nulls(jsonb_build_object(
      'batchId', CASE WHEN p_kind <> 'import_batch_create' THEN p_batch_id END,
      'itemId', p_item_id)));
END;
$$;

-- From sql/reducers/notes_import_target.sql
CREATE OR REPLACE FUNCTION public.notes_import_target(
  p_user_id bigint, p_mode text, p_notebook uuid, p_section uuid
) RETURNS TABLE (notebook_id uuid, section_id uuid)
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_kind text;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF p_mode = 'quick_notes' AND p_notebook IS NULL AND p_section IS NULL THEN
    RETURN QUERY SELECT * FROM public.notes_quick_notes_ensure(p_user_id);
    RETURN;
  END IF;
  IF p_mode IS DISTINCT FROM 'section' OR p_notebook IS NULL OR p_section IS NULL THEN
    RAISE EXCEPTION 'invalid target' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  SELECT n.kind INTO v_kind FROM public.notes_sections s
    JOIN public.notes_notebooks n ON n.id = s.notebook_id
   WHERE n.id = p_notebook AND s.id = p_section AND n.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id,n.id) = 'owner' FOR UPDATE OF s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind <> 'standard' THEN
    RAISE EXCEPTION 'protected target' USING ERRCODE = 'BZ342', HINT = '{"type":"conflict","slug":"notes_quick_container_protected"}';
  END IF;
  RETURN QUERY SELECT p_notebook,p_section;
END;
$$;

-- From sql/reducers/notes_import_insert_page.sql
-- The caller owns the target section lock. No mail refs or provenance are copied.
CREATE OR REPLACE FUNCTION public.notes_import_insert_page(
  p_user_id bigint, p_notebook uuid, p_section uuid, p_payload jsonb, p_copy_of uuid
) RETURNS uuid LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_position bigint;
  v_page uuid;
  v_kind text;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  SELECT n.kind INTO v_kind FROM public.notes_notebooks n
    JOIN public.notes_sections s ON s.notebook_id = n.id AND s.id = p_section
   WHERE n.id = p_notebook AND n.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id,n.id) = 'owner'
     AND (p_copy_of IS NULL OR EXISTS (
       SELECT 1 FROM public.notes_pages p WHERE p.id = p_copy_of AND p.owner_user_id = p_user_id
         AND public.notes_notebook_role(p_user_id,p.notebook_id) = 'owner'
     ));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_kind = 'quick_notes' THEN
    SELECT coalesce(max(position),0) + 1024 INTO v_position FROM public.notes_pages
     WHERE owner_user_id = p_user_id AND section_id = p_section AND parent_page_id IS NULL;
  ELSE
    v_position := public.notes_scope_next_position(p_user_id,p_section,NULL);
  END IF;
  INSERT INTO public.notes_pages(owner_user_id,notebook_id,section_id,position,title,content,
    categories,color,updated_by_user_id,copied_from_page_id,created_at,updated_at)
  VALUES (p_user_id,p_notebook,p_section,v_position,p_payload->>'title',p_payload->'content',
    ARRAY(SELECT jsonb_array_elements_text(p_payload->'categories')),p_payload->>'color',p_user_id,p_copy_of,now(),now())
  RETURNING id INTO v_page;
  UPDATE public.notes_sections s SET tree_version = tree_version + 1, updated_at = now()
   WHERE s.id = p_section AND s.notebook_id = p_notebook AND public.notes_notebook_role(p_user_id,s.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  RETURN v_page;
END;
$$;

-- From sql/reducers/notes_import_batch_create.sql
CREATE OR REPLACE FUNCTION public.notes_import_batch_create(
  p_user_id bigint, p_package jsonb, p_package_sha256 text, p_operation_id uuid, p_request_digest text,
  p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
  v_batch uuid;
  v_mode text := p_package->>'targetMode';
  v_notebook uuid;
  v_section uuid;
  v_count integer;
  v_total integer;
  v_max integer;
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_batch_create',p_request_digest,NULL);
  IF v_result IS NOT NULL THEN RETURN v_result; END IF;
  IF jsonb_typeof(p_package) IS DISTINCT FROM 'object' OR jsonb_typeof(p_package->'items') IS DISTINCT FROM 'array'
     OR v_mode IS NULL OR v_mode NOT IN ('quick_notes','section')
     OR p_package_sha256 IS NULL OR p_package_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid import' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  v_count := jsonb_array_length(p_package->'items');
  IF v_count NOT BETWEEN 1 AND 500 OR p_package - ARRAY['items','targetMode','targetNotebookId','targetSectionId'] <> '{}' THEN
    RAISE EXCEPTION 'invalid package' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  BEGIN
    v_notebook := (p_package->>'targetNotebookId')::uuid;
    v_section := (p_package->>'targetSectionId')::uuid;
  EXCEPTION WHEN invalid_text_representation THEN
    RAISE EXCEPTION 'invalid target' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END;
  IF (v_mode = 'quick_notes' AND p_package ?| ARRAY['targetNotebookId','targetSectionId'])
     OR (v_mode = 'section' AND (v_notebook IS NULL OR v_section IS NULL
         OR v_notebook = '00000000-0000-0000-0000-000000000000'::uuid
         OR v_section = '00000000-0000-0000-0000-000000000000'::uuid)) THEN
    RAISE EXCEPTION 'invalid target' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  SELECT sum(octet_length(value::text)), max(octet_length(value::text)) INTO v_total, v_max
    FROM jsonb_array_elements(p_package->'items');
  IF v_total > 2097152 OR v_max > 262144 THEN
    RAISE EXCEPTION 'import too large' USING ERRCODE = 'BZ336', HINT = '{"type":"invalidArguments","slug":"notes_document_too_large"}';
  END IF;
  PERFORM public.notes_import_check_json(p_package);
  IF (SELECT count(*) FROM public.notes_import_batches
       WHERE owner_user_id = p_user_id AND status IN ('staged','running','paused')) >= 5 THEN
    RAISE EXCEPTION 'too many open imports' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_import_open_limit"}';
  END IF;
  IF v_mode = 'section' THEN
    PERFORM public.notes_import_target(p_user_id,v_mode,v_notebook,v_section);
  END IF;
  INSERT INTO public.notes_import_batches(owner_user_id,package_sha256,target_mode,target_notebook_id,
    target_section_id,total_items,pending_count,raw_bytes_total)
  VALUES (p_user_id,p_package_sha256,v_mode,v_notebook,v_section,v_count,v_count,v_total)
  RETURNING id INTO v_batch;
  INSERT INTO public.notes_import_items(owner_user_id,batch_id,ordinal,raw_payload)
    SELECT p_user_id,v_batch,ordinality,value FROM jsonb_array_elements(p_package->'items') WITH ORDINALITY;
  RETURN public.notes_import_finish(p_user_id,v_batch,'import_batch_create',p_operation_id,p_request_digest,p_request_id,p_ip);
END;
$$;

-- From sql/reducers/notes_import_batch_run.sql
CREATE OR REPLACE FUNCTION public.notes_import_batch_run(
  p_user_id bigint, p_batch_id uuid, p_expected_revision bigint, p_limit integer,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
  v_batch public.notes_import_batches;
  v_ids uuid[];
  v_lock bigint;
  v_notebook uuid;
  v_section uuid;
  v_item public.notes_import_items;
  v_source public.notes_page_import_sources;
  v_page public.notes_pages;
  v_payload jsonb;
  v_state text;
  v_diff jsonb;
  v_modified timestamptz;
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_batch_run',p_request_digest,p_batch_id);
  IF v_result IS NOT NULL THEN RETURN v_result; END IF;
  v_batch := public.notes_import_batch_open(p_user_id,p_batch_id,p_expected_revision);
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 50 OR v_batch.pending_count = 0 THEN
    RAISE EXCEPTION 'invalid run' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  v_ids := ARRAY(SELECT id FROM public.notes_import_items
    WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND state = 'pending'
    ORDER BY ordinal LIMIT p_limit);
  -- Serialize overlapping imports even when records arrive in reverse order.
  FOR v_lock IN SELECT DISTINCT public.notes_import_source_lock(p_user_id,raw_payload)
    FROM public.notes_import_items WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = ANY(v_ids)
    ORDER BY 1
  LOOP
    PERFORM pg_advisory_xact_lock(v_lock);
  END LOOP;
  SELECT * INTO v_notebook,v_section FROM public.notes_import_target(
    p_user_id,v_batch.target_mode,v_batch.target_notebook_id,v_batch.target_section_id);
  -- Only the destination changes structurally. Lock existing pages in UUID order
  -- before touching item/source rows. A committed deletion releases its identity.
  PERFORM p.id FROM public.notes_pages p
    JOIN public.notes_page_import_sources s ON s.page_id = p.id AND s.owner_user_id = p_user_id
    JOIN public.notes_import_items i ON i.owner_user_id = p_user_id AND i.batch_id = p_batch_id
      AND i.id = ANY(v_ids) AND s.source_account_key = btrim(i.raw_payload->>'sourceAccountKey')
      AND s.source_item_id = btrim(i.raw_payload->>'sourceItemId')
   WHERE p.owner_user_id = p_user_id ORDER BY p.id FOR UPDATE OF p;
  FOR v_item IN SELECT * FROM public.notes_import_items
    WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = ANY(v_ids) ORDER BY ordinal
  LOOP
    v_payload := public.notes_import_normalize(v_item.raw_payload);
    v_diff := NULL;
    v_page := NULL;
    IF v_payload ? 'reason' THEN
      v_state := CASE WHEN v_payload->>'reason' = 'missing_identity' THEN 'missing_identity' ELSE 'invalid_record' END;
    ELSE
      v_modified := (v_payload->>'sourceModifiedAt')::timestamptz;
      SELECT * INTO v_source FROM public.notes_page_import_sources
       WHERE owner_user_id = p_user_id AND source_account_key = v_payload->>'sourceAccountKey'
         AND source_item_id = v_payload->>'sourceItemId';
      IF NOT FOUND THEN
        v_page.id := public.notes_import_insert_page(p_user_id,v_notebook,v_section,v_payload,NULL);
        v_page.revision := 1;
        INSERT INTO public.notes_page_import_sources(page_id,owner_user_id,source_account_key,source_item_id,
          source_created_at,source_modified_at,source_payload_digest,last_imported_revision,last_import_batch_id)
        VALUES (v_page.id,p_user_id,v_payload->>'sourceAccountKey',v_payload->>'sourceItemId',
          (v_payload->>'sourceCreatedAt')::timestamptz,v_modified,v_payload->>'digest',1,p_batch_id);
        v_state := 'imported';
      ELSE
        SELECT * INTO STRICT v_page FROM public.notes_pages WHERE owner_user_id = p_user_id AND id = v_source.page_id;
        IF v_source.source_payload_digest = v_payload->>'digest' THEN
          v_state := 'duplicate';
        ELSE
          v_state := 'conflict_diff';
          v_diff := jsonb_build_object(
            'temporalDirection', CASE WHEN v_modified IS NULL OR v_source.source_modified_at IS NULL THEN 'unknown'
                                      WHEN v_modified > v_source.source_modified_at THEN 'newer'
                                      WHEN v_modified < v_source.source_modified_at THEN 'older' ELSE 'same' END,
            'locallyModified',v_page.revision > v_source.last_imported_revision,
            'title',v_page.title IS DISTINCT FROM v_payload->>'title',
            'content',v_page.content IS DISTINCT FROM v_payload->'content',
            'categories',to_jsonb(v_page.categories) IS DISTINCT FROM v_payload->'categories',
            'color',v_page.color IS DISTINCT FROM v_payload->>'color');
        END IF;
      END IF;
    END IF;
    UPDATE public.notes_import_items SET state = v_state, revision = revision + 1,
      raw_payload = CASE WHEN v_state IN ('duplicate','imported') THEN NULL ELSE raw_payload END,
      diff_summary = v_diff, reason = v_payload->>'reason', page_id = v_page.id, page_revision = v_page.revision
     WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = v_item.id;
  END LOOP;
  RETURN public.notes_import_finish(p_user_id,p_batch_id,'import_batch_run',p_operation_id,p_request_digest,p_request_id,p_ip);
END;
$$;

-- From sql/reducers/notes_import_batch_cancel.sql
CREATE OR REPLACE FUNCTION public.notes_import_batch_cancel(
  p_user_id bigint, p_batch_id uuid, p_expected_revision bigint,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_batch_cancel',p_request_digest,p_batch_id);
  IF v_result IS NOT NULL THEN RETURN v_result; END IF;
  PERFORM public.notes_import_batch_open(p_user_id,p_batch_id,p_expected_revision);
  UPDATE public.notes_import_items SET state = 'cancelled', revision = revision + 1,
    raw_payload = NULL, diff_summary = NULL
   WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND raw_payload IS NOT NULL;
  RETURN public.notes_import_finish(p_user_id,p_batch_id,'import_batch_cancel',p_operation_id,p_request_digest,p_request_id,p_ip);
END;
$$;

-- From sql/reducers/notes_import_item_correct.sql
CREATE OR REPLACE FUNCTION public.notes_import_item_correct(
  p_user_id bigint, p_batch_id uuid, p_item_id uuid, p_expected_revision bigint, p_record jsonb,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
  v_item public.notes_import_items;
  v_bytes integer;
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_item_correct',p_request_digest,p_batch_id,p_item_id);
  IF v_result IS NOT NULL THEN RETURN v_result; END IF;
  v_item := public.notes_import_item_open(p_user_id,p_batch_id,p_item_id,p_expected_revision);
  SELECT raw_bytes_total INTO v_bytes FROM public.notes_import_batches WHERE owner_user_id = p_user_id AND id = p_batch_id;
  IF octet_length(p_record::text) > 262144 OR
     v_bytes - octet_length(v_item.raw_payload::text) + octet_length(p_record::text) > 2097152 THEN
    RAISE EXCEPTION 'import too large' USING ERRCODE = 'BZ336', HINT = '{"type":"invalidArguments","slug":"notes_document_too_large"}';
  END IF;
  PERFORM public.notes_import_check_json(p_record,3);
  IF v_item.state NOT IN ('missing_identity','invalid_record') OR public.notes_import_normalize(p_record) ? 'reason' THEN
    RAISE EXCEPTION 'invalid correction' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  UPDATE public.notes_import_items SET raw_payload = p_record, revision = revision + 1, state = 'pending', reason = NULL
   WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = p_item_id;
  RETURN public.notes_import_finish(p_user_id,p_batch_id,'import_item_correct',p_operation_id,p_request_digest,p_request_id,p_ip,p_item_id);
END;
$$;

-- From sql/reducers/notes_import_item_resolve.sql
CREATE OR REPLACE FUNCTION public.notes_import_item_resolve(
  p_user_id bigint, p_batch_id uuid, p_item_id uuid, p_expected_revision bigint,
  p_resolution text, p_expected_page_revision bigint, p_operation_id uuid, p_request_digest text,
  p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
  v_item public.notes_import_items;
  v_batch public.notes_import_batches;
  v_page public.notes_pages;
  v_section uuid;
  v_notebook uuid;
  v_payload jsonb;
  v_state text;
  v_copy_of uuid;
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_item_resolve',p_request_digest,p_batch_id,p_item_id);
  IF v_result IS NOT NULL THEN RETURN v_result; END IF;
  v_item := public.notes_import_item_open(p_user_id,p_batch_id,p_item_id,p_expected_revision);
  IF v_item.state <> 'conflict_diff' OR p_resolution IS NULL
     OR p_resolution NOT IN ('keep_existing','save_as_copy','apply_update') THEN
    RAISE EXCEPTION 'invalid resolution' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(public.notes_import_source_lock(p_user_id,v_item.raw_payload));
  v_payload := public.notes_import_normalize(v_item.raw_payload);
  IF v_payload ? 'reason' THEN
    RAISE EXCEPTION 'invalid import record' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_document"}';
  END IF;
  IF p_resolution = 'save_as_copy' THEN
    SELECT * INTO STRICT v_batch FROM public.notes_import_batches WHERE owner_user_id = p_user_id AND id = p_batch_id;
    SELECT * INTO v_notebook,v_section FROM public.notes_import_target(
      p_user_id,v_batch.target_mode,v_batch.target_notebook_id,v_batch.target_section_id);
  ELSIF p_resolution = 'apply_update' THEN
    SELECT section_id INTO v_section FROM public.notes_pages WHERE id = v_item.page_id AND owner_user_id = p_user_id;
    PERFORM 1 FROM public.notes_sections s
     WHERE s.id = v_section AND public.notes_notebook_role(p_user_id,s.notebook_id) = 'owner' FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'section changed' USING ERRCODE = 'BZ338', HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
    END IF;
  END IF;
  SELECT p.* INTO v_page FROM public.notes_pages p
    JOIN public.notes_page_import_sources s ON s.owner_user_id = p_user_id AND s.page_id = p.id
   WHERE p.id = v_item.page_id AND p.owner_user_id = p_user_id
     AND s.source_account_key = v_payload->>'sourceAccountKey' AND s.source_item_id = v_payload->>'sourceItemId'
     AND public.notes_notebook_role(p_user_id,p.notebook_id) = 'owner' FOR UPDATE OF p;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF p_resolution = 'apply_update' THEN
    IF v_page.section_id IS DISTINCT FROM v_section THEN
      RAISE EXCEPTION 'section changed' USING ERRCODE = 'BZ338', HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
    END IF;
    IF v_page.revision IS DISTINCT FROM p_expected_page_revision THEN
      RAISE EXCEPTION 'stale page' USING ERRCODE = 'BZ337', HINT = '{"type":"conflict","slug":"notes_revision_conflict"}';
    END IF;
    UPDATE public.notes_pages SET title = v_payload->>'title', content = v_payload->'content',
      categories = ARRAY(SELECT jsonb_array_elements_text(v_payload->'categories')), color = v_payload->>'color',
      updated_at = now(), updated_by_user_id = p_user_id, revision = revision + 1
     WHERE owner_user_id = p_user_id AND id = v_page.id AND section_id = v_section AND revision = p_expected_page_revision
     RETURNING revision INTO STRICT v_page.revision;
    UPDATE public.notes_page_import_sources SET source_payload_digest = v_payload->>'digest',
      last_imported_revision = v_page.revision, last_import_batch_id = p_batch_id,
      source_created_at = coalesce(source_created_at,(v_payload->>'sourceCreatedAt')::timestamptz),
      source_modified_at = (v_payload->>'sourceModifiedAt')::timestamptz
     WHERE owner_user_id = p_user_id AND page_id = v_page.id;
    v_state := 'resolved_updated';
  ELSIF p_resolution = 'save_as_copy' THEN
    -- Shared notebooks cannot reference pages outside their own notebook.
    v_copy_of := v_page.id;
    IF v_page.notebook_id <> v_notebook AND EXISTS (
      SELECT 1 FROM public.notes_notebooks n
       WHERE n.id = v_notebook AND n.owner_user_id = p_user_id AND n.is_shared
    ) THEN
      v_copy_of := NULL;
    END IF;
    v_page.id := public.notes_import_insert_page(p_user_id,v_notebook,v_section,v_payload,v_copy_of);
    v_page.revision := 1;
    v_state := 'resolved_copied';
  ELSE
    v_state := 'resolved_kept';
  END IF;
  UPDATE public.notes_import_items SET raw_payload = NULL, revision = revision + 1, state = v_state,
    diff_summary = diff_summary - ARRAY['locallyModified','temporalDirection'],
    page_id = v_page.id, page_revision = v_page.revision
   WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = p_item_id;
  RETURN public.notes_import_finish(p_user_id,p_batch_id,'import_item_resolve',p_operation_id,p_request_digest,p_request_id,p_ip,p_item_id);
END;
$$;

-- From sql/reducers/notes_import_batch_json.sql
CREATE OR REPLACE FUNCTION public.notes_import_batch_json(p_batch public.notes_import_batches)
RETURNS jsonb LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
  SELECT jsonb_build_object(
    'batchId',p_batch.id,'status',p_batch.status,'revision',p_batch.revision,
    'targetMode',p_batch.target_mode,'targetNotebookId',p_batch.target_notebook_id,
    'targetSectionId',p_batch.target_section_id,'packageSha256',p_batch.package_sha256,
    'totalItems',p_batch.total_items,'importedCount',p_batch.imported_count,
    'duplicateCount',p_batch.duplicate_count,'conflictCount',p_batch.conflict_count,
    'invalidCount',p_batch.invalid_count,'skippedCount',p_batch.skipped_count,
    'resolvedCount',p_batch.resolved_count,'pendingCount',p_batch.pending_count,
    'rawBytesTotal',p_batch.raw_bytes_total,'createdAt',public.notes_iso_utc(p_batch.created_at),
    'updatedAt',public.notes_iso_utc(p_batch.updated_at))
$$;

-- From sql/reducers/notes_import_batch_get.sql
CREATE OR REPLACE FUNCTION public.notes_import_batch_get(p_user_id bigint, p_batch_id uuid)
RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  SELECT public.notes_import_batch_json(b) INTO v_result FROM public.notes_import_batches b
   WHERE owner_user_id = p_user_id AND id = p_batch_id
     AND p_user_id = NULLIF(current_setting('app.current_user_id', true),'')::bigint
     AND public.notes_account_active(p_user_id) = 'active';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  RETURN v_result;
END;
$$;

-- From sql/reducers/notes_import_batches_list.sql
CREATE OR REPLACE FUNCTION public.notes_import_batches_list(p_user_id bigint, p_limit integer DEFAULT 50, p_cursor uuid DEFAULT NULL)
RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_after timestamptz;
  v_result jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
    RAISE EXCEPTION 'invalid query' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
  END IF;
  IF p_cursor IS NOT NULL THEN
    v_after := (public.notes_import_batch_get(p_user_id,p_cursor)->>'createdAt')::timestamptz;
  END IF;
  WITH limited AS (
    SELECT b.id,b.created_at,public.notes_import_batch_json(b) AS item FROM public.notes_import_batches b
     WHERE owner_user_id = p_user_id AND p_user_id = NULLIF(current_setting('app.current_user_id', true),'')::bigint
       AND public.notes_account_active(p_user_id) = 'active'
       AND (p_cursor IS NULL OR (created_at,id) < (v_after,p_cursor))
     ORDER BY created_at DESC,id DESC LIMIT p_limit + 1
  ), numbered AS (
    SELECT *,row_number() OVER (ORDER BY created_at DESC,id DESC) AS rn FROM limited
  )
  SELECT jsonb_build_object('items',coalesce(jsonb_agg(item ORDER BY rn) FILTER (WHERE rn <= p_limit),'[]'),
    'nextCursor',CASE WHEN count(*) > p_limit THEN max(id::text) FILTER (WHERE rn = p_limit) END)
    INTO v_result FROM numbered;
  RETURN v_result;
END;
$$;

-- From sql/reducers/notes_import_items_list.sql
CREATE OR REPLACE FUNCTION public.notes_import_items_list(
  p_user_id bigint, p_batch_id uuid, p_state text DEFAULT NULL, p_limit integer DEFAULT 50, p_cursor integer DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
BEGIN
  PERFORM public.notes_import_batch_get(p_user_id,p_batch_id);
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_cursor NOT BETWEEN 1 AND 500
     OR p_state NOT IN ('pending','missing_identity','invalid_record','conflict_diff','imported','duplicate',
                        'resolved_updated','resolved_kept','resolved_copied','skipped','cancelled') THEN
    RAISE EXCEPTION 'invalid query' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
  END IF;
  WITH limited AS (
    SELECT ordinal,jsonb_build_object('itemId',id,'ordinal',ordinal,'state',state,'revision',revision,
      'reason',reason,'pageId',page_id,'pageRevision',page_revision,'diffSummary',diff_summary,
      'rawPayload',raw_payload) AS item
    FROM public.notes_import_items WHERE owner_user_id = p_user_id AND batch_id = p_batch_id
      AND (p_state IS NULL OR state = p_state) AND ordinal > coalesce(p_cursor,0)
    ORDER BY ordinal LIMIT p_limit + 1
  ), numbered AS (
    SELECT *,row_number() OVER (ORDER BY ordinal) AS rn FROM limited
  )
  SELECT jsonb_build_object('items',coalesce(jsonb_agg(item ORDER BY rn) FILTER (WHERE rn <= p_limit),'[]'),
    'nextCursor',CASE WHEN count(*) > p_limit THEN max(ordinal) FILTER (WHERE rn = p_limit) END)
    INTO v_result FROM numbered;
  RETURN v_result;
END;
$$;

-- From sql/reducers/notes_import_origin.sql
-- Never expose the account key or the external item id.
CREATE OR REPLACE FUNCTION public.notes_import_origin(p_user_id bigint, p_page_id uuid)
RETURNS jsonb LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
  SELECT coalesce((SELECT jsonb_build_object('importOrigin',jsonb_build_object(
      'source','outlook','sourceCreatedAt',public.notes_iso_utc(s.source_created_at),
      'sourceModifiedAt',public.notes_iso_utc(s.source_modified_at),
      'lastImportedRevision',s.last_imported_revision,'lastImportBatchId',s.last_import_batch_id))
    FROM public.notes_page_import_sources s
    WHERE s.owner_user_id = p_user_id AND s.page_id = p_page_id
      AND p_user_id = NULLIF(current_setting('app.current_user_id',true),'')::bigint), '{}'::jsonb)
$$;

-- From sql/reducers/notes_prune_import_batches.sql
-- audit: EXEMPT worker-only bounded retention. Source identity survives pruning.
CREATE OR REPLACE FUNCTION public.notes_prune_import_batches(p_batch_size integer DEFAULT 5000)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
DECLARE
  v_cutoff timestamptz;
  v_count bigint;
BEGIN
  IF p_batch_size IS NULL OR p_batch_size NOT BETWEEN 1 AND 50000 THEN
    RAISE EXCEPTION 'invalid batch size' USING ERRCODE = 'BZ040',
      HINT = '{"type":"invalidArguments","param":"p_batch_size"}';
  END IF;
  v_cutoff := now() - make_interval(days => public.cron_retention_days('notes_import_batches_retain_days',30));
  WITH victims AS (
    SELECT id,owner_user_id FROM public.notes_import_batches
    WHERE status IN ('completed','completed_with_errors','cancelled') AND updated_at < v_cutoff
    ORDER BY updated_at,id LIMIT p_batch_size
  )
  DELETE FROM public.notes_import_batches b USING victims v
   WHERE b.id = v.id AND b.owner_user_id = v.owner_user_id
     AND b.status IN ('completed','completed_with_errors','cancelled') AND b.updated_at < v_cutoff;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;

REVOKE ALL ON FUNCTION public.notes_prune_import_batches(integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_prune_import_batches(integer) TO setjoin_worker;

-- From sql/reducers/notes_tree.sql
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

-- From sql/reducers/notes_mail_refs.sql
-- notes_mail_refs.sql — E01 (#998, ARCH-045) zero-copy live-authorized mail
-- references and quick-notes mail workflows.
--
-- public.notes_page_email_refs stores ONLY (id, owner_user_id, page_id,
-- source_mailbox_id, source_message_id, source_received_at, created_at) — no
-- copied subject, body, sender, snippet, or digest, and no FK to mailboxes or
-- messages. Every read resolves live authorization through the two worker-owned
-- SECURITY DEFINER STABLE helpers below (pinned search_path, no PUBLIC EXECUTE,
-- explicit EXECUTE to setjoin_app and setjoin_worker).
--
-- Global lock order (extends notes_pages.sql):
--   ① advisory lock (owner, operation_id) + receipt replay
--   ①b advisory lock (owner, mailbox_id, message_id, received_at)
--   → live notes_mail_ref_can_read (BZ334 on false; zero side effects)
--   → ② notes_quick_ensure (quick create path only)
--   → ④ section row FOR UPDATE
--   → ⑤ page row FOR UPDATE
--   → ⑥ insert/delete/receipt/audit/notify
-- audit: EXEMPT mutations audit via notes_audit_write in the same transaction.

CREATE OR REPLACE FUNCTION public.notes_mail_ref_can_read(
  p_user_id     BIGINT,
  p_mailbox_id  BIGINT,
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc BIGINT;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RETURN false;
  END IF;
  IF p_mailbox_id IS NULL OR p_message_id IS NULL OR p_received_at IS NULL THEN
    RETURN false;
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RETURN false;
  END IF;
  IF public.check_user_app_entitlement(p_user_id, 'mail') IS DISTINCT FROM true THEN
    RETURN false;
  END IF;
  RETURN EXISTS (
    SELECT 1
      FROM public.mailboxes m
      JOIN public.messages msg
        ON msg.mailbox_id = m.id
     WHERE m.id = p_mailbox_id
       AND m.enabled
       AND public.mailbox_lifecycle_access_allowed(m.id)
       AND (
         m.user_id = p_user_id
         OR EXISTS (
           SELECT 1
             FROM public.mailbox_delegates md
            WHERE md.mailbox_id = m.id
              AND md.user_id = p_user_id
              AND md.permission IN ('read', 'send_as', 'send_on_behalf', 'full_access')
         )
       )
       AND msg.id = p_message_id
       AND msg.received_at = p_received_at
       AND msg.deleted_at IS NULL
       AND NOT msg.is_deleted
       AND NOT EXISTS (
         SELECT 1
           FROM public.quarantined_messages qm
          WHERE qm.mailbox_id = msg.mailbox_id
            AND qm.message_id = msg.id
            AND qm.released_at IS NULL
            AND qm.rejected_at IS NULL
       )
       AND NOT EXISTS (
         SELECT 1
           FROM public.message_tags mt
           JOIN public.tags t
             ON t.id = mt.tag_id
            AND t.mailbox_id = msg.mailbox_id
          WHERE mt.message_id = msg.id
            AND mt.received_at = msg.received_at
            AND t.exclusive_group = 'quarantine'
       )
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_mail_ref_resolve_one(
  p_ref_id      UUID,
  p_user_id     BIGINT,
  p_mailbox_id  BIGINT,
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc BIGINT;
  v_out jsonb;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RETURN jsonb_build_object('id', p_ref_id, 'state', 'inaccessible');
  END IF;
  IF p_mailbox_id IS NULL OR p_message_id IS NULL OR p_received_at IS NULL THEN
    RETURN jsonb_build_object('id', p_ref_id, 'state', 'inaccessible');
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RETURN jsonb_build_object('id', p_ref_id, 'state', 'inaccessible');
  END IF;
  IF public.check_user_app_entitlement(p_user_id, 'mail') IS DISTINCT FROM true THEN
    RETURN jsonb_build_object('id', p_ref_id, 'state', 'inaccessible');
  END IF;

  SELECT jsonb_build_object(
           'id', p_ref_id,
           'state', 'available',
           'mailboxId', msg.mailbox_id,
           'messageId', msg.id,
           'receivedAt', public.notes_iso_utc(msg.received_at),
           'subject', msg.subject,
           'fromAddr', msg.from_addr,
           'fromName', msg.from_name,
           'snippet', left(COALESCE(msg.body_text, ''), 160)
         )
    INTO v_out
    FROM public.mailboxes m
    JOIN public.messages msg
      ON msg.mailbox_id = m.id
   WHERE m.id = p_mailbox_id
     AND m.enabled
     AND public.mailbox_lifecycle_access_allowed(m.id)
     AND (
       m.user_id = p_user_id
       OR EXISTS (
         SELECT 1
           FROM public.mailbox_delegates md
          WHERE md.mailbox_id = m.id
            AND md.user_id = p_user_id
            AND md.permission IN ('read', 'send_as', 'send_on_behalf', 'full_access')
       )
     )
     AND msg.id = p_message_id
     AND msg.received_at = p_received_at
     AND msg.deleted_at IS NULL
     AND NOT msg.is_deleted
     AND NOT EXISTS (
       SELECT 1
         FROM public.quarantined_messages qm
        WHERE qm.mailbox_id = msg.mailbox_id
          AND qm.message_id = msg.id
          AND qm.released_at IS NULL
          AND qm.rejected_at IS NULL
     )
     AND NOT EXISTS (
       SELECT 1
         FROM public.message_tags mt
         JOIN public.tags t
           ON t.id = mt.tag_id
          AND t.mailbox_id = msg.mailbox_id
        WHERE mt.message_id = msg.id
          AND mt.received_at = msg.received_at
          AND t.exclusive_group = 'quarantine'
     );

  RETURN COALESCE(v_out, jsonb_build_object('id', p_ref_id, 'state', 'inaccessible'));
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_mail_refs_json(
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
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  RETURN COALESCE((
    SELECT jsonb_agg(
             public.notes_mail_ref_resolve_one(
               r.id,
               p_user_id,
               r.source_mailbox_id,
               r.source_message_id,
               r.source_received_at
             )
             ORDER BY r.created_at ASC, r.id ASC
           )
      FROM public.notes_page_email_refs r
     WHERE r.owner_user_id = p_user_id
       AND r.page_id = p_page_id
  ), '[]'::jsonb);
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_quick_page_from_mail(
  p_user_id        BIGINT,
  p_mailbox_id     BIGINT,
  p_message_id     BIGINT,
  p_received_at    TIMESTAMPTZ,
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
  v_existing_ref   UUID;
  v_existing_page  UUID;
  v_notebook_id    UUID;
  v_section_id     UUID;
  v_parent_page_id UUID;
  v_position       BIGINT;
  v_revision       BIGINT;
  v_tree_version   BIGINT;
  v_title          TEXT;
  v_content        JSONB;
  v_categories     TEXT[];
  v_color          TEXT;
  v_search_text    TEXT;
  v_page_id        UUID;
  v_ref_id         UUID;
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

  -- Lock order ①: (owner, operation_id) advisory xact lock, then receipt replay.
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'quick_page_from_mail', p_request_digest,
    jsonb_build_object('mailbox', p_mailbox_id, 'message', p_message_id, 'received', p_received_at)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  IF p_mailbox_id IS NULL OR p_mailbox_id < 1
     OR p_message_id IS NULL OR p_message_id < 1
     OR p_received_at IS NULL THEN
    RAISE EXCEPTION 'notes mail source is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;

  -- Lock order ①b: (owner, mail) advisory xact lock.
  PERFORM pg_advisory_xact_lock(
    hashtextextended(
      'notes_mail_ref:' || p_user_id::text || ':' || p_mailbox_id::text || ':' ||
      p_message_id::text || ':' || public.notes_iso_utc(p_received_at),
      0
    )
  );

  -- Live mail authorization check BEFORE any side-effect notebook creation.
  IF public.notes_mail_ref_can_read(p_user_id, p_mailbox_id, p_message_id, p_received_at) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  v_title := public.notes_title_normalize(COALESCE(p_title, ''));
  v_content := COALESCE(p_content, '{"type":"doc","content":[]}'::jsonb);
  PERFORM public.notes_content_validate(v_content);
  v_search_text := public.notes_content_search_text(v_content);
  v_categories := public.notes_categories_normalize(p_categories);
  v_color := public.notes_color_validate(p_color);

  -- Check if this owner already has a live page linked to this mail.
  SELECT r.id, r.page_id, p.notebook_id, p.section_id
    INTO v_existing_ref, v_existing_page, v_notebook_id, v_section_id
    FROM public.notes_page_email_refs r
    JOIN public.notes_pages p
      ON p.id = r.page_id
     AND p.owner_user_id = p_user_id
   WHERE r.owner_user_id = p_user_id
     AND r.source_mailbox_id = p_mailbox_id
     AND r.source_message_id = p_message_id
     AND r.source_received_at = p_received_at
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';

  IF v_existing_page IS NOT NULL THEN
    -- Lock order ④ -> ⑤ on the existing page's actual section/page.
    SELECT s.tree_version
      INTO v_tree_version
      FROM public.notes_sections s
     WHERE s.id = v_section_id
       AND s.notebook_id = v_notebook_id
       AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes conflict'
        USING ERRCODE = 'BZ338',
              HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
    END IF;

    SELECT p.parent_page_id, p.position, p.revision
      INTO v_parent_page_id, v_position, v_revision
      FROM public.notes_pages p
     WHERE p.id = v_existing_page
       AND p.owner_user_id = p_user_id
       AND p.notebook_id = v_notebook_id
       AND p.section_id = v_section_id
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes conflict'
        USING ERRCODE = 'BZ338',
              HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
    END IF;
    PERFORM 1
      FROM public.notes_page_email_refs r
     WHERE r.id = v_existing_ref
       AND r.page_id = v_existing_page
       AND r.owner_user_id = p_user_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes conflict'
        USING ERRCODE = 'BZ338',
              HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
    END IF;

    INSERT INTO public.notes_operation_receipts (
      owner_user_id, operation_id, operation_kind, request_digest,
      result_outcome, result_page_id, result_ref_id, result_revision,
      result_notebook_id, result_section_id, result_parent_page_id, result_position,
      result_source_tree_version, result_target_tree_version, created_at
    ) VALUES (
      p_user_id, p_operation_id, 'quick_page_from_mail', p_request_digest,
      'existing', v_existing_page, v_existing_ref, v_revision,
      v_notebook_id, v_section_id, v_parent_page_id, v_position,
      v_tree_version, v_tree_version, v_now
    );

    RETURN jsonb_build_object(
      'outcome', 'existing',
      'id', v_existing_page,
      'pageId', v_existing_page,
      'refId', v_existing_ref,
      'notebookId', v_notebook_id,
      'sectionId', v_section_id,
      'parentPageId', v_parent_page_id,
      'position', v_position,
      'revision', v_revision,
      'sourceTreeVersion', v_tree_version,
      'targetTreeVersion', v_tree_version
    );
  END IF;

  -- Lock order ②: quick notes container ensure.
  SELECT e.notebook_id, e.section_id
    INTO v_notebook_id, v_section_id
    FROM public.notes_quick_notes_ensure(p_user_id) AS e;

  -- Lock order ④: section row FOR UPDATE.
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

  -- Lock order ⑤/⑥: insert page, zero-copy mail ref, tree_version bump,
  -- receipt, audit, and notify in one transaction.
  INSERT INTO public.notes_pages (
    owner_user_id, notebook_id, section_id, parent_page_id, position,
    title, content, content_schema_version, search_text, revision,
    categories, color, updated_by_user_id, created_at, updated_at
  ) VALUES (
    p_user_id, v_notebook_id, v_section_id, NULL, v_position,
    v_title, v_content, 1, v_search_text, 1,
    v_categories, v_color, p_user_id, v_now, v_now
  )
  RETURNING id INTO v_page_id;

  INSERT INTO public.notes_page_email_refs (
    owner_user_id, page_id, source_mailbox_id, source_message_id, source_received_at, created_at
  ) VALUES (
    p_user_id, v_page_id, p_mailbox_id, p_message_id, p_received_at, v_now
  )
  RETURNING id INTO v_ref_id;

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
    result_outcome, result_page_id, result_ref_id, result_revision,
    result_notebook_id, result_section_id, result_parent_page_id, result_position,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'quick_page_from_mail', p_request_digest,
    'created', v_page_id, v_ref_id, 1,
    v_notebook_id, v_section_id, NULL, v_position,
    v_tree_version, v_tree_version, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_notebook_id, 'page.create', 'page', v_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.notes_audit_write(
    p_user_id, v_notebook_id, 'page.mail_ref_attach', 'page', v_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.created',
      'pageId', v_page_id,
      'refId', v_ref_id,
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
    'refId', v_ref_id,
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

CREATE OR REPLACE FUNCTION public.notes_page_mail_ref_attach(
  p_user_id        BIGINT,
  p_page_id        UUID,
  p_mailbox_id     BIGINT,
  p_message_id     BIGINT,
  p_received_at    TIMESTAMPTZ,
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
  v_revision      BIGINT;
  v_existing_ref  UUID;
  v_existing_page UUID;
  v_ref_count     BIGINT;
  v_ref_id        UUID;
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

  -- Lock order ①: (owner, operation_id) advisory xact lock, then receipt replay.
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'page_mail_ref_attach', p_request_digest,
    jsonb_build_object('mailbox', p_mailbox_id, 'message', p_message_id, 'received', p_received_at, 'pageId', p_page_id)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  IF p_page_id IS NULL
     OR p_mailbox_id IS NULL OR p_mailbox_id < 1
     OR p_message_id IS NULL OR p_message_id < 1
     OR p_received_at IS NULL THEN
    RAISE EXCEPTION 'notes mail ref attach argument is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;

  -- Lock order ①b: (owner, mail) advisory xact lock.
  PERFORM pg_advisory_xact_lock(
    hashtextextended(
      'notes_mail_ref:' || p_user_id::text || ':' || p_mailbox_id::text || ':' ||
      p_message_id::text || ':' || public.notes_iso_utc(p_received_at),
      0
    )
  );

  IF public.notes_mail_ref_can_read(p_user_id, p_mailbox_id, p_message_id, p_received_at) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  SELECT p.notebook_id, p.section_id
    INTO v_notebook_id, v_section_id
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  -- Lock order ④ -> ⑤.
  PERFORM 1 FROM public.notes_sections s
   WHERE s.id = v_section_id
     AND s.notebook_id = v_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes conflict'
      USING ERRCODE = 'BZ338',
            HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
  END IF;

  SELECT p.revision
    INTO v_revision
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.owner_user_id = p_user_id
     AND p.notebook_id = v_notebook_id
     AND p.section_id = v_section_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes conflict'
      USING ERRCODE = 'BZ338',
            HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
  END IF;

  SELECT r.id, r.page_id
    INTO v_existing_ref, v_existing_page
    FROM public.notes_page_email_refs r
   WHERE r.owner_user_id = p_user_id
     AND r.source_mailbox_id = p_mailbox_id
     AND r.source_message_id = p_message_id
     AND r.source_received_at = p_received_at;

  IF v_existing_ref IS NOT NULL THEN
    IF v_existing_page = p_page_id THEN
      INSERT INTO public.notes_operation_receipts (
        owner_user_id, operation_id, operation_kind, request_digest,
        result_outcome, result_page_id, result_ref_id, result_revision,
        result_notebook_id, result_section_id, created_at
      ) VALUES (
        p_user_id, p_operation_id, 'page_mail_ref_attach', p_request_digest,
        'unchanged', p_page_id, v_existing_ref, v_revision,
        v_notebook_id, v_section_id, v_now
      );
      RETURN jsonb_build_object(
        'outcome', 'unchanged',
        'id', v_existing_ref,
        'refId', v_existing_ref,
        'pageId', p_page_id,
        'notebookId', v_notebook_id,
        'sectionId', v_section_id,
        'revision', v_revision
      );
    END IF;
    RAISE EXCEPTION 'mail reference is already attached to another page'
      USING ERRCODE = 'BZ338',
            HINT = '{"type":"conflict","slug":"notes_mail_ref_conflict"}';
  END IF;

  SELECT count(*) INTO v_ref_count
    FROM public.notes_page_email_refs r
   WHERE r.owner_user_id = p_user_id
     AND r.page_id = p_page_id;
  IF v_ref_count >= 50 THEN
    RAISE EXCEPTION 'notes page mail reference limit exceeded'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_mail_ref_limit"}';
  END IF;

  INSERT INTO public.notes_page_email_refs (
    owner_user_id, page_id, source_mailbox_id, source_message_id, source_received_at, created_at
  ) VALUES (
    p_user_id, p_page_id, p_mailbox_id, p_message_id, p_received_at, v_now
  )
  RETURNING id INTO v_ref_id;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_ref_id, result_revision,
    result_notebook_id, result_section_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'page_mail_ref_attach', p_request_digest,
    'attached', p_page_id, v_ref_id, v_revision,
    v_notebook_id, v_section_id, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_notebook_id, 'page.mail_ref_attach', 'page', p_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.mail_ref_attached',
      'pageId', p_page_id,
      'refId', v_ref_id,
      'notebookId', v_notebook_id,
      'sectionId', v_section_id
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'attached',
    'id', v_ref_id,
    'refId', v_ref_id,
    'pageId', p_page_id,
    'notebookId', v_notebook_id,
    'sectionId', v_section_id,
    'revision', v_revision
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_mail_ref_detach(
  p_user_id        BIGINT,
  p_page_id        UUID,
  p_ref_id         UUID,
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
  v_guc         BIGINT;
  v_replay      jsonb;
  v_notebook_id UUID;
  v_section_id  UUID;
  v_revision    BIGINT;
  v_now         TIMESTAMPTZ := now();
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

  -- Lock order ①: (owner, operation_id) advisory xact lock, then receipt replay.
  IF p_operation_id IS NULL THEN
    RAISE EXCEPTION 'notes operation id is required'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0)
  );
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'page_mail_ref_detach', p_request_digest,
    jsonb_build_object('pageId', p_page_id, 'refId', p_ref_id)
  );
  IF v_replay IS NOT NULL THEN
    RETURN v_replay;
  END IF;

  IF p_page_id IS NULL OR p_ref_id IS NULL THEN
    RAISE EXCEPTION 'notes mail ref detach argument is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;

  SELECT p.notebook_id, p.section_id
    INTO v_notebook_id, v_section_id
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.owner_user_id = p_user_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  -- Lock order ④ -> ⑤.
  PERFORM 1 FROM public.notes_sections s
   WHERE s.id = v_section_id
     AND s.notebook_id = v_notebook_id
     AND public.notes_notebook_role(p_user_id, s.notebook_id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes conflict'
      USING ERRCODE = 'BZ338',
            HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
  END IF;

  SELECT p.revision
    INTO v_revision
    FROM public.notes_pages p
   WHERE p.id = p_page_id
     AND p.owner_user_id = p_user_id
     AND p.notebook_id = v_notebook_id
     AND p.section_id = v_section_id
     AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes conflict'
      USING ERRCODE = 'BZ338',
            HINT = '{"type":"conflict","slug":"notes_tree_conflict"}';
  END IF;

  -- Lock order ⑥: R3 ownership in DELETE WHERE; absent ref returns BZ334.
  DELETE FROM public.notes_page_email_refs r
   WHERE r.id = p_ref_id
     AND r.page_id = p_page_id
     AND r.owner_user_id = p_user_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_ref_id, result_revision,
    result_notebook_id, result_section_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'page_mail_ref_detach', p_request_digest,
    'detached', p_page_id, p_ref_id, v_revision,
    v_notebook_id, v_section_id, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_notebook_id, 'page.mail_ref_detach', 'page', p_page_id,
    p_request_id, p_operation_id, 'success', p_ip
  );
  PERFORM public.app_notify(
    'notes:' || p_user_id::text,
    jsonb_build_object(
      'event', 'page.mail_ref_detached',
      'pageId', p_page_id,
      'refId', p_ref_id,
      'notebookId', v_notebook_id,
      'sectionId', v_section_id
    )::text
  );

  RETURN jsonb_build_object(
    'outcome', 'detached',
    'id', p_ref_id,
    'refId', p_ref_id,
    'pageId', p_page_id,
    'notebookId', v_notebook_id,
    'sectionId', v_section_id,
    'revision', v_revision
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_page_get_by_mail(
  p_user_id     BIGINT,
  p_mailbox_id  BIGINT,
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc     BIGINT;
  v_page_id UUID;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF p_mailbox_id IS NULL OR p_message_id IS NULL OR p_received_at IS NULL THEN
    RETURN NULL;
  END IF;
  IF public.notes_mail_ref_can_read(p_user_id, p_mailbox_id, p_message_id, p_received_at) IS DISTINCT FROM true THEN
    RETURN NULL;
  END IF;
  SELECT r.page_id
    INTO v_page_id
    FROM public.notes_page_email_refs r
   WHERE r.owner_user_id = p_user_id
     AND r.source_mailbox_id = p_mailbox_id
     AND r.source_message_id = p_message_id
     AND r.source_received_at = p_received_at;
  IF v_page_id IS NULL THEN
    RETURN NULL;
  END IF;
  RETURN public.notes_page_get(p_user_id, v_page_id);
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_quick_list(
  p_user_id  BIGINT,
  p_category TEXT DEFAULT NULL,
  p_limit    INTEGER DEFAULT 50,
  p_cursor   TEXT DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc      BIGINT;
  v_category TEXT;
  v_limit    INTEGER := COALESCE(p_limit, 50);
  v_after_ts TIMESTAMPTZ;
  v_after_id UUID;
  v_items    jsonb;
  v_next     text;
BEGIN
  v_guc := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM v_guc THEN
    RAISE EXCEPTION 'notes actor does not match authenticated context'
      USING ERRCODE = '42501';
  END IF;
  IF v_limit < 1 OR v_limit > 100 THEN
    RAISE EXCEPTION 'notes quick list limit is invalid'
      USING ERRCODE = 'BZ335',
            HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
  END IF;
  IF p_category IS NOT NULL THEN
    v_category := btrim(
      regexp_replace(normalize(p_category, NFC), E'[ \t\r\n\f\013]+', ' ', 'g'),
      E' \t\r\n\f\013'
    );
    IF char_length(v_category) > 64 THEN
      RAISE EXCEPTION 'notes quick list category is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_category"}';
    END IF;
    v_category := NULLIF(v_category, '');
  END IF;

  IF p_cursor IS NOT NULL AND p_cursor <> '' THEN
    IF split_part(p_cursor, '|', 1) <> 'v1' THEN
      RAISE EXCEPTION 'notes quick list cursor is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
    END IF;
    BEGIN
      v_after_ts := split_part(p_cursor, '|', 2)::timestamptz;
      v_after_id := split_part(p_cursor, '|', 3)::uuid;
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'notes quick list cursor is invalid'
        USING ERRCODE = 'BZ335',
              HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
    END;
    IF v_after_ts IS NULL OR v_after_id IS NULL THEN
      RAISE EXCEPTION 'notes quick list cursor is invalid'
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
             'title', p.title,
             'snippet', CASE WHEN p.search_text <> '' THEN left(p.search_text, 160) END,
             'content', p.content,
             'contentSchemaVersion', p.content_schema_version,
             'revision', p.revision,
             'categories', to_jsonb(p.categories),
             'color', p.color,
             'createdAt', public.notes_iso_utc(p.created_at),
             'updatedAt', public.notes_iso_utc(p.updated_at),
             'mailRefs', public.notes_page_mail_refs_json(p_user_id, p.id)
           ) || CASE WHEN p.owner_user_id = p_user_id
                      AND public.notes_notebook_role(p_user_id,p.notebook_id) = 'owner'
                     THEN public.notes_import_origin(p_user_id,p.id) ELSE '{}'::jsonb END AS item
      FROM public.notes_pages p
      JOIN public.notes_notebooks n ON n.id = p.notebook_id
     WHERE n.kind = 'quick_notes'
       AND public.notes_notebook_role(p_user_id, p.notebook_id) = 'owner'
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

REVOKE ALL ON FUNCTION public.notes_mail_ref_can_read(BIGINT, BIGINT, BIGINT, TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.notes_mail_ref_resolve_one(UUID, BIGINT, BIGINT, BIGINT, TIMESTAMPTZ) FROM PUBLIC;
DO $notes_mail_ref_ownership$
DECLARE
  v_had_create boolean := false;
BEGIN
  SELECT pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE') INTO v_had_create;
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.notes_mail_ref_can_read(BIGINT, BIGINT, BIGINT, TIMESTAMPTZ) OWNER TO setjoin_worker;
  ALTER FUNCTION public.notes_mail_ref_resolve_one(UUID, BIGINT, BIGINT, BIGINT, TIMESTAMPTZ) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$notes_mail_ref_ownership$;
GRANT EXECUTE ON FUNCTION public.notes_mail_ref_can_read(BIGINT, BIGINT, BIGINT, TIMESTAMPTZ) TO setjoin_app, setjoin_worker;
GRANT EXECUTE ON FUNCTION public.notes_mail_ref_resolve_one(UUID, BIGINT, BIGINT, BIGINT, TIMESTAMPTZ) TO setjoin_app, setjoin_worker;

REVOKE ALL ON FUNCTION public.notes_page_mail_refs_json(BIGINT, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_mail_refs_json(BIGINT, UUID) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_quick_page_from_mail(BIGINT, BIGINT, BIGINT, TIMESTAMPTZ, TEXT, JSONB, TEXT[], TEXT, UUID, TEXT, TEXT, INET) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_quick_page_from_mail(BIGINT, BIGINT, BIGINT, TIMESTAMPTZ, TEXT, JSONB, TEXT[], TEXT, UUID, TEXT, TEXT, INET) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_mail_ref_attach(BIGINT, UUID, BIGINT, BIGINT, TIMESTAMPTZ, UUID, TEXT, TEXT, INET) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_mail_ref_attach(BIGINT, UUID, BIGINT, BIGINT, TIMESTAMPTZ, UUID, TEXT, TEXT, INET) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_mail_ref_detach(BIGINT, UUID, UUID, UUID, TEXT, TEXT, INET) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_mail_ref_detach(BIGINT, UUID, UUID, UUID, TEXT, TEXT, INET) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_get_by_mail(BIGINT, BIGINT, BIGINT, TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_get_by_mail(BIGINT, BIGINT, BIGINT, TIMESTAMPTZ) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_quick_list(BIGINT, TEXT, INTEGER, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_quick_list(BIGINT, TEXT, INTEGER, TEXT) TO setjoin_app, setjoin_worker;

REVOKE ALL ON FUNCTION public.notes_import_check_json(jsonb, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_check_json(jsonb, integer) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_normalize(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_normalize(jsonb) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_source_lock(bigint, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_source_lock(bigint, jsonb) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_begin(bigint, uuid, text, text, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_begin(bigint, uuid, text, text, uuid, uuid) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_batch_open(bigint, uuid, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_batch_open(bigint, uuid, bigint) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_item_open(bigint, uuid, uuid, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_item_open(bigint, uuid, uuid, bigint) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_finish(bigint, uuid, text, uuid, text, text, inet, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_finish(bigint, uuid, text, uuid, text, text, inet, uuid) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_target(bigint, text, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_target(bigint, text, uuid, uuid) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_insert_page(bigint, uuid, uuid, jsonb, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_insert_page(bigint, uuid, uuid, jsonb, uuid) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_batch_create(bigint, jsonb, text, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_batch_create(bigint, jsonb, text, uuid, text, text, inet) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_batch_run(bigint, uuid, bigint, integer, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_batch_run(bigint, uuid, bigint, integer, uuid, text, text, inet) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_batch_cancel(bigint, uuid, bigint, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_batch_cancel(bigint, uuid, bigint, uuid, text, text, inet) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_item_correct(bigint, uuid, uuid, bigint, jsonb, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_item_correct(bigint, uuid, uuid, bigint, jsonb, uuid, text, text, inet) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_item_resolve(bigint, uuid, uuid, bigint, text, bigint, uuid, text, text, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_item_resolve(bigint, uuid, uuid, bigint, text, bigint, uuid, text, text, inet) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_batch_json(public.notes_import_batches) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_batch_json(public.notes_import_batches) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_batch_get(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_batch_get(bigint, uuid) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_batches_list(bigint, integer, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_batches_list(bigint, integer, uuid) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_items_list(bigint, uuid, text, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_items_list(bigint, uuid, text, integer, integer) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_origin(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_origin(bigint, uuid) TO setjoin_app, setjoin_worker;

DO $postcondition$
DECLARE
  v_definers oid[] := ARRAY[
    'public.notes_account_active(bigint)'::regprocedure,
    'public.notes_notebook_role(bigint,uuid)'::regprocedure,
    'public.notes_audit_write(bigint,uuid,text,text,uuid,text,uuid,text,inet)'::regprocedure,
    'public.notes_receipt_replay(bigint,uuid,text,text)'::regprocedure,
    'public.notes_authorized_replay(bigint,uuid,text,text,jsonb)'::regprocedure,
    'public.notes_mail_ref_can_read(bigint,bigint,bigint,timestamptz)'::regprocedure,
    'public.notes_mail_ref_resolve_one(uuid,bigint,bigint,bigint,timestamptz)'::regprocedure
  ];
  v_maintenance oid[] := ARRAY[
    'public.notes_purge_user(bigint)'::regprocedure,
    'public.notes_prune_import_batches(integer)'::regprocedure
  ];
  v_imports oid[];
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_function_privilege('setjoin_app','public.notes_receipt_replay(bigint,uuid,text,text)','EXECUTE')
     OR NOT pg_catalog.has_function_privilege('setjoin_app','public.notes_authorized_replay(bigint,uuid,text,text,jsonb)','EXECUTE')
     OR NOT pg_catalog.has_function_privilege('setjoin_worker','public.notes_import_origin(bigint,uuid)','EXECUTE')
     OR cardinality(public.notes_audit_actions()) <> 27 THEN
    RAISE EXCEPTION 'V021 Notes posture mismatch';
  END IF;

  IF (SELECT count(*) FROM pg_catalog.pg_proc p
       WHERE p.oid = ANY(v_definers) AND p.prosecdef
         AND p.proowner = 'setjoin_worker'::regrole
         AND p.proconfig = ARRAY['search_path=pg_catalog, public']) <> 7 THEN
    RAISE EXCEPTION 'V021 Notes definer ownership or search path mismatch';
  END IF;
  IF (SELECT count(*) FROM pg_catalog.pg_proc p
       WHERE p.oid = ANY(v_maintenance)
         AND NOT pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE')
         AND pg_catalog.has_function_privilege('setjoin_worker',p.oid,'EXECUTE')) <> 2 THEN
    RAISE EXCEPTION 'V021 Notes maintenance privileges mismatch';
  END IF;

  SELECT array_agg(p.oid) INTO v_imports FROM pg_catalog.pg_proc p
   WHERE p.pronamespace = 'public'::regnamespace AND p.proname ~ '^notes_import_';
  IF cardinality(v_imports) IS DISTINCT FROM 19 OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc p
     WHERE p.oid = ANY(v_imports) AND (p.prosecdef
       OR NOT pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE'))
  ) THEN
    RAISE EXCEPTION 'V021 import invoker privileges mismatch';
  END IF;
  -- A NULL proacl implicitly grants EXECUTE to PUBLIC.
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_proc p
      CROSS JOIN LATERAL pg_catalog.aclexplode(
        coalesce(p.proacl, pg_catalog.acldefault('f',p.proowner))) a
     WHERE p.oid = ANY(v_definers || v_maintenance || v_imports)
       AND a.grantee = 0 AND a.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'V021 PUBLIC function execution must be revoked';
  END IF;

  -- Check each effective privilege independently (a comma list tests ANY).
  -- Enumerating the owner default includes every privilege on this PG version.
  IF (SELECT count(*) FROM pg_catalog.pg_class c
       WHERE c.oid IN ('public.notes_import_batches'::regclass,'public.notes_import_items'::regclass,
                       'public.notes_page_import_sources'::regclass)
         AND c.relkind = 'r' AND c.relowner = current_user::regrole
         AND c.relrowsecurity AND c.relforcerowsecurity
         AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(pg_catalog.acldefault('r',c.relowner)) a
            WHERE a.grantee = c.relowner AND (
              pg_catalog.has_table_privilege('setjoin_app',c.oid,a.privilege_type)
                IS DISTINCT FROM (a.privilege_type IN ('SELECT','INSERT','UPDATE'))
              OR pg_catalog.has_table_privilege('setjoin_worker',c.oid,a.privilege_type)
                IS DISTINCT FROM (a.privilege_type IN ('SELECT','DELETE'))
            )
         )
         AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.aclexplode(c.relacl) a
            WHERE a.grantee = 0 OR (a.is_grantable AND
              a.grantee IN ('setjoin_app'::regrole,'setjoin_worker'::regrole))
         )) <> 3 THEN
    RAISE EXCEPTION 'V021 Notes import table privileges or RLS mismatch';
  END IF;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (21);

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
        'import_batch_create', 'import_batch_run', 'import_item_correct', 'import_item_resolve', 'import_batch_cancel'
    )),
    DROP CONSTRAINT notes_operation_receipts_outcome_check,
    ADD CONSTRAINT notes_operation_receipts_outcome_check CHECK (result_outcome IN (
        'created','renamed','deleted','saved','unchanged','moved','copied','conflict_copy',
        'existing','attached','detached','staged','completed','completed_with_errors','resolved','cancelled'
    ));
ALTER TABLE public.notes_audit_log
    DROP CONSTRAINT notes_audit_log_target_check,
    ADD CONSTRAINT notes_audit_log_target_check CHECK (
        target_type IS NULL OR target_type IN ('notebook','section','page','import_batch','import_item')
    );

-- Embedded reducers

-- From sql/reducers/notes_helpers.sql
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
    'import.batch_create',
    'import.batch_run',
    'import.batch_cancel',
    'import.item_correct',
    'import.item_resolve'
  ]::text[]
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
     AND p_target_type NOT IN ('notebook', 'section', 'page', 'import_batch', 'import_item') THEN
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
  v_had_create boolean := has_schema_privilege('setjoin_worker','public','CREATE');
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
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_row RECORD;
  v_out jsonb;
  v_title text;
  v_copied_from uuid;
  v_conflict_base bigint;
BEGIN
  IF p_owner_user_id IS NULL OR p_owner_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_owner_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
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
  IF v_row.operation_kind IS DISTINCT FROM p_operation_kind
     OR v_row.request_digest IS DISTINCT FROM p_request_digest THEN
    RAISE EXCEPTION 'notes idempotency key reused with different request'
      USING ERRCODE = 'BZ339',
            HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
  END IF;

  IF v_row.operation_kind IN ('import_batch_create','import_batch_run','import_batch_cancel',
                               'import_item_correct','import_item_resolve') THEN
    -- Never reconstruct an earlier response from mutable (or pruned) batch rows.
    v_out := jsonb_strip_nulls(jsonb_build_object(
      'batchId', v_row.result_batch_id, 'revision', v_row.result_revision,
      'status', v_row.result_batch_status, 'outcome', v_row.result_outcome,
      'itemId', v_row.result_item_id, 'itemRevision', v_row.result_item_revision,
      'pageId', v_row.result_page_id
    ));
  ELSIF v_row.operation_kind IN ('notebook_create', 'notebook_rename') THEN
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

-- From sql/reducers/notes_purge_user.sql
-- notes_purge_user.sql — the single account-erasure purge path for Notes
-- (plan §3.2 F / §6.5 #11). SECURITY INVOKER, worker-only EXECUTE
-- (scripts/provision-roles.sql revokes app EXECUTE). Invoked by
-- rust_admin_user_delete and scim_delete_user BEFORE DELETE FROM users; every
-- Notes ownership/structure FK into users(id) is ON DELETE RESTRICT, so a
-- missed purge fails closed at user deletion.
--
-- Deletion order: import items, batches, sources, mail refs → pages → sections → notebooks → operation receipts. The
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
  DELETE FROM public.notes_import_items WHERE owner_user_id = p_user_id;
  DELETE FROM public.notes_import_batches WHERE owner_user_id = p_user_id;
  DELETE FROM public.notes_page_import_sources WHERE owner_user_id = p_user_id;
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
  p_user_id bigint, p_operation_id uuid, p_kind text, p_digest text, p_batch_id uuid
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
  v_result := public.notes_receipt_replay(p_user_id, p_operation_id, p_kind, p_digest);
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
  RETURN public.notes_receipt_replay(p_user_id,p_operation_id,p_kind,p_digest);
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
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_item_correct',p_request_digest,p_batch_id);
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
BEGIN
  v_result := public.notes_import_begin(p_user_id,p_operation_id,'import_item_resolve',p_request_digest,p_batch_id);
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
    v_page.id := public.notes_import_insert_page(p_user_id,v_notebook,v_section,v_payload,v_page.id);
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
    'containerKind', n.kind,
    'mailRefs', public.notes_page_mail_refs_json(p_user_id, p.id)
  ) || CASE WHEN p.owner_user_id = p_user_id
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

REVOKE ALL ON FUNCTION public.notes_import_check_json(jsonb, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_check_json(jsonb, integer) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_normalize(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_normalize(jsonb) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_source_lock(bigint, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_source_lock(bigint, jsonb) TO setjoin_app;
REVOKE ALL ON FUNCTION public.notes_import_begin(bigint, uuid, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_import_begin(bigint, uuid, text, text, uuid) TO setjoin_app;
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
GRANT EXECUTE ON FUNCTION public.notes_import_origin(bigint, uuid) TO setjoin_app;

DO $postcondition$
BEGIN
  IF (SELECT count(*) FROM pg_catalog.pg_class
       WHERE oid IN ('public.notes_import_batches'::regclass,'public.notes_import_items'::regclass,
                     'public.notes_page_import_sources'::regclass)
         AND relowner = current_user::regrole AND relrowsecurity AND relforcerowsecurity
         AND NOT has_table_privilege('setjoin_app',oid,'DELETE,TRUNCATE')) <> 3
     OR has_function_privilege('setjoin_app','public.notes_prune_import_batches(integer)','EXECUTE')
     OR NOT has_function_privilege('setjoin_worker','public.notes_prune_import_batches(integer)','EXECUTE')
     OR cardinality(public.notes_audit_actions()) <> 19 THEN
    RAISE EXCEPTION 'V021 Notes posture mismatch';
  END IF;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (21);

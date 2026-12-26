-- V018 / #1037. Direct migration runner owns the transaction.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V018 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
       OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21845) THEN
        RAISE EXCEPTION 'V018 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V018 requires the owned standard V017 prefix';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app')
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V018 isolated runtime roles required';
    END IF;
    IF NOT pg_has_role(current_user, 'setjoin_worker', 'USAGE')
       OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker' AND rolbypassrls AND NOT rolsuper)
       OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app' AND (rolsuper OR rolbypassrls OR rolcreaterole))
       OR to_regclass('public.notes_notebook_members') IS NOT NULL
       OR to_regclass('public.notes_page_attachments') IS NOT NULL
       OR to_regclass('public.blobs') IS NULL OR to_regclass('public.blob_gc_state') IS NULL
       OR to_regclass('public.scope_revocations') IS NULL
       OR to_regprocedure('public.notes_mail_ref_can_read(bigint,bigint,bigint,timestamptz)') IS NULL
       OR NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'public.notes_page_email_refs'::regclass
                       AND conname = 'notes_page_email_refs_page_owner_fk')
       OR (SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace
             AND relname IN ('notes_pages','notes_sections','notes_notebooks','notes_operation_receipts',
                             'notes_page_email_refs','notes_audit_log')
             AND relrowsecurity AND relforcerowsecurity AND relowner = v_owner) <> 6 THEN
        RAISE EXCEPTION 'V018 requires V015 Notes, blob GC, revocation infrastructure and isolated worker';
    END IF;
    IF current_user <> 'setjoin_owner' THEN
        IF (SELECT count(*) FROM pg_catalog.pg_class
            WHERE oid IN ('public.users'::regclass, 'public.mailboxes'::regclass)
              AND relkind IN ('r', 'p') AND relowner = v_owner) <> 2 THEN
            RAISE EXCEPTION 'V018 fresh owned catalog required';
        END IF;
        IF pg_catalog.row_security_active('public.users'::regclass)
           OR pg_catalog.row_security_active('public.mailboxes'::regclass) THEN
            RAISE EXCEPTION 'V018 unrestricted bootstrap visibility required';
        END IF;
        IF EXISTS (SELECT 1 FROM public.users) OR EXISTS (SELECT 1 FROM public.mailboxes) THEN
            RAISE EXCEPTION 'V018 empty bootstrap required';
        END IF;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                        WHERE oid = v_owner AND rolcanlogin
                          AND NOT (rolsuper OR rolbypassrls OR rolcreatedb)) THEN
            RAISE EXCEPTION 'V018 isolated migration owner required';
        END IF;
    END IF;
END;
$preflight$;

ALTER TABLE public.notes_notebooks
    ADD COLUMN is_shared boolean NOT NULL DEFAULT false,
    ADD COLUMN acl_version bigint NOT NULL DEFAULT 0,
    ADD CONSTRAINT notes_notebooks_shared_kind_check
        CHECK (NOT is_shared OR kind = 'standard'),
    ADD CONSTRAINT notes_notebooks_acl_version_check
        CHECK (acl_version >= 0);

ALTER TABLE public.notes_pages ADD COLUMN created_by_user_id bigint REFERENCES public.users(id) ON DELETE SET NULL;
-- A transaction-private definer gives the backfill worker visibility even under
-- FORCE RLS. The direct migration login never changes its execution role.
CREATE FUNCTION public.notes_v018_backfill() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF current_user <> 'setjoin_worker' OR row_security_active('public.notes_pages'::regclass)
       OR row_security_active('public.notes_notebooks'::regclass) THEN
        RAISE EXCEPTION 'V018 requires full worker visibility';
    END IF;
    UPDATE public.notes_pages SET created_by_user_id = owner_user_id WHERE created_by_user_id IS NULL;
    IF EXISTS (SELECT 1 FROM public.notes_pages WHERE created_by_user_id IS DISTINCT FROM owner_user_id)
       OR EXISTS (SELECT 1 FROM public.notes_notebooks WHERE is_shared OR acl_version <> 0) THEN
        RAISE EXCEPTION 'V018 invalid backfill';
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION public.notes_v018_backfill() FROM PUBLIC, setjoin_app;
DO $ownership$
DECLARE
    v_had_create boolean := has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
    IF NOT v_had_create THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    ALTER FUNCTION public.notes_v018_backfill() OWNER TO setjoin_worker;
    IF NOT v_had_create THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$ownership$;
DO $backfill$
BEGIN
    PERFORM public.notes_v018_backfill();
    IF current_user <> session_user THEN RAISE EXCEPTION 'V018 unexpected migration identity'; END IF;
END;
$backfill$;
DROP FUNCTION public.notes_v018_backfill();
SET CONSTRAINTS ALL IMMEDIATE;
CREATE INDEX notes_pages_created_by_idx ON public.notes_pages(created_by_user_id);

CREATE TABLE public.notes_notebook_members (
    scope_id bigint GENERATED ALWAYS AS IDENTITY,
    notebook_id uuid NOT NULL,
    member_user_id bigint NOT NULL,
    role text NOT NULL,
    can_download_attachments boolean NOT NULL DEFAULT false,
    grant_id uuid NOT NULL DEFAULT gen_random_uuid(),
    acl_version bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT notes_notebook_members_pkey
        PRIMARY KEY (scope_id),
    CONSTRAINT notes_notebook_members_notebook_user_key
        UNIQUE (notebook_id, member_user_id),
    CONSTRAINT notes_notebook_members_grant_key
        UNIQUE (grant_id),
    CONSTRAINT notes_notebook_members_scope_check
        CHECK (scope_id > 0),
    CONSTRAINT notes_notebook_members_version_check
        CHECK (acl_version > 0),
    CONSTRAINT notes_notebook_members_role_check
        CHECK (role IN ('viewer', 'editor')),
    CONSTRAINT notes_notebook_members_notebook_fk
        FOREIGN KEY (notebook_id)
        REFERENCES public.notes_notebooks(id)
        ON DELETE CASCADE,
    CONSTRAINT notes_notebook_members_user_fk
        FOREIGN KEY (member_user_id)
        REFERENCES public.users(id)
        ON DELETE CASCADE
);

CREATE INDEX notes_notebook_members_user_idx
    ON public.notes_notebook_members
        (member_user_id, notebook_id);

ALTER TABLE public.notes_notebook_members
    ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_notebook_members
    FORCE ROW LEVEL SECURITY;

CREATE TABLE public.notes_page_attachments (
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    page_id uuid NOT NULL,
    notebook_id uuid NOT NULL,
    blob_sha256 text NOT NULL,
    filename text NOT NULL,
    content_type text NOT NULL,
    size_bytes bigint NOT NULL,
    uploaded_by_user_id bigint,
    created_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT notes_page_attachments_pkey
        PRIMARY KEY (id),
    CONSTRAINT notes_page_attachments_page_fk
        FOREIGN KEY (page_id, notebook_id)
        REFERENCES public.notes_pages(id, notebook_id)
        ON DELETE CASCADE,
    CONSTRAINT notes_page_attachments_blob_fk
        FOREIGN KEY (blob_sha256)
        REFERENCES public.blobs(sha256)
        ON DELETE RESTRICT,
    CONSTRAINT notes_page_attachments_uploader_fk
        FOREIGN KEY (uploaded_by_user_id)
        REFERENCES public.users(id)
        ON DELETE SET NULL,
    CONSTRAINT notes_page_attachments_sha_check
        CHECK (blob_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT notes_page_attachments_name_check
        CHECK (
            char_length(filename) BETWEEN 1 AND 255
            AND btrim(filename) <> ''
            AND filename !~ '[[:cntrl:]]'
            AND strpos(filename, '/') = 0
            AND strpos(filename, chr(92)) = 0
            AND filename NOT IN ('.', '..')
        ),
    CONSTRAINT notes_page_attachments_type_check
        CHECK (
            char_length(content_type) BETWEEN 1 AND 255
            AND content_type !~ '[[:cntrl:]]'
        ),
    CONSTRAINT notes_page_attachments_size_check
        CHECK (size_bytes BETWEEN 1 AND 104857600)
);

CREATE INDEX notes_page_attachments_page_idx
    ON public.notes_page_attachments(page_id, notebook_id);

CREATE INDEX notes_page_attachments_notebook_idx
    ON public.notes_page_attachments(notebook_id, page_id);

CREATE INDEX notes_page_attachments_blob_idx
    ON public.notes_page_attachments(blob_sha256);

CREATE INDEX notes_page_attachments_uploader_idx
    ON public.notes_page_attachments(uploaded_by_user_id);

ALTER TABLE public.notes_page_attachments
    ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_page_attachments
    FORCE ROW LEVEL SECURITY;

ALTER TABLE public.notes_operation_receipts
    ADD COLUMN result_member_user_id bigint,
    ADD COLUMN result_acl_version bigint,
    ADD COLUMN result_member_scope_id bigint,
    ADD COLUMN result_attachment_ids uuid[],
    ADD COLUMN actor_grant_id uuid,
    ADD CONSTRAINT notes_receipts_acl_version_check
        CHECK (result_acl_version IS NULL
               OR result_acl_version >= 0),
    ADD CONSTRAINT notes_receipts_attachment_count_check
        CHECK (result_attachment_ids IS NULL
               OR cardinality(result_attachment_ids) BETWEEN 1 AND 8);

ALTER TABLE public.notes_audit_log
    ADD COLUMN target_user_id bigint;
ALTER TABLE public.notes_audit_log DROP CONSTRAINT notes_audit_log_target_check,
    ADD CONSTRAINT notes_audit_log_target_check CHECK (target_type IN ('notebook','section','page','member','attachment'));
ALTER TABLE public.notes_operation_receipts
    DROP CONSTRAINT notes_operation_receipts_kind_check,
    ADD CONSTRAINT notes_operation_receipts_kind_check CHECK (operation_kind IN (
        'notebook_create', 'notebook_rename', 'notebook_delete',
        'section_create', 'section_rename', 'section_delete',
        'page_create', 'page_save', 'page_move', 'page_copy', 'page_delete',
        'quick_page_create',
        'quick_page_from_mail', 'page_mail_ref_attach', 'page_mail_ref_detach',
        'shared_notebook_create', 'member_set', 'member_revoke', 'page_share_copy',
        'page_create_attached', 'attachment_add', 'attachment_remove'
    ));

ALTER TABLE public.notes_operation_receipts
    DROP CONSTRAINT notes_operation_receipts_outcome_check,
    ADD CONSTRAINT notes_operation_receipts_outcome_check CHECK (result_outcome IN (
        'created', 'renamed', 'deleted', 'saved', 'unchanged', 'moved', 'copied', 'conflict_copy',
        'existing', 'attached', 'detached', 'granted', 'changed', 'revoked'
    ));

ALTER TABLE public.scope_revocations
    ADD COLUMN notes_acl_version bigint;

ALTER TABLE public.scope_revocations
    DROP CONSTRAINT scope_revocations_scope_kind_check,
    ADD CONSTRAINT scope_revocations_scope_kind_check
        CHECK (scope_kind IN (
            'mailbox', 'space', 'channel', 'notes'
        )),
    ADD CONSTRAINT scope_revocations_notes_shape_check
        CHECK (
            (
                scope_kind = 'notes'
                AND user_id IS NOT NULL
                AND scope_id > 0
                AND subtree_anchor_id IS NULL
                AND notes_acl_version IS NOT NULL
                AND notes_acl_version > 0
                AND reason IN (
                    'notes_member_revoked',
                    'notes_role_changed',
                    'notes_attachment_revoked'
                )
            )
            OR (
                scope_kind <> 'notes'
                AND notes_acl_version IS NULL
            )
        );

CREATE INDEX scope_revocations_notes_user_scope_idx
    ON public.scope_revocations
        (user_id, scope_id, notes_acl_version, id)
    WHERE scope_kind = 'notes';

-- Source: sql/reducers/notes_account_active_internal.sql
CREATE OR REPLACE FUNCTION public.notes_account_active_internal(p_user_id BIGINT)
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

-- Source: sql/reducers/notes_helpers.sql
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
    'attachment.download'
  ]::text[]
$$;

-- Source: sql/reducers/notes_helpers.sql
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

-- Source: sql/reducers/notes_helpers.sql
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

-- Source: sql/reducers/notes_attachment_access.sql
CREATE OR REPLACE FUNCTION public.notes_attachment_access(
  p_user_id bigint, p_notebook_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_role text := public.notes_notebook_role(p_user_id, p_notebook_id);
BEGIN
  RETURN v_role IS NOT NULL AND (v_role = 'owner' OR EXISTS (
    SELECT 1 FROM public.notes_notebook_members m
     WHERE m.notebook_id = p_notebook_id AND m.member_user_id = p_user_id
       AND m.can_download_attachments
  ));
END;
$$;

-- Source: sql/reducers/notes_author_projection.sql
CREATE OR REPLACE FUNCTION public.notes_author_projection(
  p_actor_user_id bigint, p_notebook_id uuid, p_author_user_id bigint
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_actor_user_id IS NULL OR p_author_user_id IS NULL
     OR p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
     OR public.notes_notebook_role(p_actor_user_id, p_notebook_id) IS NULL THEN
    RETURN NULL;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.notes_pages p
     WHERE p.notebook_id = p_notebook_id
       AND public.notes_notebook_role(p_actor_user_id, p.notebook_id) IS NOT NULL
       AND p_author_user_id IN (p.created_by_user_id, p.updated_by_user_id)
  ) AND NOT EXISTS (
    SELECT 1 FROM public.notes_page_attachments a
    JOIN public.notes_pages p ON p.id = a.page_id AND p.notebook_id = a.notebook_id
     WHERE a.notebook_id = p_notebook_id AND a.uploaded_by_user_id = p_author_user_id
       AND public.notes_attachment_access(p_actor_user_id, a.notebook_id)
  ) THEN
    RETURN NULL;
  END IF;
  RETURN (
    SELECT jsonb_build_object('displayName', d.display_name, 'isMe', d.id = p_actor_user_id)
      FROM public.mailboxes b
      JOIN LATERAL public.account_scope(b.id) s ON s.user_id = p_actor_user_id
      JOIN LATERAL public.directory_visible_users(s.mailbox_id) d ON d.id = p_author_user_id
     WHERE b.user_id = p_actor_user_id AND b.is_primary AND b.enabled
       AND NULLIF(btrim(d.display_name), '') IS NOT NULL
  );
END;
$$;

-- Source: sql/reducers/notes_permissions.sql
CREATE OR REPLACE FUNCTION public.notes_permissions(
  p_user_id bigint, p_notebook_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_role text := public.notes_notebook_role(p_user_id, p_notebook_id);
  v_download boolean := public.notes_attachment_access(p_user_id, p_notebook_id);
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  RETURN (
    SELECT jsonb_build_object(
      'role', v_role, 'isShared', n.is_shared, 'memberScopeId', m.scope_id::text,
      'aclVersion', coalesce(m.acl_version, n.acl_version)::text,
      'permissions', jsonb_build_object(
        'canEdit', v_role IN ('owner','editor'), 'canManage', v_role = 'owner',
        'canDownloadAttachments', v_download,
        'canAddAttachments', v_download AND v_role IN ('owner','editor')))
      FROM public.notes_notebooks n
      LEFT JOIN public.notes_notebook_members m
        ON m.notebook_id = n.id AND m.member_user_id = p_user_id
     WHERE n.id = p_notebook_id AND v_role IS NOT NULL
       AND (n.owner_user_id = p_user_id OR m.scope_id IS NOT NULL)
  );
END;
$$;

-- Source: sql/reducers/notes_receipt_visible.sql
CREATE OR REPLACE FUNCTION public.notes_receipt_visible(
  p_user_id bigint, p_notebook_id uuid, p_grant uuid
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN p_user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint
    AND public.notes_account_active(p_user_id) = 'active'
    AND (p_grant IS NULL OR EXISTS (
      SELECT 1 FROM public.notes_notebook_members m
       WHERE m.member_user_id = p_user_id AND m.grant_id = p_grant AND m.notebook_id = p_notebook_id
         AND public.notes_notebook_role(p_user_id,m.notebook_id) = 'editor'
    ));
END;
$$;

-- Source: sql/reducers/notes_notebook_guard.sql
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

-- Source: sql/reducers/notes_pages_guard.sql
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

-- Source: sql/reducers/notes_audit_write.sql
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
     AND p_target_type NOT IN ('notebook', 'section', 'page', 'attachment', 'member') THEN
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

-- Source: sql/reducers/notes_receipts.sql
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

-- Source: sql/reducers/notes_authorized_replay.sql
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
      (v_page IS NOT NULL AND p_kind <> 'page_copy' AND (v_replay->>'pageId')::uuid IS DISTINCT FROM v_page)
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

-- Source: sql/reducers/notes_notify_edit.sql
CREATE OR REPLACE FUNCTION public.notes_notify_edit(
  p_owner bigint, p_actor bigint, p_payload text
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM public.app_notify('notes:' || p_owner::text, p_payload);
  IF p_actor <> p_owner THEN
    PERFORM public.app_notify('notes:' || p_actor::text, p_payload);
  END IF;
END;
$$;

-- Source: sql/reducers/notes_page_position.sql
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
     AND public.notes_notebook_role(p_user_id, p.notebook_id) IN ('owner', 'editor');
  RETURN v_next;
END;
$$;

-- Source: sql/reducers/notes_emit_scope_revoked.sql
CREATE OR REPLACE FUNCTION public.notes_emit_scope_revoked(
  p_member public.notes_notebook_members, p_acl_version bigint, p_reason text
)
RETURNS bigint
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_id bigint;
BEGIN
  IF p_reason IS NULL OR p_reason NOT IN ('notes_member_revoked','notes_attachment_revoked','notes_role_changed')
     OR p_acl_version IS NULL OR p_acl_version <= p_member.acl_version THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  INSERT INTO public.scope_revocations(user_id, scope_kind, scope_id, reason, notes_acl_version)
  VALUES (p_member.member_user_id, 'notes', p_member.scope_id, p_reason, p_acl_version)
  RETURNING id INTO v_id;
  IF current_setting('app.capture_notify', true) = 'on' THEN
    INSERT INTO public._test_notify_log(channel, payload, seq)
    VALUES ('scope_revoked', v_id::text, nextval('public._test_notify_log_seq'));
  END IF;
  INSERT INTO public.notify_intents(channel, payload) VALUES ('scope_revoked', v_id::text);
  RETURN v_id;
END;
$$;

-- Source: sql/reducers/notes_membership_revoked.sql
CREATE OR REPLACE FUNCTION public.notes_membership_revoked(
  
)
RETURNS trigger
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_acl bigint;
  v_reason text;
BEGIN
  IF TG_OP = 'DELETE' THEN
    UPDATE public.notes_notebooks n SET acl_version = n.acl_version + 1
     WHERE n.id = OLD.notebook_id AND n.is_shared AND n.owner_user_id <> OLD.member_user_id
    RETURNING acl_version INTO v_acl;
    v_acl := coalesce(v_acl, OLD.acl_version + 1);
    v_reason := 'notes_member_revoked';
  ELSE
    IF (NEW.scope_id, NEW.notebook_id, NEW.member_user_id)
       IS DISTINCT FROM (OLD.scope_id, OLD.notebook_id, OLD.member_user_id) THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    IF (NEW.role, NEW.can_download_attachments, NEW.grant_id, NEW.acl_version)
       IS NOT DISTINCT FROM (OLD.role, OLD.can_download_attachments, OLD.grant_id, OLD.acl_version) THEN
      RETURN NULL;
    END IF;
    IF NEW.grant_id = OLD.grant_id OR NEW.acl_version <= OLD.acl_version
       OR NOT EXISTS (SELECT 1 FROM public.notes_notebooks n
                       WHERE n.id = NEW.notebook_id AND n.is_shared
                         AND n.owner_user_id <> NEW.member_user_id AND n.acl_version = NEW.acl_version) THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    v_acl := NEW.acl_version;
    v_reason := CASE WHEN OLD.can_download_attachments AND NOT NEW.can_download_attachments
                THEN 'notes_attachment_revoked' ELSE 'notes_role_changed' END;
  END IF;
  PERFORM public.notes_emit_scope_revoked(OLD, v_acl, v_reason);
  RETURN NULL;
END;
$$;

-- Source: sql/reducers/notes_shared_notebook_create.sql
CREATE OR REPLACE FUNCTION public.notes_shared_notebook_create(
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
SECURITY DEFINER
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
    p_user_id, p_operation_id, 'shared_notebook_create', p_request_digest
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

  INSERT INTO public.notes_notebooks (owner_user_id, is_shared, kind, title, created_at, updated_at)
  VALUES (p_user_id, true, 'standard', v_title, v_now, v_now)
  RETURNING id INTO v_id;

  INSERT INTO public.notes_operation_receipts (
    owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_notebook_id, created_at
  ) VALUES (
    p_user_id, p_operation_id, 'shared_notebook_create', p_request_digest,
    'created', v_id, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_id, 'notebook.shared_create', 'notebook', v_id,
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
    'kind', 'standard', 'isShared', true, 'aclVersion', '0'
  );
END;
$$;

-- Source: sql/reducers/notes_members_list.sql
CREATE OR REPLACE FUNCTION public.notes_members_list(
  p_user_id bigint, p_notebook_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_acl bigint;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  SELECT acl_version INTO v_acl FROM public.notes_notebooks n
   WHERE n.owner_user_id = p_user_id AND n.id = p_notebook_id AND n.is_shared
     AND public.notes_notebook_role(p_user_id, n.id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  RETURN jsonb_build_object('aclVersion', v_acl::text, 'etag', format('"acl-%s"', v_acl),
    'members', coalesce((
      SELECT jsonb_agg(jsonb_build_object(
        'userId', m.member_user_id::text, 'role', m.role, 'displayName', d.display_name,
        'canDownloadAttachments', m.can_download_attachments) ORDER BY m.scope_id)
        FROM public.notes_notebook_members m
        LEFT JOIN public.directory_visible_users((
          SELECT id FROM public.mailboxes WHERE user_id = p_user_id AND enabled AND is_primary
        )) d ON d.id = m.member_user_id
       WHERE m.notebook_id = p_notebook_id AND public.notes_notebook_role(p_user_id,m.notebook_id) = 'owner'
    ), '[]'::jsonb));
END;
$$;

-- Source: sql/reducers/notes_member_set.sql
CREATE OR REPLACE FUNCTION public.notes_member_set(
  p_user_id bigint, p_notebook_id uuid, p_member_user_id bigint,
  p_role text, p_download boolean, p_expected_acl bigint,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_acl bigint;
  v_member public.notes_notebook_members%ROWTYPE;
  v_scope bigint;
  v_outcome text;
  v_replay jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0));
  SELECT n.acl_version INTO v_acl FROM public.notes_notebooks n
   WHERE n.id = p_notebook_id AND n.owner_user_id = p_user_id AND n.is_shared
     AND public.notes_notebook_role(p_user_id,n.id) = 'owner' FOR UPDATE;
  IF NOT FOUND OR p_member_user_id IS NULL OR p_member_user_id = p_user_id THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT m.* INTO v_member FROM public.notes_notebook_members m
   WHERE m.notebook_id = p_notebook_id AND m.member_user_id = p_member_user_id
     AND public.notes_notebook_role(p_user_id,m.notebook_id) = 'owner' FOR UPDATE;
  v_scope := v_member.scope_id;
  IF p_role IS NULL OR p_role NOT IN ('viewer','editor') OR p_download IS NULL THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  IF public.notes_account_active_internal(p_member_user_id) IS DISTINCT FROM 'active'
     OR NOT EXISTS (
       SELECT 1 FROM public.mailboxes b
       JOIN LATERAL public.directory_visible_users(b.id) d ON d.id = p_member_user_id
        WHERE b.user_id = p_user_id AND b.is_primary AND b.enabled
     ) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  v_replay := public.notes_receipt_replay(p_user_id, p_operation_id, 'member_set', p_request_digest);
  IF v_replay IS NOT NULL THEN
    IF (v_replay->>'notebookId')::uuid <> p_notebook_id
       OR (v_replay->>'memberScopeId')::bigint IS DISTINCT FROM v_scope
       OR NOT EXISTS (SELECT 1 FROM public.notes_operation_receipts r
                       WHERE r.owner_user_id = p_user_id AND r.operation_id = p_operation_id
                         AND r.result_member_user_id = p_member_user_id) THEN
      RAISE EXCEPTION 'notes idempotency conflict'
      USING ERRCODE = 'BZ339', HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
    END IF;
    RETURN v_replay;
  END IF;
  IF v_acl IS DISTINCT FROM p_expected_acl THEN
    RAISE EXCEPTION 'notes precondition failed'
      USING ERRCODE = 'BZ344', HINT = '{"type":"preconditionFailed","slug":"notes_precondition_failed"}';
  END IF;
  IF (v_member.role, v_member.can_download_attachments) IS NOT DISTINCT FROM (p_role, p_download) THEN
    v_outcome := 'unchanged';
  ELSE
    UPDATE public.notes_notebooks n SET acl_version = n.acl_version + 1
     WHERE n.id = p_notebook_id AND n.owner_user_id = p_user_id AND n.acl_version = p_expected_acl
    RETURNING acl_version INTO STRICT v_acl;
    IF v_scope IS NULL THEN
      INSERT INTO public.notes_notebook_members(notebook_id, member_user_id, role, can_download_attachments, acl_version)
      VALUES (p_notebook_id, p_member_user_id, p_role, p_download, v_acl)
      RETURNING scope_id INTO v_scope;
      v_outcome := 'granted';
    ELSE
      UPDATE public.notes_notebook_members m
         SET role = p_role, can_download_attachments = p_download, grant_id = gen_random_uuid(),
             acl_version = v_acl, updated_at = now()
       WHERE m.scope_id = v_scope AND m.notebook_id = p_notebook_id AND m.member_user_id = p_member_user_id
         AND public.notes_notebook_role(p_user_id, m.notebook_id) = 'owner';
      IF NOT FOUND THEN
        RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
      END IF;
      v_outcome := 'changed';
    END IF;
  END IF;
  INSERT INTO public.notes_operation_receipts(
    owner_user_id, operation_id, operation_kind, request_digest, result_notebook_id,
    result_outcome, result_acl_version, result_member_scope_id, result_member_user_id)
  VALUES (p_user_id, p_operation_id, 'member_set', p_request_digest, p_notebook_id,
          v_outcome, v_acl, v_scope, p_member_user_id);
  INSERT INTO public.notes_audit_log(
    actor_user_id, notebook_id, action, target_type, target_user_id, operation_id, outcome, request_id, ip)
  VALUES (p_user_id, p_notebook_id, 'member.set', 'member', p_member_user_id,
          p_operation_id, v_outcome, left(p_request_id, 128), p_ip);
  IF v_outcome <> 'unchanged' THEN
    PERFORM public.app_notify('notes:' || p_user_id::text, jsonb_build_object(
      'event', 'member.set', 'notebookId', p_notebook_id, 'aclVersion', v_acl::text)::text);
  END IF;
  RETURN jsonb_build_object('outcome', v_outcome, 'notebookId', p_notebook_id,
    'memberScopeId', v_scope::text, 'aclVersion', v_acl::text);
END;
$$;

-- Source: sql/reducers/notes_member_revoke.sql
CREATE OR REPLACE FUNCTION public.notes_member_revoke(
  p_user_id bigint, p_notebook_id uuid, p_member_user_id bigint,
  p_expected_acl bigint,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_acl bigint;
  v_member public.notes_notebook_members%ROWTYPE;
  v_scope bigint;
  v_outcome text;
  v_replay jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0));
  SELECT n.acl_version INTO v_acl FROM public.notes_notebooks n
   WHERE n.id = p_notebook_id AND n.owner_user_id = p_user_id AND n.is_shared
     AND public.notes_notebook_role(p_user_id,n.id) = 'owner' FOR UPDATE;
  IF NOT FOUND OR p_member_user_id IS NULL OR p_member_user_id = p_user_id THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT m.* INTO v_member FROM public.notes_notebook_members m
   WHERE m.notebook_id = p_notebook_id AND m.member_user_id = p_member_user_id
     AND public.notes_notebook_role(p_user_id,m.notebook_id) = 'owner' FOR UPDATE;
  v_scope := v_member.scope_id;

  v_replay := public.notes_receipt_replay(p_user_id, p_operation_id, 'member_revoke', p_request_digest);
  IF v_replay IS NOT NULL THEN
    IF (v_replay->>'notebookId')::uuid <> p_notebook_id
       OR v_scope IS NOT NULL
       OR NOT EXISTS (SELECT 1 FROM public.notes_operation_receipts r
                       WHERE r.owner_user_id = p_user_id AND r.operation_id = p_operation_id
                         AND r.result_member_user_id = p_member_user_id) THEN
      RAISE EXCEPTION 'notes idempotency conflict'
      USING ERRCODE = 'BZ339', HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
    END IF;
    RETURN v_replay;
  END IF;
  IF v_acl IS DISTINCT FROM p_expected_acl THEN
    RAISE EXCEPTION 'notes precondition failed'
      USING ERRCODE = 'BZ344', HINT = '{"type":"preconditionFailed","slug":"notes_precondition_failed"}';
  END IF;
  DELETE FROM public.notes_notebook_members m
   WHERE m.scope_id = v_scope AND m.notebook_id = p_notebook_id AND m.member_user_id = p_member_user_id
     AND public.notes_notebook_role(p_user_id,m.notebook_id) = 'owner';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT acl_version INTO STRICT v_acl FROM public.notes_notebooks
   WHERE id = p_notebook_id AND owner_user_id = p_user_id;
  v_outcome := 'revoked';
  INSERT INTO public.notes_operation_receipts(
    owner_user_id, operation_id, operation_kind, request_digest, result_notebook_id,
    result_outcome, result_acl_version, result_member_scope_id, result_member_user_id)
  VALUES (p_user_id, p_operation_id, 'member_revoke', p_request_digest, p_notebook_id,
          v_outcome, v_acl, v_scope, p_member_user_id);
  INSERT INTO public.notes_audit_log(
    actor_user_id, notebook_id, action, target_type, target_user_id, operation_id, outcome, request_id, ip)
  VALUES (p_user_id, p_notebook_id, 'member.revoke', 'member', p_member_user_id,
          p_operation_id, v_outcome, left(p_request_id, 128), p_ip);
  IF v_outcome <> 'unchanged' THEN
    PERFORM public.app_notify('notes:' || p_user_id::text, jsonb_build_object(
      'event', 'member.revoke', 'notebookId', p_notebook_id, 'aclVersion', v_acl::text)::text);
  END IF;
  RETURN jsonb_build_object('outcome', v_outcome, 'notebookId', p_notebook_id,
    'memberScopeId', v_scope::text, 'aclVersion', v_acl::text);
END;
$$;

-- Source: sql/reducers/notes_sync_snapshot.sql
CREATE OR REPLACE FUNCTION public.notes_sync_snapshot(
  p_user_id bigint
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  RETURN jsonb_build_object(
    'highWater', coalesce((SELECT max(id) FROM public.scope_revocations), 0),
    'floor', coalesce((SELECT pruned_before_revocation_id FROM public.sync_tombstone_floor WHERE id = 1), 0),
    'eligible', public.notes_account_active_internal(p_user_id) IS NOT DISTINCT FROM 'active',
    'memberships', coalesce((
      SELECT jsonb_agg(jsonb_build_object('scopeId', m.scope_id, 'aclVersion', m.acl_version,
        'role', m.role, 'canDownloadAttachments', m.can_download_attachments) ORDER BY m.scope_id)
        FROM public.notes_notebook_members m JOIN public.notes_notebooks n ON n.id = m.notebook_id
       WHERE m.member_user_id = p_user_id AND n.is_shared
         AND public.notes_account_active_internal(p_user_id) = 'active'
         AND public.notes_account_active_internal(n.owner_user_id) = 'active'
    ), '[]'::jsonb));
END;
$$;

-- Source: sql/reducers/notes_attachments_list.sql
CREATE OR REPLACE FUNCTION public.notes_attachments_list(
  p_user_id bigint, p_page_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_page public.notes_pages%ROWTYPE;
  v_generation text;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  SELECT p.* INTO v_page FROM public.notes_pages p
   WHERE p.id = p_page_id AND public.notes_attachment_access(p_user_id, p.notebook_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_page.owner_user_id = p_user_id THEN
    v_generation := 'owner';
  ELSE
    SELECT m.grant_id::text INTO STRICT v_generation FROM public.notes_notebook_members m
     WHERE m.notebook_id = v_page.notebook_id AND m.member_user_id = p_user_id AND m.can_download_attachments;
  END IF;
  RETURN jsonb_build_object('revision', v_page.revision, 'etag', format('"page-%s"', v_page.revision),
    'attachments', coalesce((
      SELECT jsonb_agg(jsonb_build_object(
        'id', a.id, 'filename', a.filename, 'contentType', a.content_type, 'sizeBytes', a.size_bytes,
        'generation', v_generation, 'uploadedBy', public.notes_author_projection(p_user_id, a.notebook_id, a.uploaded_by_user_id),
        'canRemove', v_page.owner_user_id = p_user_id OR (
          public.notes_notebook_role(p_user_id, a.notebook_id) = 'editor'
          AND a.uploaded_by_user_id IS NOT DISTINCT FROM p_user_id)) ORDER BY a.created_at, a.id)
        FROM public.notes_page_attachments a
       WHERE a.page_id = p_page_id AND a.notebook_id = v_page.notebook_id
         AND public.notes_attachment_access(p_user_id, a.notebook_id)
    ), '[]'::jsonb));
END;
$$;

-- Source: sql/reducers/notes_attachment_resolve.sql
CREATE OR REPLACE FUNCTION public.notes_attachment_resolve(
  p_user_id bigint, p_page_id uuid, p_attachment_id uuid, p_generation text
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_out jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  SELECT jsonb_build_object('notebookId', a.notebook_id,
      'memberScopeId', m.scope_id::text, 'aclVersion', coalesce(m.acl_version, n.acl_version)::text,
      'sha256', a.blob_sha256, 'sizeBytes', a.size_bytes, 'filename', a.filename)
    INTO v_out
    FROM public.notes_page_attachments a
    JOIN public.notes_pages p ON p.id = a.page_id AND p.notebook_id = a.notebook_id
    JOIN public.notes_notebooks n ON n.id = p.notebook_id
    LEFT JOIN public.notes_notebook_members m ON m.notebook_id = n.id AND m.member_user_id = p_user_id
   WHERE a.page_id = p_page_id AND a.id = p_attachment_id
     AND public.notes_attachment_access(p_user_id, n.id)
     AND ((p_generation = 'owner' AND n.owner_user_id = p_user_id)
          OR (m.can_download_attachments AND p_generation = m.grant_id::text));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  RETURN v_out;
END;
$$;

-- Source: sql/reducers/notes_attachment_download.sql
CREATE OR REPLACE FUNCTION public.notes_attachment_download(
  p_user_id bigint, p_page_id uuid, p_attachment_id uuid, p_generation text
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_descriptor jsonb;
BEGIN
  -- Audit the last successful authorization only. The two earlier probes are reads.
  v_descriptor := public.notes_attachment_resolve(p_user_id, p_page_id, p_attachment_id, p_generation);
  PERFORM public.notes_audit_write(p_user_id, (v_descriptor->>'notebookId')::uuid,
    'attachment.download', 'attachment', p_attachment_id, NULL, NULL, 'authorized', NULL);
  RETURN v_descriptor;
END;
$$;

-- Source: sql/reducers/notes_lock_blobs.sql
CREATE OR REPLACE FUNCTION public.notes_lock_blobs(
  p_user_id bigint, p_files jsonb, p_copy boolean
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_digest text;
  v_size bigint;
  v_gc text;
  v_total bigint := 0;
  v_file jsonb;
BEGIN
  -- Copy descriptors come exclusively from locked source rows in notes_publish.
  IF jsonb_typeof(p_files) IS DISTINCT FROM 'array'
     OR jsonb_array_length(p_files) NOT BETWEEN 0 AND 8
     OR (NOT p_copy AND jsonb_array_length(p_files) = 0) THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  FOR v_file IN SELECT value FROM jsonb_array_elements(p_files) LOOP
    IF (jsonb_typeof(v_file) = 'object'
        AND jsonb_typeof(v_file->'filename') = 'string'
        AND char_length(v_file->>'filename') BETWEEN 1 AND 255
        AND btrim(v_file->>'filename') <> '' AND v_file->>'filename' NOT IN ('.','..')
        AND v_file->>'filename' !~ '[[:cntrl:]/]' AND strpos(v_file->>'filename', chr(92)) = 0
        AND jsonb_typeof(v_file->'contentType') = 'string'
        AND char_length(v_file->>'contentType') BETWEEN 1 AND 255
        AND v_file->>'contentType' !~ '[[:cntrl:]]'
        AND v_file->>'sha256' ~ '^[0-9a-f]{64}$'
        AND jsonb_typeof(v_file->'sizeBytes') = 'number'
        AND v_file->>'sizeBytes' ~ '^[1-9][0-9]{0,8}$') IS DISTINCT FROM true THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    v_total := v_total + (v_file->>'sizeBytes')::bigint;
    IF v_total > 104857600 THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
  END LOOP;
  FOR v_digest IN SELECT DISTINCT value->>'sha256' COLLATE "C" FROM jsonb_array_elements(p_files) ORDER BY 1 LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(public.blob_gc_lock_key(v_digest));
    SELECT b.size_bytes INTO v_size FROM public.blobs b WHERE b.sha256 = v_digest FOR UPDATE;
    IF NOT FOUND OR EXISTS (
      SELECT 1 FROM jsonb_array_elements(p_files) f
       WHERE f->>'sha256' = v_digest AND (f->>'sizeBytes')::bigint IS DISTINCT FROM v_size
    ) OR (NOT p_copy AND public.blob_uploaded_by(p_user_id, v_digest) IS DISTINCT FROM true) THEN
      RAISE EXCEPTION 'notes blob unavailable'
        USING ERRCODE = 'BZ345', HINT = '{"type":"serverFail","slug":"notes_blob_unavailable"}';
    END IF;
    SELECT s.gc_state INTO v_gc FROM public.blob_gc_state s WHERE s.blob_sha256 = v_digest FOR UPDATE;
    IF FOUND AND (v_gc IN ('active','reclaim_eligible')) IS DISTINCT FROM true THEN
      RAISE EXCEPTION 'notes blob unavailable'
        USING ERRCODE = 'BZ345', HINT = '{"type":"serverFail","slug":"notes_blob_unavailable"}';
    END IF;
    IF public.blob_gc_reactivate(v_digest) IS DISTINCT FROM true THEN
      RAISE EXCEPTION 'notes blob unavailable'
        USING ERRCODE = 'BZ345', HINT = '{"type":"serverFail","slug":"notes_blob_unavailable"}';
    END IF;
  END LOOP;
END;
$$;

-- Source: sql/reducers/notes_publish.sql
CREATE OR REPLACE FUNCTION public.notes_publish(
  p_user_id bigint, p_kind text, p_page_id uuid, p_section_id uuid, p_page jsonb,
  p_files jsonb, p_selected uuid[], p_revision bigint, p_acl bigint,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_copy boolean := p_kind = 'page_share_copy';
  v_create boolean := p_kind IN ('page_share_copy','page_create_attached');
  v_remove boolean := p_kind = 'attachment_remove';
  v_notebook uuid;
  v_source_section uuid;
  v_section uuid;
  v_owner bigint;
  v_source public.notes_pages%ROWTYPE;
  v_target public.notes_notebooks%ROWTYPE;
  v_grant uuid;
  v_page uuid;
  v_revision bigint;
  v_title text;
  v_content jsonb;
  v_ids uuid[];
  v_replay jsonb;
  v_action text;
  v_outcome text;
  v_files jsonb := p_files;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF public.notes_account_active(p_user_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('notes:' || p_user_id::text || ':' || p_operation_id::text, 0));
  IF v_create THEN
    SELECT s.notebook_id, s.id INTO v_notebook, v_section FROM public.notes_sections s
     WHERE s.id = p_section_id AND NOT s.is_default
       AND public.notes_notebook_role(p_user_id,s.notebook_id) = 'owner';
  ELSE
    SELECT p.notebook_id, p.section_id INTO v_notebook, v_section FROM public.notes_pages p
     WHERE p.id = p_page_id AND public.notes_attachment_access(p_user_id,p.notebook_id)
       AND public.notes_notebook_role(p_user_id,p.notebook_id) IN ('owner','editor');
  END IF;
  IF v_notebook IS NULL THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  -- Share locks conflict with ACL updates. Re-read authority after waiting.
  PERFORM 1 FROM public.notes_notebooks n
   WHERE (n.id = v_notebook AND public.notes_notebook_role(p_user_id,n.id) IN ('owner','editor'))
      OR (v_copy AND n.owner_user_id = p_user_id AND n.id IN (
        SELECT notebook_id FROM public.notes_pages WHERE id = p_page_id AND owner_user_id = p_user_id))
   ORDER BY n.id FOR SHARE;
  SELECT n.* INTO v_target FROM public.notes_notebooks n
   WHERE n.id = v_notebook AND public.notes_attachment_access(p_user_id,n.id)
     AND public.notes_notebook_role(p_user_id,n.id) IN ('owner','editor');
  IF NOT FOUND OR (v_create AND (v_target.kind <> 'standard' OR v_target.owner_user_id <> p_user_id))
     OR (v_copy AND NOT v_target.is_shared) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  v_owner := v_target.owner_user_id;
  IF v_owner <> p_user_id THEN
    SELECT m.grant_id INTO v_grant FROM public.notes_notebook_members m
     WHERE m.notebook_id = v_notebook AND m.member_user_id = p_user_id AND m.role = 'editor'
       AND m.can_download_attachments FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  END IF;
  IF v_copy THEN
    SELECT p.section_id INTO v_source_section FROM public.notes_pages p
     WHERE p.id = p_page_id AND p.owner_user_id = p_user_id
       AND public.notes_notebook_role(p_user_id,p.notebook_id) = 'owner';
  END IF;
  PERFORM 1 FROM public.notes_sections s
   WHERE ((s.id = v_section AND s.notebook_id = v_notebook)
          OR (v_copy AND s.id = v_source_section))
     AND public.notes_notebook_role(p_user_id,s.notebook_id) IN ('owner','editor')
   ORDER BY s.id FOR UPDATE;
  IF NOT EXISTS (SELECT 1 FROM public.notes_sections s WHERE s.id = v_section AND s.notebook_id = v_notebook
                  AND public.notes_notebook_role(p_user_id,s.notebook_id) IN ('owner','editor')) THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_copy OR NOT v_create THEN
    SELECT p.* INTO v_source FROM public.notes_pages p
     WHERE p.id = p_page_id AND public.notes_attachment_access(p_user_id,p.notebook_id)
       AND ((v_copy AND p.owner_user_id = p_user_id AND p.notebook_id <> v_notebook AND p.section_id = v_source_section)
          OR (NOT v_copy AND p.notebook_id = v_notebook AND p.section_id = v_section AND p.owner_user_id = v_owner))
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  END IF;
  IF v_copy THEN
    IF p_selected IS NULL OR cardinality(p_selected) > 8 THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    SELECT coalesce(jsonb_agg(jsonb_build_object(
      'filename', a.filename, 'contentType', a.content_type, 'sizeBytes', a.size_bytes, 'sha256', a.blob_sha256)
      ORDER BY a.id), '[]'::jsonb) INTO v_files
      FROM (
        SELECT x.* FROM public.notes_page_attachments x
         WHERE x.id = ANY(p_selected) AND x.page_id = p_page_id AND x.notebook_id = v_source.notebook_id
           AND public.notes_attachment_access(p_user_id,x.notebook_id)
         ORDER BY x.id FOR UPDATE
      ) a;
    IF jsonb_array_length(v_files) <> cardinality(p_selected) THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  ELSIF v_remove THEN
    PERFORM 1 FROM public.notes_page_attachments a
     WHERE a.page_id = p_page_id AND a.id = p_selected[1] AND a.notebook_id = v_notebook
       AND (v_owner = p_user_id OR a.uploaded_by_user_id = p_user_id) FOR UPDATE;
    IF NOT FOUND AND NOT EXISTS (
      SELECT 1 FROM public.notes_operation_receipts r WHERE r.owner_user_id = p_user_id
        AND r.operation_id = p_operation_id AND r.operation_kind = p_kind
        AND r.result_page_id = p_page_id AND r.result_attachment_ids = p_selected
    ) THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
  END IF;
  v_replay := public.notes_receipt_replay(p_user_id, p_operation_id, p_kind, p_request_digest);
  IF v_replay IS NOT NULL THEN
    IF (v_replay->>'notebookId')::uuid IS DISTINCT FROM v_notebook
       OR (v_create AND (v_replay->>'sectionId')::uuid IS DISTINCT FROM v_section)
       OR (NOT v_create AND (v_replay->>'pageId')::uuid IS DISTINCT FROM p_page_id)
       OR (v_remove AND v_replay->'attachmentIds' IS DISTINCT FROM to_jsonb(p_selected)) THEN
      RAISE EXCEPTION 'notes idempotency conflict'
      USING ERRCODE = 'BZ339', HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
    END IF;
    RETURN v_replay;
  END IF;
  IF ((v_copy OR NOT v_create) AND p_revision IS DISTINCT FROM v_source.revision)
     OR (v_copy AND p_acl IS DISTINCT FROM v_target.acl_version) THEN
    RAISE EXCEPTION 'notes precondition failed'
      USING ERRCODE = 'BZ344', HINT = '{"type":"preconditionFailed","slug":"notes_precondition_failed"}';
  END IF;
  IF v_create THEN
    v_content := CASE WHEN v_copy THEN v_source.content ELSE p_page->'content' END;
    v_title := CASE WHEN v_copy THEN v_source.title ELSE public.notes_title_normalize(p_page->>'title') END;
    PERFORM public.notes_content_validate(v_content);
  END IF;
  IF NOT v_remove THEN
    PERFORM public.notes_lock_blobs(p_user_id, v_files, v_copy);
  END IF;
  IF v_create THEN
    INSERT INTO public.notes_pages(owner_user_id, notebook_id, section_id, position, title,
      content, search_text, categories, color, created_by_user_id, updated_by_user_id)
    VALUES (p_user_id, v_notebook, v_section, public.notes_scope_next_position(p_user_id,v_section,NULL),
      v_title, v_content, public.notes_content_search_text(v_content),
      coalesce(v_source.categories, ARRAY[]::text[]), v_source.color, p_user_id, p_user_id)
    RETURNING id, revision INTO v_page, v_revision;
    UPDATE public.notes_sections s SET tree_version = tree_version + 1, updated_at = now()
     WHERE s.id = v_section AND s.notebook_id = v_notebook
       AND public.notes_notebook_role(p_user_id,s.notebook_id) = 'owner';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
    v_action := CASE WHEN v_copy THEN 'page.share_copy' ELSE 'page.create_attached' END;
    v_outcome := CASE WHEN v_copy THEN 'copied' ELSE 'created' END;
  ELSE
    UPDATE public.notes_pages p SET revision = p.revision + 1, updated_at = now()
     WHERE p.id = p_page_id AND p.notebook_id = v_notebook AND p.section_id = v_section
       AND p.revision = p_revision AND public.notes_attachment_access(p_user_id,p.notebook_id)
       AND public.notes_notebook_role(p_user_id,p.notebook_id) IN ('owner','editor')
    RETURNING id, revision INTO v_page, v_revision;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
    v_action := CASE WHEN v_remove THEN 'attachment.remove' ELSE 'attachment.add' END;
    v_outcome := CASE WHEN v_remove THEN 'detached' ELSE 'attached' END;
  END IF;
  IF v_remove THEN
    DELETE FROM public.notes_page_attachments a
     WHERE a.id = p_selected[1] AND a.page_id = p_page_id AND a.notebook_id = v_notebook
       AND public.notes_attachment_access(p_user_id,a.notebook_id)
       AND (v_owner = p_user_id OR a.uploaded_by_user_id = p_user_id);
    IF NOT FOUND THEN
      RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;
    v_ids := p_selected;
  ELSE
    WITH added AS (
      INSERT INTO public.notes_page_attachments(page_id, notebook_id, blob_sha256, filename,
        content_type, size_bytes, uploaded_by_user_id)
      SELECT v_page, v_notebook, f->>'sha256', f->>'filename', f->>'contentType',
             (f->>'sizeBytes')::bigint, CASE WHEN NOT v_copy THEN p_user_id END
        FROM jsonb_array_elements(v_files) f
      RETURNING id
    ) SELECT array_agg(id ORDER BY id) INTO v_ids FROM added;
  END IF;
  INSERT INTO public.notes_operation_receipts(owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_notebook_id, result_page_id, result_section_id, result_revision,
    result_attachment_ids, actor_grant_id)
  VALUES (p_user_id, p_operation_id, p_kind, p_request_digest, v_outcome, v_notebook, v_page,
          v_section, v_revision, v_ids, v_grant);
  PERFORM public.notes_audit_write(p_user_id, v_notebook, v_action, 'page', v_page,
    p_request_id, p_operation_id, 'success', p_ip);
  PERFORM public.notes_notify_edit(v_owner, p_user_id, jsonb_build_object(
    'event', v_action, 'pageId', v_page, 'notebookId', v_notebook, 'revision', v_revision)::text);
  RETURN jsonb_build_object('outcome', v_outcome, 'pageId', v_page, 'notebookId', v_notebook,
    'sectionId', v_section, 'revision', v_revision, 'attachmentIds', coalesce(v_ids, ARRAY[]::uuid[]));
END;
$$;

-- Source: sql/reducers/notes_page_create_attached.sql
CREATE OR REPLACE FUNCTION public.notes_page_create_attached(
  p_user_id bigint, p_section_id uuid, p_page jsonb, p_files jsonb,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  RETURN public.notes_publish(p_user_id, 'page_create_attached', NULL, p_section_id, p_page, p_files, NULL, NULL, NULL,
    p_operation_id, p_request_digest, p_request_id, p_ip);
END;
$$;

-- Source: sql/reducers/notes_attachment_add.sql
CREATE OR REPLACE FUNCTION public.notes_attachment_add(
  p_user_id bigint, p_page_id uuid, p_revision bigint, p_files jsonb,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  RETURN public.notes_publish(p_user_id, 'attachment_add', p_page_id, NULL, NULL, p_files, NULL, p_revision, NULL,
    p_operation_id, p_request_digest, p_request_id, p_ip);
END;
$$;

-- Source: sql/reducers/notes_attachment_remove.sql
CREATE OR REPLACE FUNCTION public.notes_attachment_remove(
  p_user_id bigint, p_page_id uuid, p_attachment_id uuid, p_revision bigint,
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  RETURN public.notes_publish(p_user_id, 'attachment_remove', p_page_id, NULL, NULL, NULL, ARRAY[p_attachment_id], p_revision, NULL,
    p_operation_id, p_request_digest, p_request_id, p_ip);
END;
$$;

-- Source: sql/reducers/notes_page_share_copy.sql
CREATE OR REPLACE FUNCTION public.notes_page_share_copy(
  p_user_id bigint, p_page_id uuid, p_section_id uuid, p_revision bigint,
  p_acl bigint, p_confirmed boolean, p_selected uuid[],
  p_operation_id uuid, p_request_digest text, p_request_id text DEFAULT NULL, p_ip inet DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF p_confirmed IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  RETURN public.notes_publish(p_user_id, 'page_share_copy', p_page_id, p_section_id, NULL, NULL, p_selected, p_revision, p_acl,
    p_operation_id, p_request_digest, p_request_id, p_ip);
END;
$$;

-- Source: sql/reducers/notes_notebooks.sql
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
  ) || public.notes_permissions(p_user_id, n.id) ORDER BY n.created_at, n.id), '[]'::jsonb)
    INTO v_items
    FROM public.notes_notebooks n
   WHERE n.kind = 'standard'
     AND public.notes_notebook_role(p_user_id, n.id) IS NOT NULL;
  RETURN jsonb_build_object('notebooks', v_items);
END;
$$;

-- Source: sql/reducers/notes_notebooks.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'notebook_create', p_request_digest,
    jsonb_build_object()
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

-- Source: sql/reducers/notes_notebooks.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'notebook_rename', p_request_digest,
    jsonb_build_object('notebookId', p_notebook_id)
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

-- Source: sql/reducers/notes_notebooks.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'notebook_delete', p_request_digest,
    jsonb_build_object('notebookId', p_notebook_id)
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

-- Source: sql/reducers/notes_sections.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'section_create', p_request_digest,
    jsonb_build_object('notebookId', p_notebook_id)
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

-- Source: sql/reducers/notes_sections.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'section_rename', p_request_digest,
    jsonb_build_object('sectionId', p_section_id)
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

-- Source: sql/reducers/notes_sections.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'section_delete', p_request_digest,
    jsonb_build_object('sectionId', p_section_id)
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

-- Source: sql/reducers/notes_pages.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'page_create', p_request_digest,
    jsonb_build_object('sectionId', p_section_id, 'parent', p_parent_page_id, 'before', p_before_page_id, 'after', p_after_page_id)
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

-- Source: sql/reducers/notes_pages.sql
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
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_guc            BIGINT;
  v_replay         jsonb;
  v_section_id     UUID;
  v_notebook_id    UUID;
  v_tree_version   BIGINT;
  v_grant         UUID;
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


  SELECT n.id INTO v_notebook_id
    FROM public.notes_notebooks n JOIN public.notes_pages p ON p.notebook_id = n.id
   WHERE p.id = p_page_id AND p.owner_user_id = n.owner_user_id
     AND public.notes_notebook_role(p_user_id, n.id) IN ('owner', 'editor') FOR SHARE OF n;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  SELECT m.grant_id INTO v_grant FROM public.notes_notebook_members m
   WHERE m.notebook_id = v_notebook_id AND m.member_user_id = p_user_id AND m.role = 'editor' FOR SHARE;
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
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'page_save', p_request_digest
  );
  IF v_replay IS NOT NULL THEN
    IF (v_replay->>'pageId')::uuid IS DISTINCT FROM p_page_id THEN
      RAISE EXCEPTION 'notes idempotency conflict'
      USING ERRCODE = 'BZ339', HINT = '{"type":"conflict","slug":"notes_idempotency_conflict"}';
    END IF;
    RETURN v_replay;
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
      actor_grant_id, owner_user_id, operation_id, operation_kind, request_digest,
      result_outcome, result_page_id, result_revision, result_current_revision,
      result_notebook_id, result_section_id, result_parent_page_id, result_position,
      result_source_tree_version, result_target_tree_version, created_at
    ) VALUES (
      v_grant, p_user_id, p_operation_id, 'page_save', p_request_digest,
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
       AND p.revision = p_base_revision
       AND p.section_id = v_cur.section_id
       AND public.notes_notebook_role(p_user_id, p.notebook_id) IN ('owner', 'editor')
    RETURNING p.revision, p.updated_at INTO v_new_revision, v_new_updated;
    IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found'
      USING ERRCODE = 'BZ334',
            HINT = '{"type":"notFound","slug":"notes_not_found"}';
    END IF;

    INSERT INTO public.notes_operation_receipts (
      actor_grant_id, owner_user_id, operation_id, operation_kind, request_digest,
      result_outcome, result_page_id, result_revision, result_current_revision,
      result_notebook_id, result_section_id, result_parent_page_id, result_position,
      result_source_tree_version, result_target_tree_version, created_at
    ) VALUES (
      v_grant, p_user_id, p_operation_id, 'page_save', p_request_digest,
      'saved', p_page_id, v_new_revision, v_new_revision,
      v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_cur.position,
      v_tree_version, v_tree_version, v_now
    );

    PERFORM public.notes_audit_write(
      p_user_id, v_cur.notebook_id, 'page.save', 'page', p_page_id,
      p_request_id, p_operation_id, 'success', p_ip
    );
    PERFORM public.notes_notify_edit(v_cur.owner_user_id, p_user_id,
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
    v_cur.owner_user_id, v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_conflict_pos,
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
    actor_grant_id, owner_user_id, operation_id, operation_kind, request_digest,
    result_outcome, result_page_id, result_revision, result_current_revision,
    result_conflict_page_id, result_conflict_revision,
    result_notebook_id, result_section_id, result_parent_page_id, result_position,
    result_source_tree_version, result_target_tree_version, created_at
  ) VALUES (
    v_grant, p_user_id, p_operation_id, 'page_save', p_request_digest,
    'conflict_copy', p_page_id, v_cur.revision, v_cur.revision,
    v_conflict_id, 1,
    v_cur.notebook_id, v_cur.section_id, v_cur.parent_page_id, v_conflict_pos,
    v_new_tree, v_new_tree, v_now
  );

  PERFORM public.notes_audit_write(
    p_user_id, v_cur.notebook_id, 'page.conflict_copy', 'page', v_conflict_id,
    p_request_id, p_operation_id, 'conflict', p_ip
  );
  PERFORM public.notes_notify_edit(v_cur.owner_user_id, p_user_id,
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

-- Source: sql/reducers/notes_pages.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'page_copy', p_request_digest,
    jsonb_build_object('sectionId', p_target_section_id, 'pageId', p_page_id, 'parent', p_target_parent_page_id)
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

-- Source: sql/reducers/notes_pages.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'page_move', p_request_digest,
    jsonb_build_object('sectionId', p_target_section_id, 'pageId', p_page_id, 'parent', p_target_parent_page_id, 'before', p_before_page_id, 'after', p_after_page_id)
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
         position = v_new_position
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
       SET section_id = v_target_section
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

-- Source: sql/reducers/notes_pages.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'page_delete', p_request_digest,
    jsonb_build_object('pageId', p_page_id)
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

-- Source: sql/reducers/notes_quick_notes.sql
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
  v_replay := public.notes_authorized_replay(
    p_user_id, p_operation_id, 'quick_page_create', p_request_digest,
    jsonb_build_object()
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

-- Source: sql/reducers/notes_mail_refs.sql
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

-- Source: sql/reducers/notes_mail_refs.sql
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

-- Source: sql/reducers/notes_mail_refs.sql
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

-- Source: sql/reducers/notes_tree.sql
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

-- Source: sql/reducers/notes_tree.sql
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

-- Source: sql/reducers/notes_search.sql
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

-- Source: sql/reducers/notes_purge_user.sql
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

-- Source: sql/reducers/blob_gc.sql
CREATE OR REPLACE FUNCTION blob_has_live_reference(p_sha256 text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = current_user
           AND (rolbypassrls OR rolsuper)
    ) THEN
        RAISE EXCEPTION 'blob_has_live_reference: caller role % lacks BYPASSRLS privilege', current_user
            USING ERRCODE = 'BZ003',
                  HINT = '{"type":"forbidden","reason":"bypassrls_required"}'::text;
    END IF;

    IF p_sha256 IS NULL OR p_sha256 !~ '^[0-9a-f]{64}$' THEN
        RETURN false;
    END IF;

    RETURN EXISTS (
        SELECT 1 FROM public.notes_page_attachments npa
         WHERE npa.blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.message_attachments ma
         WHERE ma.blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.retired_approval_records ar
         WHERE ar.blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.chat_link_previews clp
         WHERE clp.image_blob_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.users u
         WHERE u.avatar_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.contacts c
         WHERE c.avatar_sha256 = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.messages m
         WHERE m.raw_ref = p_sha256
           AND length(m.raw_ref) = 64
           AND m.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.outbound_queue oq
         WHERE oq.raw_ref = p_sha256
           AND length(oq.raw_ref) = 64
           AND oq.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.outbound_queue_hot oqh
         WHERE oqh.raw_ref = p_sha256
           AND length(oqh.raw_ref) = 64
           AND oqh.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.journal_queue jq
         WHERE jq.raw_ref = p_sha256
           AND length(jq.raw_ref) = 64
           AND jq.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.held_inbound_messages him
         WHERE him.raw_ref = p_sha256
           AND length(him.raw_ref) = 64
           AND him.raw_ref ~ '^[0-9a-f]{64}$'
    ) OR EXISTS (
        SELECT 1 FROM public.scheduled_actions sa
         WHERE sa.action_kind='send' AND sa.status IN ('pending','enqueued','processing')
           AND sa.payload->>'prepared_raw_ref' = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.approval_requests ar
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved') AND ar.payload ? 'evidence'
           AND ar.payload->>'p_raw_ref' = p_sha256
    ) OR EXISTS (
        SELECT 1 FROM public.ediscovery_searches es
         WHERE es.export_ref IS NOT NULL
           AND es.export_ref = p_sha256
           AND length(es.export_ref) = 64
           AND es.export_ref ~ '^[0-9a-f]{64}$'
    );
END;
$$;

-- Source: sql/reducers/blob_gc.sql
CREATE OR REPLACE FUNCTION blob_live_catalog()
RETURNS TABLE (
    sha256     text,
    minio_ref  text,
    size_bytes bigint
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    WITH live_shas(sha256) AS (
        SELECT npa.blob_sha256 FROM public.notes_page_attachments npa
        UNION
        SELECT ma.blob_sha256 FROM public.message_attachments ma
        UNION
        SELECT ar.blob_sha256 FROM public.retired_approval_records ar
         WHERE ar.blob_sha256 IS NOT NULL
        UNION
        SELECT clp.image_blob_sha256 FROM public.chat_link_previews clp
         WHERE clp.image_blob_sha256 IS NOT NULL
        UNION
        SELECT u.avatar_sha256 FROM public.users u
         WHERE u.avatar_sha256 IS NOT NULL
        UNION
        SELECT c.avatar_sha256 FROM public.contacts c
         WHERE c.avatar_sha256 IS NOT NULL
        UNION
        SELECT m.raw_ref FROM public.messages m
         WHERE length(m.raw_ref) = 64 AND m.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT oq.raw_ref FROM public.outbound_queue oq
         WHERE length(oq.raw_ref) = 64 AND oq.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT oqh.raw_ref FROM public.outbound_queue_hot oqh
         WHERE length(oqh.raw_ref) = 64 AND oqh.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT jq.raw_ref FROM public.journal_queue jq
         WHERE length(jq.raw_ref) = 64 AND jq.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT him.raw_ref FROM public.held_inbound_messages him
         WHERE length(him.raw_ref) = 64 AND him.raw_ref ~ '^[0-9a-f]{64}$'
        UNION
        SELECT sa.payload->>'prepared_raw_ref' FROM public.scheduled_actions sa
         WHERE sa.action_kind='send' AND sa.status IN ('pending','enqueued','processing')
           AND sa.payload->>'prepared_raw_ref' ~ '^[0-9a-f]{64}$'
        UNION
        SELECT ar.payload->>'p_raw_ref' FROM public.approval_requests ar
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved') AND ar.payload ? 'evidence'
           AND ar.payload->>'p_raw_ref' ~ '^[0-9a-f]{64}$'
        UNION
        SELECT es.export_ref FROM public.ediscovery_searches es
         WHERE es.export_ref IS NOT NULL
           AND length(es.export_ref) = 64
           AND es.export_ref ~ '^[0-9a-f]{64}$'
    )
    SELECT b.sha256, b.minio_ref, b.size_bytes
      FROM live_shas l
      JOIN public.blobs b ON b.sha256 = l.sha256
      LEFT JOIN public.blob_gc_state s ON s.blob_sha256 = b.sha256
     WHERE COALESCE(s.gc_state, 'active') <> 'purging'
     ORDER BY b.sha256;
$$;

-- Source: sql/reducers/blob_gc.sql
CREATE OR REPLACE FUNCTION blob_gc_live_sources(p_sha256 text)
RETURNS text[]
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_sources text[] := ARRAY[]::text[];
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
         WHERE rolname = current_user
           AND (rolbypassrls OR rolsuper)
    ) THEN
        RAISE EXCEPTION 'blob_gc_live_sources: caller role % lacks BYPASSRLS privilege', current_user
            USING ERRCODE = 'BZ003',
                  HINT = '{"type":"forbidden","reason":"bypassrls_required"}'::text;
    END IF;

    IF p_sha256 IS NULL OR p_sha256 !~ '^[0-9a-f]{64}$' THEN
        RETURN v_sources;
    END IF;

    IF EXISTS (SELECT 1 FROM public.notes_page_attachments npa WHERE npa.blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'notes_page_attachments.blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.message_attachments ma WHERE ma.blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'message_attachments.blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.retired_approval_records ar WHERE ar.blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'retired_approval_records.blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.chat_link_previews clp WHERE clp.image_blob_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'chat_link_previews.image_blob_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.users u WHERE u.avatar_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'users.avatar_sha256');
    END IF;
    IF EXISTS (SELECT 1 FROM public.contacts c WHERE c.avatar_sha256 = p_sha256) THEN
        v_sources := array_append(v_sources, 'contacts.avatar_sha256');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.messages m
         WHERE m.raw_ref = p_sha256 AND length(m.raw_ref) = 64 AND m.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'messages.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.outbound_queue oq
         WHERE oq.raw_ref = p_sha256 AND length(oq.raw_ref) = 64 AND oq.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'outbound_queue.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.outbound_queue_hot oqh
         WHERE oqh.raw_ref = p_sha256 AND length(oqh.raw_ref) = 64 AND oqh.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'outbound_queue_hot.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.journal_queue jq
         WHERE jq.raw_ref = p_sha256 AND length(jq.raw_ref) = 64 AND jq.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'journal_queue.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.held_inbound_messages him
         WHERE him.raw_ref = p_sha256 AND length(him.raw_ref) = 64 AND him.raw_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'held_inbound_messages.raw_ref');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.scheduled_actions sa
         WHERE sa.action_kind='send' AND sa.status IN ('pending','enqueued','processing') AND sa.payload->>'prepared_raw_ref' = p_sha256
    ) THEN
        v_sources := array_append(v_sources, 'scheduled_actions.payload');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.approval_requests ar
         WHERE ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved') AND ar.payload ? 'evidence' AND ar.payload->>'p_raw_ref' = p_sha256
    ) THEN
        v_sources := array_append(v_sources, 'approval_requests.payload');
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.ediscovery_searches es
         WHERE es.export_ref IS NOT NULL
           AND es.export_ref = p_sha256
           AND length(es.export_ref) = 64
           AND es.export_ref ~ '^[0-9a-f]{64}$'
    ) THEN
        v_sources := array_append(v_sources, 'ediscovery_searches.export_ref');
    END IF;

    RETURN v_sources;
END;
$$;

DO $ownership$
DECLARE
    v_had_create boolean := has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
    IF NOT v_had_create THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    ALTER FUNCTION public.notes_account_active_internal(bigint) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_account_active(bigint) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_notebook_role(bigint,uuid) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_attachment_access(bigint,uuid) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_author_projection(bigint,uuid,bigint) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_permissions(bigint,uuid) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_receipt_visible(bigint,uuid,uuid) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_audit_write(bigint,uuid,text,text,uuid,text,uuid,text,inet) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_receipt_replay(bigint,uuid,text,text) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_authorized_replay(bigint,uuid,text,text,jsonb) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_notify_edit(bigint,bigint,text) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_emit_scope_revoked(public.notes_notebook_members,bigint,text) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_membership_revoked() OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_shared_notebook_create(bigint,text,uuid,text,text,inet) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_members_list(bigint,uuid) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_member_set(bigint,uuid,bigint,text,boolean,bigint,uuid,text,text,inet) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_member_revoke(bigint,uuid,bigint,bigint,uuid,text,text,inet) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_sync_snapshot(bigint) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_attachments_list(bigint,uuid) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_attachment_resolve(bigint,uuid,uuid,text) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_attachment_download(bigint,uuid,uuid,text) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_lock_blobs(bigint,jsonb,boolean) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_publish(bigint,text,uuid,uuid,jsonb,jsonb,uuid[],bigint,bigint,uuid,text,text,inet) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_page_create_attached(bigint,uuid,jsonb,jsonb,uuid,text,text,inet) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_attachment_add(bigint,uuid,bigint,jsonb,uuid,text,text,inet) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_attachment_remove(bigint,uuid,uuid,bigint,uuid,text,text,inet) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_page_share_copy(bigint,uuid,uuid,bigint,bigint,boolean,uuid[],uuid,text,text,inet) OWNER TO setjoin_worker;
    ALTER FUNCTION public.notes_page_save(bigint,uuid,bigint,text,jsonb,text[],text,uuid,text,text,inet) OWNER TO setjoin_worker;
    ALTER FUNCTION public.blob_live_catalog() OWNER TO setjoin_worker;
    IF NOT v_had_create THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$ownership$;

DROP TRIGGER notes_pages_guard_trg ON public.notes_pages;
CREATE TRIGGER notes_pages_guard_trg BEFORE INSERT OR UPDATE ON public.notes_pages
    FOR EACH ROW EXECUTE FUNCTION public.notes_pages_guard();
CREATE TRIGGER notes_membership_revoked_trg
    AFTER UPDATE OR DELETE ON public.notes_notebook_members
    FOR EACH ROW EXECUTE FUNCTION public.notes_membership_revoked();

ALTER POLICY notes_notebooks_insert ON public.notes_notebooks
    WITH CHECK (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint) AND NOT is_shared AND acl_version = 0
        AND public.notes_account_active(owner_user_id) = 'active');
ALTER POLICY notes_sections_insert ON public.notes_sections
    WITH CHECK (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) = 'owner');
ALTER POLICY notes_sections_update ON public.notes_sections
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) = 'owner')
    WITH CHECK (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) = 'owner');
ALTER POLICY notes_sections_delete ON public.notes_sections
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) = 'owner'
        AND is_default = false);
ALTER POLICY notes_pages_insert ON public.notes_pages
    WITH CHECK (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) = 'owner'
        AND owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint));
ALTER POLICY notes_pages_update ON public.notes_pages
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) = 'owner')
    WITH CHECK (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) = 'owner');
ALTER POLICY notes_pages_delete ON public.notes_pages
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), notebook_id) = 'owner');
CREATE POLICY notes_notebook_members_select ON public.notes_notebook_members FOR SELECT TO setjoin_app
    USING (public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint),notebook_id) = 'owner'
        OR (member_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint) AND public.notes_notebook_role(member_user_id,notebook_id) IS NOT NULL));
CREATE POLICY notes_page_attachments_select ON public.notes_page_attachments FOR SELECT TO setjoin_app
    USING (public.notes_attachment_access((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint),notebook_id));
ALTER POLICY notes_operation_receipts_select ON public.notes_operation_receipts
    USING (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
      AND public.notes_receipt_visible(owner_user_id,result_notebook_id,actor_grant_id));
ALTER POLICY notes_operation_receipts_insert ON public.notes_operation_receipts
    WITH CHECK (owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint) AND public.notes_account_active(owner_user_id) = 'active'
      AND actor_grant_id IS NULL AND result_member_scope_id IS NULL AND result_member_user_id IS NULL
      AND result_attachment_ids IS NULL AND result_acl_version IS NULL
      AND (result_notebook_id IS NULL OR public.notes_notebook_role(owner_user_id,result_notebook_id) = 'owner'
           OR operation_kind = 'notebook_delete')
      AND operation_kind NOT IN ('member_set','member_revoke','shared_notebook_create','page_share_copy',
                                 'attachment_add','attachment_remove','page_create_attached','page_save'));

REVOKE ALL ON TABLE public.notes_notebook_members, public.notes_page_attachments FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.notes_notebook_members, public.notes_page_attachments TO setjoin_worker;
GRANT SELECT (scope_id, notebook_id, member_user_id, role, can_download_attachments, acl_version, created_at, updated_at)
    ON TABLE public.notes_notebook_members TO setjoin_app;
GRANT SELECT (id, page_id, notebook_id, filename, content_type, size_bytes, created_at)
    ON TABLE public.notes_page_attachments TO setjoin_app;
REVOKE ALL ON SEQUENCE public.notes_notebook_members_scope_id_seq FROM PUBLIC, setjoin_app;
GRANT USAGE, SELECT ON SEQUENCE public.notes_notebook_members_scope_id_seq TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_account_active_internal(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_account_active_internal(bigint) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_audit_actions() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_audit_actions() TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_account_active(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_account_active(bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebook_role(bigint,uuid) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_notebook_role(bigint,uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_attachment_access(bigint,uuid) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_attachment_access(bigint,uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_author_projection(bigint,uuid,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_author_projection(bigint,uuid,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_permissions(bigint,uuid) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_permissions(bigint,uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_receipt_visible(bigint,uuid,uuid) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_receipt_visible(bigint,uuid,uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebook_guard() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_notebook_guard() TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_pages_guard() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_pages_guard() TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_audit_write(bigint,uuid,text,text,uuid,text,uuid,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_audit_write(bigint,uuid,text,text,uuid,text,uuid,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_receipt_replay(bigint,uuid,text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_receipt_replay(bigint,uuid,text,text) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_authorized_replay(bigint,uuid,text,text,jsonb) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_authorized_replay(bigint,uuid,text,text,jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notify_edit(bigint,bigint,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_notify_edit(bigint,bigint,text) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_scope_next_position(bigint,uuid,uuid,uuid) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_scope_next_position(bigint,uuid,uuid,uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_emit_scope_revoked(public.notes_notebook_members,bigint,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_emit_scope_revoked(public.notes_notebook_members,bigint,text) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_membership_revoked() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_membership_revoked() TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_shared_notebook_create(bigint,text,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_shared_notebook_create(bigint,text,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_members_list(bigint,uuid) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_members_list(bigint,uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_member_set(bigint,uuid,bigint,text,boolean,bigint,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_member_set(bigint,uuid,bigint,text,boolean,bigint,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_member_revoke(bigint,uuid,bigint,bigint,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_member_revoke(bigint,uuid,bigint,bigint,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_sync_snapshot(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_sync_snapshot(bigint) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_attachments_list(bigint,uuid) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_attachments_list(bigint,uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_attachment_resolve(bigint,uuid,uuid,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_attachment_resolve(bigint,uuid,uuid,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_attachment_download(bigint,uuid,uuid,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_attachment_download(bigint,uuid,uuid,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_lock_blobs(bigint,jsonb,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_lock_blobs(bigint,jsonb,boolean) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_publish(bigint,text,uuid,uuid,jsonb,jsonb,uuid[],bigint,bigint,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_publish(bigint,text,uuid,uuid,jsonb,jsonb,uuid[],bigint,bigint,uuid,text,text,inet) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_create_attached(bigint,uuid,jsonb,jsonb,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_page_create_attached(bigint,uuid,jsonb,jsonb,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_attachment_add(bigint,uuid,bigint,jsonb,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_attachment_add(bigint,uuid,bigint,jsonb,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_attachment_remove(bigint,uuid,uuid,bigint,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_attachment_remove(bigint,uuid,uuid,bigint,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_share_copy(bigint,uuid,uuid,bigint,bigint,boolean,uuid[],uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_page_share_copy(bigint,uuid,uuid,bigint,bigint,boolean,uuid[],uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebooks_list(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_notebooks_list(bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebook_create(bigint,text,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_notebook_create(bigint,text,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebook_rename(bigint,uuid,text,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_notebook_rename(bigint,uuid,text,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_notebook_delete(bigint,uuid,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_notebook_delete(bigint,uuid,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_section_create(bigint,uuid,text,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_section_create(bigint,uuid,text,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_section_rename(bigint,uuid,text,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_section_rename(bigint,uuid,text,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_section_delete(bigint,uuid,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_section_delete(bigint,uuid,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_create(bigint,uuid,text,jsonb,uuid,uuid,uuid,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_page_create(bigint,uuid,text,jsonb,uuid,uuid,uuid,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_save(bigint,uuid,bigint,text,jsonb,text[],text,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_page_save(bigint,uuid,bigint,text,jsonb,text[],text,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_copy(bigint,uuid,uuid,uuid,text,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_page_copy(bigint,uuid,uuid,uuid,text,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_move(bigint,uuid,uuid,uuid,uuid,uuid,bigint,bigint,uuid,text,text,inet,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_page_move(bigint,uuid,uuid,uuid,uuid,uuid,bigint,bigint,uuid,text,text,inet,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_delete(bigint,uuid,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_page_delete(bigint,uuid,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_quick_page_create(bigint,text,jsonb,text[],text,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_quick_page_create(bigint,text,jsonb,text[],text,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_quick_page_from_mail(bigint,bigint,bigint,timestamptz,text,jsonb,text[],text,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_quick_page_from_mail(bigint,bigint,bigint,timestamptz,text,jsonb,text[],text,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_mail_ref_attach(bigint,uuid,bigint,bigint,timestamptz,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_page_mail_ref_attach(bigint,uuid,bigint,bigint,timestamptz,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_mail_ref_detach(bigint,uuid,uuid,uuid,text,text,inet) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_page_mail_ref_detach(bigint,uuid,uuid,uuid,text,text,inet) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_tree(bigint,uuid) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_tree(bigint,uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_get(bigint,uuid) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_page_get(bigint,uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_search(bigint,text,uuid,uuid,text,integer,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_search(bigint,text,uuid,uuid,text,integer,text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_purge_user(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.notes_purge_user(bigint) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.blob_has_live_reference(text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.blob_has_live_reference(text) TO setjoin_worker;
REVOKE ALL ON FUNCTION public.blob_live_catalog() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.blob_live_catalog() TO setjoin_worker;
GRANT EXECUTE ON FUNCTION public.blob_live_catalog() TO setjoin_owner;
REVOKE ALL ON FUNCTION public.blob_gc_live_sources(text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.blob_gc_live_sources(text) TO setjoin_worker;

DO $post$
BEGIN
    IF current_user <> session_user OR (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
        IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17]
       OR to_regprocedure('public.notes_v018_backfill()') IS NOT NULL
       OR (SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace
             AND relname IN ('notes_notebook_members','notes_page_attachments')
             AND relrowsecurity AND relforcerowsecurity) <> 2
       OR (SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.notes_notebook_members'::regclass
             AND tgfoid = 'public.notes_membership_revoked()'::regprocedure AND tgenabled = 'O') <> 1
       OR has_column_privilege('setjoin_app','public.notes_notebook_members','grant_id','SELECT')
       OR has_column_privilege('setjoin_app','public.notes_page_attachments','blob_sha256','SELECT')
       OR has_table_privilege('setjoin_app','public.notes_page_email_refs','UPDATE')
       OR EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename IN ('notes_pages','notes_sections')
                   AND concat(qual,with_check) LIKE '%editor%')
       OR NOT (public.notes_audit_actions() @> ARRAY['member.set','member.revoke','attachment.download','page.share_copy'])
       OR EXISTS (
           SELECT 1 FROM pg_proc p JOIN (VALUES
              ('public.notes_account_active_internal(bigint)'::regprocedure, false, 's'),
              ('public.notes_account_active(bigint)'::regprocedure, true, 's'),
              ('public.notes_notebook_role(bigint,uuid)'::regprocedure, true, 's'),
              ('public.notes_attachment_access(bigint,uuid)'::regprocedure, true, 's'),
              ('public.notes_author_projection(bigint,uuid,bigint)'::regprocedure, true, 's'),
              ('public.notes_permissions(bigint,uuid)'::regprocedure, true, 's'),
              ('public.notes_receipt_visible(bigint,uuid,uuid)'::regprocedure, true, 's'),
              ('public.notes_audit_write(bigint,uuid,text,text,uuid,text,uuid,text,inet)'::regprocedure, true, 'v'),
              ('public.notes_receipt_replay(bigint,uuid,text,text)'::regprocedure, false, 's'),
              ('public.notes_authorized_replay(bigint,uuid,text,text,jsonb)'::regprocedure, true, 's'),
              ('public.notes_notify_edit(bigint,bigint,text)'::regprocedure, false, 'v'),
              ('public.notes_emit_scope_revoked(public.notes_notebook_members,bigint,text)'::regprocedure, false, 'v'),
              ('public.notes_membership_revoked()'::regprocedure, false, 'v'),
              ('public.notes_shared_notebook_create(bigint,text,uuid,text,text,inet)'::regprocedure, true, 'v'),
              ('public.notes_members_list(bigint,uuid)'::regprocedure, true, 's'),
              ('public.notes_member_set(bigint,uuid,bigint,text,boolean,bigint,uuid,text,text,inet)'::regprocedure, true, 'v'),
              ('public.notes_member_revoke(bigint,uuid,bigint,bigint,uuid,text,text,inet)'::regprocedure, true, 'v'),
              ('public.notes_sync_snapshot(bigint)'::regprocedure, false, 's'),
              ('public.notes_attachments_list(bigint,uuid)'::regprocedure, true, 's'),
              ('public.notes_attachment_resolve(bigint,uuid,uuid,text)'::regprocedure, true, 's'),
              ('public.notes_attachment_download(bigint,uuid,uuid,text)'::regprocedure, true, 'v'),
              ('public.notes_lock_blobs(bigint,jsonb,boolean)'::regprocedure, false, 'v'),
              ('public.notes_publish(bigint,text,uuid,uuid,jsonb,jsonb,uuid[],bigint,bigint,uuid,text,text,inet)'::regprocedure, false, 'v'),
              ('public.notes_page_create_attached(bigint,uuid,jsonb,jsonb,uuid,text,text,inet)'::regprocedure, true, 'v'),
              ('public.notes_attachment_add(bigint,uuid,bigint,jsonb,uuid,text,text,inet)'::regprocedure, true, 'v'),
              ('public.notes_attachment_remove(bigint,uuid,uuid,bigint,uuid,text,text,inet)'::regprocedure, true, 'v'),
              ('public.notes_page_share_copy(bigint,uuid,uuid,bigint,bigint,boolean,uuid[],uuid,text,text,inet)'::regprocedure, true, 'v'),
              ('public.notes_page_save(bigint,uuid,bigint,text,jsonb,text[],text,uuid,text,text,inet)'::regprocedure, true, 'v'),
              ('public.blob_live_catalog()'::regprocedure, false, 's')
           ) f(id, app, volatility) ON f.id = p.oid
           WHERE NOT p.prosecdef OR p.proowner <> 'setjoin_worker'::regrole
              OR p.provolatile::text <> f.volatility
              OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public']
              OR has_function_privilege('setjoin_app',p.oid,'EXECUTE') <> f.app
              OR NOT has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
              OR EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) WHERE grantee = 0 AND privilege_type = 'EXECUTE')
       ) THEN
        RAISE EXCEPTION 'V018 ownership, authorization or ledger postcondition failed';
    END IF;
END;
$post$;

INSERT INTO public.schema_migrations (version) VALUES (18);

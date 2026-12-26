-- V015 (#998 E01, ARCH-045): Quick Notes & Zero-Copy Live-Authorized Mail Refs.
-- Apply once through the direct migration runner in its transaction.
--
-- Scope:
--   * public.notes_page_email_refs storing ONLY (id, owner_user_id, page_id,
--     source_mailbox_id, source_message_id, source_received_at, created_at) with
--     zero copied mail content and no FK to mailboxes/messages.
--   * Owner-only ENABLE + FORCE ROW LEVEL SECURITY (SELECT, INSERT, DELETE;
--     no UPDATE policy or grant to setjoin_app).
--   * Operation receipt extensions (result_ref_id UUID, 3 new kinds, 3 new
--     outcomes) and 14-action notes_audit_actions() catalogue.
--   * Worker-owned SECURITY DEFINER STABLE live mail authz helpers
--     notes_mail_ref_can_read and 5-arg notes_mail_ref_resolve_one.
--   * Updated notes_receipts, notes_tree, notes_search, notes_purge_user.
--
-- No existing V001 baseline bytes or V002..V014 migrations are modified.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V015 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21845) THEN
        RAISE EXCEPTION 'V015 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V015 requires the owned standard V014 prefix';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app')
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V015 isolated runtime roles required';
    END IF;
    IF to_regclass('public.notes_page_email_refs') IS NOT NULL THEN
        RAISE EXCEPTION 'V015 notes_page_email_refs already present';
    END IF;
END;
$preflight$;

-- ---------------------------------------------------------------------------
-- Zero-copy mail references table (inline FKs, FORCE RLS, owner-only).
-- ---------------------------------------------------------------------------
CREATE TABLE public.notes_page_email_refs (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    owner_user_id BIGINT NOT NULL,
    page_id UUID NOT NULL,
    source_mailbox_id BIGINT NOT NULL,
    source_message_id BIGINT NOT NULL,
    source_received_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT notes_page_email_refs_pkey PRIMARY KEY (id),
    CONSTRAINT notes_page_email_refs_owner_fk FOREIGN KEY (owner_user_id)
        REFERENCES public.users(id) ON DELETE RESTRICT,
    CONSTRAINT notes_page_email_refs_page_owner_fk FOREIGN KEY (page_id, owner_user_id)
        REFERENCES public.notes_pages(id, owner_user_id) ON DELETE CASCADE,
    CONSTRAINT notes_page_email_refs_page_mail_key UNIQUE
        (page_id, source_mailbox_id, source_message_id, source_received_at),
    CONSTRAINT notes_page_email_refs_owner_mail_key UNIQUE
        (owner_user_id, source_mailbox_id, source_message_id, source_received_at)
);
CREATE INDEX notes_page_email_refs_page_owner_idx
    ON public.notes_page_email_refs (page_id, owner_user_id);
CREATE INDEX notes_page_email_refs_owner_mail_idx
    ON public.notes_page_email_refs (owner_user_id, source_mailbox_id, source_message_id, source_received_at);
ALTER TABLE public.notes_page_email_refs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes_page_email_refs FORCE ROW LEVEL SECURITY;

CREATE POLICY notes_page_email_refs_select ON public.notes_page_email_refs
    FOR SELECT TO setjoin_app
    USING (
        owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active'
        AND EXISTS (
            SELECT 1 FROM public.notes_pages p
             WHERE p.id = page_id
               AND p.owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
               AND public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), p.notebook_id) = 'owner'
        )
    );
CREATE POLICY notes_page_email_refs_insert ON public.notes_page_email_refs
    FOR INSERT TO setjoin_app
    WITH CHECK (
        owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active'
        AND EXISTS (
            SELECT 1 FROM public.notes_pages p
             WHERE p.id = page_id
               AND p.owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
               AND public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), p.notebook_id) = 'owner'
        )
    );
CREATE POLICY notes_page_email_refs_delete ON public.notes_page_email_refs
    FOR DELETE TO setjoin_app
    USING (
        owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
        AND public.notes_account_active((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)) = 'active'
        AND EXISTS (
            SELECT 1 FROM public.notes_pages p
             WHERE p.id = page_id
               AND p.owner_user_id = (SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint)
               AND public.notes_notebook_role((SELECT NULLIF(current_setting('app.current_user_id', true), '')::bigint), p.notebook_id) = 'owner'
        )
    );

REVOKE ALL ON TABLE public.notes_page_email_refs FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT, INSERT, DELETE ON TABLE public.notes_page_email_refs TO setjoin_app, setjoin_worker;

-- ---------------------------------------------------------------------------
-- Operation receipt extensions (zero mail metadata stored).
-- ---------------------------------------------------------------------------
ALTER TABLE public.notes_operation_receipts
    ADD COLUMN result_ref_id UUID;

ALTER TABLE public.notes_operation_receipts
    DROP CONSTRAINT notes_operation_receipts_kind_check,
    ADD CONSTRAINT notes_operation_receipts_kind_check CHECK (operation_kind IN (
        'notebook_create', 'notebook_rename', 'notebook_delete',
        'section_create', 'section_rename', 'section_delete',
        'page_create', 'page_save', 'page_move', 'page_copy', 'page_delete',
        'quick_page_create',
        'quick_page_from_mail', 'page_mail_ref_attach', 'page_mail_ref_detach'
    ));

ALTER TABLE public.notes_operation_receipts
    DROP CONSTRAINT notes_operation_receipts_outcome_check,
    ADD CONSTRAINT notes_operation_receipts_outcome_check CHECK (result_outcome IN (
        'created', 'renamed', 'deleted', 'saved', 'unchanged', 'moved', 'copied', 'conflict_copy',
        'existing', 'attached', 'detached'
    ));

-- ---------------------------------------------------------------------------
-- Embedded PL/pgSQL reducer and helper definitions (byte-identical to
-- sql/reducers/notes_*.sql).
-- ---------------------------------------------------------------------------
-- ---- embedded from sql/reducers/notes_helpers.sql (notes_audit_actions) ----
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
    'page.mail_ref_detach'
  ]::text[]
$$;

-- ---- embedded from sql/reducers/notes_mail_refs.sql ----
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
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'quick_page_from_mail', p_request_digest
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
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'page_mail_ref_attach', p_request_digest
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
  v_replay := public.notes_receipt_replay(
    p_user_id, p_operation_id, 'page_mail_ref_detach', p_request_digest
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
           ) AS item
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
  SELECT has_schema_privilege('setjoin_worker', 'public', 'CREATE') INTO v_had_create;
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
    'containerKind', n.kind,
    'mailRefs', public.notes_page_mail_refs_json(p_user_id, p.id)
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
           ) AS item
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

-- ---- embedded from sql/reducers/notes_purge_user.sql ----
-- notes_purge_user.sql — the single account-erasure purge path for Notes
-- (plan §3.2 F / §6.5 #11). SECURITY INVOKER, worker-only EXECUTE
-- (scripts/provision-roles.sql revokes app EXECUTE). Invoked by
-- rust_admin_user_delete and scim_delete_user BEFORE DELETE FROM users; every
-- Notes ownership/structure FK into users(id) is ON DELETE RESTRICT, so a
-- missed purge fails closed at user deletion.
--
-- Deletion order: mail refs → pages → sections → notebooks → operation receipts. The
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

-- ---------------------------------------------------------------------------
-- Explicit runtime ACLs for updated non-worker-owned functions.
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION public.notes_audit_actions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_audit_actions() TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_receipt_replay(bigint, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_receipt_replay(bigint, uuid, text, text) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_iso_utc(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_iso_utc(timestamptz) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_tree(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_tree(bigint, uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_page_get(bigint, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_page_get(bigint, uuid) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.notes_search(bigint, text, uuid, uuid, text, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.notes_search(bigint, text, uuid, uuid, text, integer, text) TO setjoin_app, setjoin_worker;

-- ---------------------------------------------------------------------------
-- Postcondition assertions.
-- ---------------------------------------------------------------------------
DO $postcondition$
DECLARE
    v_owner oid := current_user::regrole;
BEGIN
    IF current_user <> session_user THEN
        RAISE EXCEPTION 'V015 direct migration login required';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class
         WHERE oid = 'public.notes_page_email_refs'::regclass
           AND relkind = 'r'
           AND relowner = v_owner
           AND relrowsecurity
           AND relforcerowsecurity
    ) THEN
        RAISE EXCEPTION 'V015 notes_page_email_refs FORCE RLS posture not confirmed';
    END IF;
    IF NOT pg_catalog.has_table_privilege('setjoin_app', 'public.notes_page_email_refs', 'SELECT')
       OR NOT pg_catalog.has_table_privilege('setjoin_app', 'public.notes_page_email_refs', 'INSERT')
       OR NOT pg_catalog.has_table_privilege('setjoin_app', 'public.notes_page_email_refs', 'DELETE')
       OR pg_catalog.has_table_privilege('setjoin_app', 'public.notes_page_email_refs', 'UPDATE') THEN
        RAISE EXCEPTION 'V015 notes_page_email_refs app ACL not confirmed';
    END IF;
    IF (SELECT count(*) FROM pg_catalog.pg_proc p
         WHERE p.oid IN (
           'public.notes_mail_ref_can_read(bigint,bigint,bigint,timestamptz)'::regprocedure,
           'public.notes_mail_ref_resolve_one(uuid,bigint,bigint,bigint,timestamptz)'::regprocedure
         )
           AND p.proowner = 'setjoin_worker'::regrole
           AND p.prosecdef
           AND p.provolatile = 's'
           AND p.proconfig @> ARRAY['search_path=pg_catalog, public']
           AND NOT pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
           AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
           AND pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')) <> 2 THEN
        RAISE EXCEPTION 'V015 mail ref helper ownership/security posture not confirmed';
    END IF;
    IF pg_catalog.has_function_privilege('setjoin_app', 'public.notes_purge_user(bigint)', 'EXECUTE')
       OR NOT pg_catalog.has_function_privilege('setjoin_worker', 'public.notes_purge_user(bigint)', 'EXECUTE') THEN
        RAISE EXCEPTION 'V015 notes_purge_user worker-only grant not confirmed';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_attribute
         WHERE attrelid = 'public.notes_operation_receipts'::regclass
           AND attname = 'result_ref_id'
           AND NOT attisdropped
    ) THEN
        RAISE EXCEPTION 'V015 notes_operation_receipts.result_ref_id missing';
    END IF;
    IF array_length(public.notes_audit_actions(), 1) IS DISTINCT FROM 14 THEN
        RAISE EXCEPTION 'V015 notes_audit_actions expected 14 actions';
    END IF;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (15);

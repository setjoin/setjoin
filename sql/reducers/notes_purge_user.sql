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

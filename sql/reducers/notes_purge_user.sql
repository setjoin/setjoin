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

-- audit: EXEMPT Notes mutations audit within the calling transaction.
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

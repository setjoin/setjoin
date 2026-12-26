-- audit: EXEMPT Notes mutations audit within the calling transaction.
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

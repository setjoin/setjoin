-- audit: EXEMPT Notes mutations audit within the calling transaction.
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

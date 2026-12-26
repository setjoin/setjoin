-- audit: EXEMPT Notes mutations audit within the calling transaction.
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

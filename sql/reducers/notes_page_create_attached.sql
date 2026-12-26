-- audit: EXEMPT Notes mutations audit within the calling transaction.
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

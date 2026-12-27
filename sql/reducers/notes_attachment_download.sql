-- audit: EXEMPT Notes mutations audit within the calling transaction.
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

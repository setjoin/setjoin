CREATE OR REPLACE FUNCTION public.notes_import_batch_get(p_user_id bigint, p_batch_id uuid)
RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
BEGIN
  SELECT public.notes_import_batch_json(b) INTO v_result FROM public.notes_import_batches b
   WHERE owner_user_id = p_user_id AND id = p_batch_id
     AND p_user_id = NULLIF(current_setting('app.current_user_id', true),'')::bigint
     AND public.notes_account_active(p_user_id) = 'active';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  RETURN v_result;
END;
$$;

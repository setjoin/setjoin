CREATE OR REPLACE FUNCTION public.notes_import_batches_list(p_user_id bigint, p_limit integer DEFAULT 50, p_cursor uuid DEFAULT NULL)
RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_after timestamptz;
  v_result jsonb;
BEGIN
  IF p_user_id IS NULL OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint THEN
    RAISE EXCEPTION 'notes actor mismatch' USING ERRCODE = '42501';
  END IF;
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
    RAISE EXCEPTION 'invalid query' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
  END IF;
  IF p_cursor IS NOT NULL THEN
    v_after := (public.notes_import_batch_get(p_user_id,p_cursor)->>'createdAt')::timestamptz;
  END IF;
  WITH limited AS (
    SELECT b.id,b.created_at,public.notes_import_batch_json(b) AS item FROM public.notes_import_batches b
     WHERE owner_user_id = p_user_id AND p_user_id = NULLIF(current_setting('app.current_user_id', true),'')::bigint
       AND public.notes_account_active(p_user_id) = 'active'
       AND (p_cursor IS NULL OR (created_at,id) < (v_after,p_cursor))
     ORDER BY created_at DESC,id DESC LIMIT p_limit + 1
  ), numbered AS (
    SELECT *,row_number() OVER (ORDER BY created_at DESC,id DESC) AS rn FROM limited
  )
  SELECT jsonb_build_object('items',coalesce(jsonb_agg(item ORDER BY rn) FILTER (WHERE rn <= p_limit),'[]'),
    'nextCursor',CASE WHEN count(*) > p_limit THEN max(id::text) FILTER (WHERE rn = p_limit) END)
    INTO v_result FROM numbered;
  RETURN v_result;
END;
$$;

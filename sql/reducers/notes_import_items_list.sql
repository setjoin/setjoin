CREATE OR REPLACE FUNCTION public.notes_import_items_list(
  p_user_id bigint, p_batch_id uuid, p_state text DEFAULT NULL, p_limit integer DEFAULT 50, p_cursor integer DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_result jsonb;
BEGIN
  PERFORM public.notes_import_batch_get(p_user_id,p_batch_id);
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 OR p_cursor NOT BETWEEN 1 AND 500
     OR p_state NOT IN ('pending','missing_identity','invalid_record','conflict_diff','imported','duplicate',
                        'resolved_updated','resolved_kept','resolved_copied','skipped','cancelled') THEN
    RAISE EXCEPTION 'invalid query' USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_query"}';
  END IF;
  WITH limited AS (
    SELECT ordinal,jsonb_build_object('itemId',id,'ordinal',ordinal,'state',state,'revision',revision,
      'reason',reason,'pageId',page_id,'pageRevision',page_revision,'diffSummary',diff_summary,
      'rawPayload',raw_payload) AS item
    FROM public.notes_import_items WHERE owner_user_id = p_user_id AND batch_id = p_batch_id
      AND (p_state IS NULL OR state = p_state) AND ordinal > coalesce(p_cursor,0)
    ORDER BY ordinal LIMIT p_limit + 1
  ), numbered AS (
    SELECT *,row_number() OVER (ORDER BY ordinal) AS rn FROM limited
  )
  SELECT jsonb_build_object('items',coalesce(jsonb_agg(item ORDER BY rn) FILTER (WHERE rn <= p_limit),'[]'),
    'nextCursor',CASE WHEN count(*) > p_limit THEN max(ordinal) FILTER (WHERE rn = p_limit) END)
    INTO v_result FROM numbered;
  RETURN v_result;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_import_batch_open(
  p_user_id bigint, p_batch_id uuid, p_expected_revision bigint
) RETURNS public.notes_import_batches LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_batch public.notes_import_batches;
BEGIN
  SELECT * INTO v_batch FROM public.notes_import_batches
   WHERE owner_user_id = p_user_id AND id = p_batch_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_batch.status NOT IN ('staged','running','paused')
     OR v_batch.revision IS DISTINCT FROM p_expected_revision THEN
    RAISE EXCEPTION 'stale batch' USING ERRCODE = 'BZ337', HINT = '{"type":"conflict","slug":"notes_revision_conflict"}';
  END IF;
  RETURN v_batch;
END;
$$;

CREATE OR REPLACE FUNCTION public.notes_import_item_open(
  p_user_id bigint, p_batch_id uuid, p_item_id uuid, p_expected_revision bigint
) RETURNS public.notes_import_items LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public AS $$
DECLARE
  v_item public.notes_import_items;
BEGIN
  SELECT * INTO v_item FROM public.notes_import_items
   WHERE owner_user_id = p_user_id AND batch_id = p_batch_id AND id = p_item_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'notes not found' USING ERRCODE = 'BZ334', HINT = '{"type":"notFound","slug":"notes_not_found"}';
  END IF;
  IF v_item.revision IS DISTINCT FROM p_expected_revision THEN
    RAISE EXCEPTION 'stale item' USING ERRCODE = 'BZ337', HINT = '{"type":"conflict","slug":"notes_revision_conflict"}';
  END IF;
  RETURN v_item;
END;
$$;

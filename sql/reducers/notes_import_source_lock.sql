CREATE OR REPLACE FUNCTION public.notes_import_source_lock(p_user_id bigint, p_raw jsonb)
RETURNS bigint LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public AS $$
  SELECT hashtextextended('notes_import_source:' || p_user_id || ':' ||
    jsonb_build_array(btrim(p_raw->>'sourceAccountKey'), btrim(p_raw->>'sourceItemId'))::text, 0)
$$;

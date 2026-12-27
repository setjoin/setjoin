-- Never expose the account key or the external item id.
CREATE OR REPLACE FUNCTION public.notes_import_origin(p_user_id bigint, p_page_id uuid)
RETURNS jsonb LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
  SELECT coalesce((SELECT jsonb_build_object('importOrigin',jsonb_build_object(
      'source','outlook','sourceCreatedAt',public.notes_iso_utc(s.source_created_at),
      'sourceModifiedAt',public.notes_iso_utc(s.source_modified_at),
      'lastImportedRevision',s.last_imported_revision,'lastImportBatchId',s.last_import_batch_id))
    FROM public.notes_page_import_sources s
    WHERE s.owner_user_id = p_user_id AND s.page_id = p_page_id
      AND p_user_id = NULLIF(current_setting('app.current_user_id',true),'')::bigint), '{}'::jsonb)
$$;

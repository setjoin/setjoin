CREATE OR REPLACE FUNCTION public.notes_import_batch_json(p_batch public.notes_import_batches)
RETURNS jsonb LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
  SELECT jsonb_build_object(
    'batchId',p_batch.id,'status',p_batch.status,'revision',p_batch.revision,
    'targetMode',p_batch.target_mode,'targetNotebookId',p_batch.target_notebook_id,
    'targetSectionId',p_batch.target_section_id,'packageSha256',p_batch.package_sha256,
    'totalItems',p_batch.total_items,'importedCount',p_batch.imported_count,
    'duplicateCount',p_batch.duplicate_count,'conflictCount',p_batch.conflict_count,
    'invalidCount',p_batch.invalid_count,'skippedCount',p_batch.skipped_count,
    'resolvedCount',p_batch.resolved_count,'pendingCount',p_batch.pending_count,
    'rawBytesTotal',p_batch.raw_bytes_total,'createdAt',public.notes_iso_utc(p_batch.created_at),
    'updatedAt',public.notes_iso_utc(p_batch.updated_at))
$$;

-- Restore an existing version as a new version without exposing original
-- bytes or a chunk manifest to the browser.  The source must belong to the
-- same file and remain downloadable by the caller; the target must pass the
-- canonical modify-content gate inside drive_file_put_version.  A trashed
-- file is restored in the same transaction before the new version is made,
-- so any lock/quota/policy failure rolls the tree restore back as well.
CREATE OR REPLACE FUNCTION drive_file_restore_version(
  p_user_id          BIGINT,
  p_file_node_id     BIGINT,
  p_source_version_id BIGINT,
  p_base_version_id  BIGINT DEFAULT NULL,
  p_note             TEXT DEFAULT NULL,
  p_device_label     TEXT DEFAULT NULL,
  p_branch_id        BIGINT DEFAULT NULL
) RETURNS JSONB AS $$
DECLARE
  v_source jsonb;
  v_base bigint := p_base_version_id;
  v_space bigint;
BEGIN
  v_source := public.drive_file_restore_source(p_user_id,p_file_node_id,p_source_version_id);
  v_space := (v_source->>'spaceId')::bigint;

  -- Time-point restore may target a tier-1 trashed file.  Reuse the canonical
  -- collision, delete/create-child capability, audit, and journal authority.
  IF (v_source->>'trashed')::boolean THEN
    PERFORM drive_node_restore(p_user_id, p_file_node_id);
  END IF;

  -- A time-point restore intentionally means "make this the latest content".
  -- Snapshot the current ref head when the caller did not supply one; the
  -- downstream reducer locks and compares it, preserving its conflict rules
  -- if another writer advances the ref before this transaction reaches it.
  IF v_base IS NULL THEN
    IF p_branch_id IS NULL THEN
      SELECT head_version_id INTO v_base
        FROM drive_files WHERE node_id = p_file_node_id AND space_id = v_space;
    ELSE
      SELECT head_version_id INTO v_base
        FROM drive_file_branches
       WHERE id = p_branch_id AND file_node_id = p_file_node_id AND space_id = v_space;
    END IF;
  END IF;

  -- Scope is source provenance only. The save always derives its own scope
  -- and requires upload or readable-chunk proof there, even on direct calls.
  RETURN drive_file_put_version(
    p_user_id, p_file_node_id, v_source->>'sha256', (v_source->>'size')::bigint,
    v_source->>'contentType', v_base, v_source->'manifest', p_note, p_device_label, p_branch_id);
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp;

-- Canonical restore-plus-source-manifest composition (#144: consolidated from
-- rust_drive_restore_version.sql). Executes drive_file_restore_version followed
-- by a fresh source-manifest SELECT in the same VOLATILE SECURITY INVOKER
-- transaction, preserving rollback on read failure and the second statement's
-- RLS snapshot.
CREATE OR REPLACE FUNCTION drive_file_restore_version_with_manifest(
  p_actor   BIGINT,
  p_node_id BIGINT,
  p_body    JSONB
) RETURNS JSONB LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
  v_result   JSONB;
  v_manifest JSONB;
BEGIN
  IF p_actor IS NULL OR p_actor IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
    RAISE EXCEPTION 'actor does not match authenticated context' USING ERRCODE = '42501';
  END IF;
  v_result := drive_file_restore_version(
    p_actor,
    p_node_id,
    (p_body->>'sourceVersionId')::bigint,
    (p_body->>'baseVersionId')::bigint,
    p_body->>'note',
    p_body->>'deviceLabel',
    (p_body->>'branchId')::bigint
  );
  SELECT coalesce(jsonb_agg(jsonb_build_object('sha256', vc.chunk_sha256, 'size', c.size_bytes)
      ORDER BY vc.ordinal), '[]'::jsonb) INTO v_manifest
    FROM drive_version_chunks vc
    JOIN drive_file_versions v ON v.id=vc.version_id AND v.file_node_id=p_node_id
    JOIN drive_chunks c
      ON c.scope_key = vc.scope_key AND c.sha256 = vc.chunk_sha256
   WHERE vc.version_id = (p_body->>'sourceVersionId')::bigint
     AND vc.stream = 'content'
     AND public.drive_runtime_has_node_capability(p_actor,v.file_node_id,'download')
     AND p_actor = NULLIF(current_setting('app.current_user_id', true), '')::bigint;
  RETURN jsonb_build_object('_result', v_result, '_manifest', v_manifest);
END;
$$;

-- audit: EXEMPT Notes mutations audit within the calling transaction.
CREATE OR REPLACE FUNCTION public.notes_lock_blobs(
  p_user_id bigint, p_files jsonb, p_copy boolean
)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_digest text;
  v_size bigint;
  v_gc text;
  v_total bigint := 0;
  v_file jsonb;
BEGIN
  -- Copy descriptors come exclusively from locked source rows in notes_publish.
  IF jsonb_typeof(p_files) IS DISTINCT FROM 'array'
     OR jsonb_array_length(p_files) NOT BETWEEN 0 AND 8
     OR (NOT p_copy AND jsonb_array_length(p_files) = 0) THEN
    RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
  END IF;
  FOR v_file IN SELECT value FROM jsonb_array_elements(p_files) LOOP
    IF (jsonb_typeof(v_file) = 'object'
        AND jsonb_typeof(v_file->'filename') = 'string'
        AND char_length(v_file->>'filename') BETWEEN 1 AND 255
        AND btrim(v_file->>'filename') <> '' AND v_file->>'filename' NOT IN ('.','..')
        AND v_file->>'filename' !~ '[[:cntrl:]/]' AND strpos(v_file->>'filename', chr(92)) = 0
        AND jsonb_typeof(v_file->'contentType') = 'string'
        AND char_length(v_file->>'contentType') BETWEEN 1 AND 255
        AND v_file->>'contentType' !~ '[[:cntrl:]]'
        AND v_file->>'sha256' ~ '^[0-9a-f]{64}$'
        AND jsonb_typeof(v_file->'sizeBytes') = 'number'
        AND v_file->>'sizeBytes' ~ '^[1-9][0-9]{0,8}$') IS DISTINCT FROM true THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
    v_total := v_total + (v_file->>'sizeBytes')::bigint;
    IF v_total > 104857600 THEN
      RAISE EXCEPTION 'invalid notes request'
      USING ERRCODE = 'BZ335', HINT = '{"type":"invalidArguments","slug":"notes_invalid_request"}';
    END IF;
  END LOOP;
  FOR v_digest IN SELECT DISTINCT value->>'sha256' COLLATE "C" FROM jsonb_array_elements(p_files) ORDER BY 1 LOOP
    PERFORM pg_catalog.pg_advisory_xact_lock(public.blob_gc_lock_key(v_digest));
    SELECT b.size_bytes INTO v_size FROM public.blobs b WHERE b.sha256 = v_digest FOR UPDATE;
    IF NOT FOUND OR EXISTS (
      SELECT 1 FROM jsonb_array_elements(p_files) f
       WHERE f->>'sha256' = v_digest AND (f->>'sizeBytes')::bigint IS DISTINCT FROM v_size
    ) OR (NOT p_copy AND public.blob_uploaded_by(p_user_id, v_digest) IS DISTINCT FROM true) THEN
      RAISE EXCEPTION 'notes blob unavailable'
        USING ERRCODE = 'BZ345', HINT = '{"type":"serverFail","slug":"notes_blob_unavailable"}';
    END IF;
    SELECT s.gc_state INTO v_gc FROM public.blob_gc_state s WHERE s.blob_sha256 = v_digest FOR UPDATE;
    IF FOUND AND (v_gc IN ('active','reclaim_eligible')) IS DISTINCT FROM true THEN
      RAISE EXCEPTION 'notes blob unavailable'
        USING ERRCODE = 'BZ345', HINT = '{"type":"serverFail","slug":"notes_blob_unavailable"}';
    END IF;
    IF public.blob_gc_reactivate(v_digest) IS DISTINCT FROM true THEN
      RAISE EXCEPTION 'notes blob unavailable'
        USING ERRCODE = 'BZ345', HINT = '{"type":"serverFail","slug":"notes_blob_unavailable"}';
    END IF;
  END LOOP;
END;
$$;

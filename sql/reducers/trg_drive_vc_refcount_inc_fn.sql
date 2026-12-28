-- Keep the existing worker-owned refcount trigger and its ACL. After the
-- chunk row lock, a new GXP global reference may require compliance even
-- when an earlier governance application covered a later date.
CREATE OR REPLACE FUNCTION public.trg_drive_vc_refcount_inc_fn() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_mode text;
  v_until timestamptz;
BEGIN
  IF TG_RELID <> 'public.drive_version_chunks'::regclass OR TG_OP <> 'INSERT' OR TG_WHEN <> 'AFTER' THEN
    RAISE EXCEPTION 'unexpected manifest trigger binding' USING ERRCODE='42501';
  END IF;
  UPDATE public.drive_chunks SET ref_count=ref_count+1
   WHERE scope_key=NEW.scope_key AND sha256=NEW.chunk_sha256;
  IF NEW.scope_key='g' AND NEW.stream='content' THEN
    SELECT s.worm_mode INTO v_mode
      FROM public.drive_file_versions v
      JOIN public.drive_spaces s ON s.id=v.space_id
     WHERE v.id=NEW.version_id AND s.classification='gxp';
    IF FOUND THEN
      SELECT p.deadline INTO v_until FROM public.drive_worm_policy(
        NEW.scope_key,NEW.chunk_sha256) p;
      IF v_until IS NULL THEN
        RAISE EXCEPTION 'missing global retention policy' USING ERRCODE='BZ145',
          HINT='{"type":"immutable","detail":"retention policy unavailable"}';
      END IF;
      UPDATE public.drive_chunks c
         SET retain_until=v_until,
             worm_applied_until=CASE WHEN v_mode='compliance' THEN NULL ELSE c.worm_applied_until END
       WHERE c.scope_key=NEW.scope_key AND c.sha256=NEW.chunk_sha256
         AND v_until>now();
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

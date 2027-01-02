-- Called by the two worker-owned membership writers after reserving the tree.
-- A global key belongs to this gate only through a content reference.
CREATE OR REPLACE FUNCTION public.drive_space_worm_pending(p_space_id bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.drive_spaces s
     WHERE s.id=p_space_id AND s.classification='gxp' AND (
       EXISTS (SELECT 1 FROM public.drive_chunks c
                WHERE c.scope_key='s'||s.id AND c.worm_pending)
       OR EXISTS (
         SELECT 1 FROM public.drive_file_versions v
         JOIN public.drive_version_chunks vc ON vc.version_id=v.id AND vc.stream='content'
         JOIN public.drive_chunks c ON c.scope_key=vc.scope_key AND c.sha256=vc.chunk_sha256
         WHERE v.space_id=s.id AND vc.scope_key='g' AND c.worm_pending
       )
     )
  )
$$;

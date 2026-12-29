-- Worker-only. The caller locks this chunk before taking a fresh snapshot.
-- An unowned global key, a preview and a Chat-only reference do not confer
-- Drive Object Lock authority. For mixed references never weaken Chat's mode.
CREATE OR REPLACE FUNCTION public.drive_worm_policy(p_scope_key text,p_sha256 text)
RETURNS TABLE(mode text,deadline timestamptz)
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
  WITH refs AS (
    SELECT v.id AS version_id,v.file_node_id,s.classification,s.worm_mode,
           CASE WHEN s.classification='gxp'
                THEN v.created_at+make_interval(days=>s.retention_days) END AS until_at
      FROM public.drive_version_chunks vc
      JOIN public.drive_file_versions v ON v.id=vc.version_id
      JOIN public.drive_spaces s ON s.id=v.space_id
     WHERE vc.scope_key=p_scope_key AND vc.chunk_sha256=p_sha256
       AND vc.stream='content' AND p_scope_key IN ('g','s'||s.id)
  ), required AS (
    SELECT max(until_at) AS until_at,
           bool_or(worm_mode='compliance') FILTER (WHERE classification='gxp') AS strict
      FROM refs
  )
  SELECT CASE WHEN r.strict OR EXISTS (
           -- A historical attachment can live in a regular, unbound space.
           -- Only its exact content revision and channel can strengthen the
           -- policy. The independent GXP Drive reference below grants authority.
           SELECT 1 FROM refs f
           JOIN public.chat_message_attachments a
             ON a.version_id=f.version_id AND a.file_node_id=f.file_node_id
           JOIN public.chat_messages m ON m.id=a.message_id AND m.channel_id=a.channel_id
           JOIN public.chat_channels ch ON ch.id=m.channel_id
           WHERE p_scope_key='g' AND ch.classification='gxp' AND ch.worm_mode='compliance'
         ) THEN 'compliance'
         WHEN p_scope_key='g' THEN 'governance'
         ELSE coalesce(s.worm_mode,'governance') END,
         greatest(c.retain_until,r.until_at,
                  CASE WHEN isfinite(c.worm_applied_until) THEN c.worm_applied_until END)
    FROM public.drive_chunks c
    CROSS JOIN required r
    LEFT JOIN public.drive_spaces s ON s.id=CASE
      WHEN p_scope_key ~ '^s[1-9][0-9]{0,18}$'
       AND pg_input_is_valid(substr(p_scope_key,2),'bigint')
      THEN substr(p_scope_key,2)::bigint END
   WHERE c.scope_key=p_scope_key AND c.sha256=p_sha256
     AND ((p_scope_key='g' AND r.until_at IS NOT NULL) OR s.id IS NOT NULL)
$$;

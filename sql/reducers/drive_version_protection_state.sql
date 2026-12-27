-- V1 has no separate Drive Legal Hold table. Without a bound or referencing
-- Chat channel only the tag and gxp WORM apply.
CREATE OR REPLACE FUNCTION public.drive_version_protection_state(
  p_space_id bigint, p_created_at timestamptz, p_delete_protected boolean,
  p_file_node_id bigint
) RETURNS TABLE(legal_hold_active boolean, worm_active boolean, effective boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH protections AS (
    SELECT (public.chat_hold_active(s.chat_channel_id) OR EXISTS (
             SELECT 1 FROM public.chat_message_attachments a
             JOIN public.chat_messages m ON m.id = a.message_id
              WHERE a.file_node_id = n.id AND public.chat_hold_active(m.channel_id)
           )) AS held,
           s.classification = 'gxp' AND
             p_created_at + make_interval(days => s.retention_days) > now() AS retained
      FROM public.drive_spaces s
      JOIN public.drive_nodes n ON n.space_id = s.id AND n.id = p_file_node_id
     WHERE s.id = p_space_id
       AND (public.rls_caller_is_privileged()
         OR public.drive_runtime_has_node_capability(
              NULLIF(current_setting('app.current_user_id', true), '')::bigint, n.id, 'read_metadata')
         OR public.drive_version_can_protect(
              NULLIF(current_setting('app.current_user_id', true), '')::bigint, s.id, n.id))
  )
  SELECT held, retained, p_delete_protected OR held OR retained FROM protections
$$;
SELECT public.apply_worker_ownership('public.drive_version_protection_state(bigint,timestamptz,boolean,bigint)'::regprocedure);

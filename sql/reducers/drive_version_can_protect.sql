-- Exclude derived Chat and Meet managers before evaluating ordinary space
-- authority. Owners and active managers can release tags after purge.
CREATE OR REPLACE FUNCTION public.drive_version_can_protect(
  p_user_id bigint, p_space_id bigint, p_file_node_id bigint
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1 FROM public.drive_nodes n
    JOIN public.drive_spaces s ON s.id = n.space_id
    JOIN public.users u ON u.id = p_user_id AND u.enabled
     WHERE n.id = p_file_node_id AND n.space_id = p_space_id AND n.kind = 'file'
       AND (public.rls_caller_is_privileged() OR
            p_user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint)
       AND NOT public.is_guest_account(p_user_id)
       AND s.chat_channel_id IS NULL AND s.meeting_id IS NULL
       AND public.drive_user_has_space_access(p_user_id, s.id)
       AND (s.owner_user_id = p_user_id OR public.drive_member_role(s.id, p_user_id) = 'manager')
  );
END;
$$;
REVOKE ALL ON FUNCTION public.drive_version_can_protect(bigint,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.drive_version_can_protect(bigint,bigint,bigint)
  TO setjoin_app, setjoin_worker, setjoin_owner;

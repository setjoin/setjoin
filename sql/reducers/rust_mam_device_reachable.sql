-- The adapter binds the live scope. A zero scope requires a global grant:
-- FORCE RLS on devices/users deliberately hides other owners from the app.
CREATE OR REPLACE FUNCTION public.rust_mam_device_reachable(p_device_id bigint, p_domain_scope bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT p_device_id IS NOT NULL AND CASE WHEN p_domain_scope = 0 THEN
        public.admin_org_wide_grant(NULLIF(current_setting('app.current_user_id', true), '')::bigint,
                                    ARRAY['mam.write'])
    ELSE EXISTS (
        SELECT 1 FROM public.devices dev JOIN public.users u ON u.id = dev.user_id
        WHERE dev.id = p_device_id AND u.domain_id = p_domain_scope
          AND public.admin_can_reach_perm(NULLIF(current_setting('app.current_user_id', true), '')::bigint,
                                          dev.user_id, ARRAY['mam.write'])
    ) END;
$$;

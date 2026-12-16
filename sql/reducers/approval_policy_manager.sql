-- V172 fences assignment mutations. Validate the actual wall clock as well
-- because a command can wait for a generation lock past a grant's expiry.
CREATE OR REPLACE FUNCTION public.approval_policy_manager(p_actor bigint)
RETURNS boolean LANGUAGE sql VOLATILE SECURITY INVOKER AS $$
  SELECT p_actor IS NOT NULL
     AND p_actor IS NOT DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint
     AND public.admin_org_wide_grant(p_actor, ARRAY['approvals.manage'])
     AND EXISTS (
       SELECT 1
       FROM public.admin_role_assignments a
       JOIN public.admin_role_groups g ON g.id = a.role_group_id
       JOIN public.users u ON u.id = a.user_id AND u.enabled
       WHERE a.user_id = p_actor
         AND 'approvals.manage' = ANY(g.permissions)
         AND a.scope_type IS NULL AND COALESCE(a.domain_override, g.domain_scope) IS NULL
         AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
         AND public.admin_assignment_active(a.eligible,
               CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END)
     );
$$;

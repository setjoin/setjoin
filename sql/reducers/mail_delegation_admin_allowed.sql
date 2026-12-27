CREATE OR REPLACE FUNCTION public.mail_delegation_admin_allowed(
  p_actor_user_id bigint, p_mailbox_id bigint
) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1 FROM public.mailboxes mb
    WHERE mb.id=p_mailbox_id AND EXISTS (
        SELECT 1
        FROM public.admin_role_assignments a
        JOIN public.admin_role_groups g
          ON g.id = a.role_group_id
        JOIN public.users u
          ON u.id = a.user_id
         AND u.enabled
        WHERE a.user_id = p_actor_user_id
          AND 'sharing.manage' = ANY(g.permissions)
          AND (
            a.expires_at IS NULL
            OR a.expires_at > clock_timestamp()
          )
          AND public.admin_assignment_active(
            a.eligible,
            CASE WHEN a.activated_until>clock_timestamp() THEN a.activated_until END
          )
          AND a.scope_type IS NULL
          AND (
            COALESCE(a.domain_override, g.domain_scope)
              IS NULL
            OR COALESCE(a.domain_override, g.domain_scope)
              = mb.domain_id
          )
      )
      AND NOT EXISTS (SELECT 1 FROM public.mailbox_lifecycle l
        WHERE l.mailbox_id=mb.id AND l.binding_state='retained')
  );
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_delegation_admin_allowed(bigint,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_delegation_admin_allowed(bigint,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_delegation_admin_allowed(bigint,bigint) TO setjoin_worker;

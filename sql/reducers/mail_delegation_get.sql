CREATE OR REPLACE FUNCTION public.mail_delegation_get(
  p_actor_user_id bigint, p_mailbox_id bigint
) RETURNS jsonb LANGUAGE sql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
SELECT jsonb_build_object('policy',mb.delegated_sent_policy,'delegates',
   COALESCE((SELECT jsonb_agg(jsonb_build_object('userId',md.user_id::text,
     'permission',md.permission) ORDER BY md.user_id,md.permission)
     FROM public.mailbox_delegates md WHERE md.mailbox_id=mb.id),'[]'::jsonb))
 FROM public.mailboxes mb WHERE mb.id=p_mailbox_id
   AND public.mail_delegation_admin_allowed(p_actor_user_id,p_mailbox_id)
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_delegation_get(bigint,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_delegation_get(bigint,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_delegation_get(bigint,bigint) TO setjoin_worker;

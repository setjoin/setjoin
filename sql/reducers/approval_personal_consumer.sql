-- Personal queue and worker sweep share one positive list. Identity,
-- mailbox purge and upgrade approvals belong to their own workflows.
CREATE OR REPLACE FUNCTION public.approval_personal_consumer(p_consumer text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SECURITY INVOKER AS $$
  SELECT p_consumer IN ('mail.external_send','mail.group_moderation','rbac.jit_activation',
                        'guest.invite','drive.export','drive.share','drive.access');
$$;

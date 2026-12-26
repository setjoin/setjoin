CREATE OR REPLACE FUNCTION public.mail_attachment_readable(
  p_sha text, p_user_id bigint, p_mailbox_id bigint
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1 FROM public.message_attachments ma
    JOIN public.messages m ON (m.id, m.received_at) = (ma.message_id, ma.received_at)
    JOIN public.mailboxes mb ON mb.id = m.mailbox_id
    JOIN public.users actor ON actor.id = p_user_id AND actor.enabled
    WHERE mb.id = p_mailbox_id AND ma.blob_sha256 = p_sha
      AND NOT m.is_deleted AND mb.enabled AND public.mailbox_lifecycle_access_allowed(mb.id)
      AND (mb.user_id = p_user_id OR EXISTS (
        SELECT 1 FROM public.mailbox_delegates md
        WHERE md.mailbox_id = mb.id AND md.user_id = p_user_id
          AND md.permission IN ('read','send_as','send_on_behalf','full_access')
      ))
  );
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_attachment_readable(text,bigint,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_attachment_readable(text,bigint,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_attachment_readable(text,bigint,bigint) TO setjoin_worker;

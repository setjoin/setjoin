-- Apply the same domain/default precedence as tag_retention, plus any
-- existing hold on the exact copy, including an earlier policy binding.
CREATE OR REPLACE FUNCTION public.mail_submission_held(
  p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT mb.litigation_hold OR COALESCE((
    SELECT p.action='hold' FROM public.retention_policies p
    WHERE p.domain_id=mb.domain_id OR (p.domain_id IS NULL AND p.is_default)
    ORDER BY (p.domain_id IS NOT NULL) DESC,p.id LIMIT 1
  ),false) OR EXISTS (
    SELECT 1 FROM public.messages m
    LEFT JOIN public.message_retention_tags t ON (t.message_id,t.received_at)=(m.id,m.received_at)
    LEFT JOIN public.retention_policies p ON p.id=t.policy_id
    WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id AND m.received_at=p_received_at
      AND (m.held OR p.action='hold')
  )
  FROM public.mailboxes mb WHERE mb.id=p_mailbox_id
$$;

ALTER FUNCTION public.mail_submission_held(bigint,bigint,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_submission_held(bigint,bigint,timestamptz) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_submission_held(bigint,bigint,timestamptz) TO setjoin_worker;

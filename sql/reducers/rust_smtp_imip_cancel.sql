-- One worker transaction for the transport assertion, live sender grant and
-- cancellation. A verified tenant domain is required for both forms.
CREATE OR REPLACE FUNCTION public.rust_smtp_imip_cancel(
  p_uid text, p_organizer text, p_sender text, p_sequence integer,
  p_signer_domain text, p_mailbox_id bigint, p_recurrence timestamptz
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF p_sequence IS NULL OR p_sequence NOT BETWEEN 0 AND 2147483646
     OR coalesce(p_signer_domain, '') = ''
     OR (p_recurrence IS NOT NULL AND p_mailbox_id IS NULL)
     OR NOT public.rust_smtp_imip_sender_authorized(
       p_uid, p_organizer, p_sender, p_recurrence IS NOT NULL, p_mailbox_id) THEN
    RETURN NULL;
  END IF;
  IF p_recurrence IS NULL THEN
    RETURN public.calendar_process_itip_cancel(p_uid, NULL, p_organizer, p_signer_domain, p_sequence);
  END IF;
  PERFORM 1 FROM public.mailboxes m JOIN public.domains d ON d.id = m.domain_id
   WHERE m.id = p_mailbox_id AND lower(d.name) = lower(p_signer_domain)
   ORDER BY m.id FOR SHARE OF m;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN public.rust_smtp_imip_cancel_occurrence(p_uid, p_mailbox_id, p_organizer, p_recurrence, p_sequence);
END;
$$;

ALTER FUNCTION public.rust_smtp_imip_cancel(text,text,text,integer,text,bigint,timestamptz) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.rust_smtp_imip_cancel(text,text,text,integer,text,bigint,timestamptz) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.rust_smtp_imip_cancel(text,text,text,integer,text,bigint,timestamptz) TO setjoin_worker;

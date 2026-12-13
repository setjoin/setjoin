-- Stable across retries and changes to acked_at. The ordered JSON array keeps
-- field boundaries unambiguous. No stanza or payload is copied to a receipt.
CREATE OR REPLACE FUNCTION public.federation_outbox_operation(p_row public.federation_outbox)
RETURNS uuid LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT substr(encode(sha256(convert_to(jsonb_build_array(
      'setjoin-federation-outbox', p_row.peer_domain, p_row.peer_seq,
      p_row.stanza_id, p_row.content_type, p_row.payload
  )::text, 'UTF8')), 'hex'), 1, 32)::uuid
$$;

ALTER FUNCTION public.federation_outbox_operation(public.federation_outbox) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.federation_outbox_operation(public.federation_outbox) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.federation_outbox_operation(public.federation_outbox) TO setjoin_worker;

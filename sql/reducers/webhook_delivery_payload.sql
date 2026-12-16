-- The opaque digest binds the key to the type and normalized envelope.
-- Only mail-work recreates the top-level timestamp on an outbox retry.
CREATE OR REPLACE FUNCTION public.webhook_delivery_payload(p_row public.webhook_deliveries)
RETURNS uuid LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT substr(encode(sha256(convert_to(jsonb_build_array(
      'setjoin-webhook-payload', p_row.subscription_id, p_row.event_id, p_row.event_type,
      CASE WHEN p_row.request_body->>'source' = 'urn:setjoin:mailwork'
           THEN p_row.request_body - 'time' ELSE p_row.request_body END
  )::text, 'UTF8')), 'hex'), 1, 32)::uuid
$$;

ALTER FUNCTION public.webhook_delivery_payload(public.webhook_deliveries) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_payload(public.webhook_deliveries) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_payload(public.webhook_deliveries) TO setjoin_worker;

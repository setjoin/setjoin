-- Identify the subscription's exact event without storing its ID or payload
-- in the receipt. A retry under another attempt or lease keeps the same key.
CREATE OR REPLACE FUNCTION public.webhook_delivery_operation(p_row public.webhook_deliveries)
RETURNS uuid LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT substr(encode(sha256(convert_to(jsonb_build_array(
      'setjoin-webhook-dispatch', p_row.subscription_id, p_row.event_id,
      p_row.event_type, p_row.request_body
  )::text, 'UTF8')), 'hex'), 1, 32)::uuid
$$;

ALTER FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) TO setjoin_worker;

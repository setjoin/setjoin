-- Dispatch identity survives body regeneration, retries and log pruning.
CREATE OR REPLACE FUNCTION public.webhook_delivery_operation(p_row public.webhook_deliveries)
RETURNS uuid LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
  SELECT substr(encode(sha256(convert_to(jsonb_build_array(
      'setjoin-webhook-dispatch', p_row.subscription_id, p_row.event_id
  )::text, 'UTF8')), 'hex'), 1, 32)::uuid
$$;

ALTER FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_operation(public.webhook_deliveries) TO setjoin_worker;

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

-- All three producers (publication, durable enqueue and legacy reservation)
-- insert here. Suppress accepted retries even after deleting the delivery log.
-- Never permit a claim's identity or signed bytes to change in place.
CREATE OR REPLACE FUNCTION public.webhook_delivery_guard()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE v_digest uuid;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    -- JSONB equality ignores numeric scale. The digest and signed body
    -- preserve it, so compare the stored JSON text on contested updates.
    IF (NEW.subscription_id, NEW.event_id, NEW.event_type, NEW.request_body::text)
       IS NOT DISTINCT FROM (OLD.subscription_id, OLD.event_id, OLD.event_type, OLD.request_body::text) THEN
      RETURN NEW;
    END IF;
  ELSE
    SELECT payload_digest INTO v_digest FROM public.rust_operation_receipts
     WHERE operation_id=public.webhook_delivery_operation(NEW)
       AND family='webhook' AND command='dispatch';
    IF FOUND THEN
      IF v_digest IS NOT NULL AND v_digest = public.webhook_delivery_payload(NEW) THEN
        RETURN NULL;
      END IF;
    ELSIF NOT EXISTS (SELECT FROM public.webhook_deliveries d
                       WHERE d.subscription_id=NEW.subscription_id AND d.event_id=NEW.event_id
                         AND public.webhook_delivery_payload(d) <> public.webhook_delivery_payload(NEW)) THEN
      RETURN NEW;
    END IF;
  END IF;
  RAISE EXCEPTION 'webhook event key already has a different payload'
    USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
END $$;

ALTER FUNCTION public.webhook_delivery_guard() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_guard() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_guard() TO setjoin_worker;
CREATE OR REPLACE TRIGGER webhook_delivery_guard
BEFORE INSERT OR UPDATE OF subscription_id,event_id,event_type,request_body ON public.webhook_deliveries
FOR EACH ROW EXECUTE FUNCTION public.webhook_delivery_guard();

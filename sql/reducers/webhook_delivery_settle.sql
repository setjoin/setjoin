-- The worker already made its HTTP attempt outside this transaction. Settle
-- only the exact body claimed under a live lease. An attempt with a retryable
-- failure can return to the durable queue without a positive receipt.
CREATE OR REPLACE FUNCTION public.webhook_delivery_settle(
  p_delivery_id bigint,
  p_worker_id uuid,
  p_succeeded boolean,
  p_retryable boolean,
  p_response_code integer,
  p_response_body text,
  p_latency_ms integer,
  p_error text,
  p_operation uuid,
  p_legacy boolean
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_attempt integer;
  v_retry_enabled boolean;
  v_max_retries integer;
  v_event_id text;
  v_status text;
  v_payload uuid;
  v_written integer;
BEGIN
  SELECT d.attempt,s.retry_enabled,s.max_retries,d.event_id,public.webhook_delivery_payload(d)
    INTO v_attempt,v_retry_enabled,v_max_retries,v_event_id,v_payload
    FROM webhook_deliveries d
    JOIN webhook_subscriptions s ON s.id=d.subscription_id
   WHERE d.id=p_delivery_id AND d.lease_owner=p_worker_id
     AND d.status IN ('pending','failed') AND d.attempt>0
     AND public.webhook_delivery_operation(d)=p_operation
   FOR UPDATE OF d;
  IF NOT FOUND THEN RETURN false; END IF;

  -- The existing dispatcher treats an unfollowed redirect as terminal. Only
  -- an actual 2xx response is evidence that the endpoint accepted the POST.
  IF p_succeeded AND (p_response_code IS NULL OR p_response_code NOT BETWEEN 200 AND 399) THEN
    RETURN false;
  END IF;
  v_status := CASE
    WHEN p_succeeded THEN 'success'
    WHEN p_retryable AND (p_legacy OR (v_retry_enabled AND v_attempt<v_max_retries)) THEN 'failed'
    ELSE 'exhausted'
  END;

  UPDATE webhook_deliveries
     SET status=v_status, lease_owner=NULL, lease_expires_at=NULL,
         response_code=p_response_code, response_body=left(p_response_body,1024),
         latency_ms=p_latency_ms,
         error_message=CASE WHEN p_legacy THEN p_error
                            WHEN NOT p_succeeded THEN left(COALESCE(p_error,'delivery failed'),2048) END,
         completed_at=statement_timestamp(),
         next_attempt_at=CASE WHEN NOT p_legacy AND v_status='failed' THEN
           statement_timestamp()
             + interval '1 second' * LEAST(1024,power(2,GREATEST(v_attempt-1,0)))
               * (0.75 + ((hashtextextended(v_event_id,0) & 9223372036854775807) % 51)::numeric/100)
           ELSE next_attempt_at END
   WHERE id=p_delivery_id AND lease_owner=p_worker_id
     AND lease_expires_at>clock_timestamp();
  IF NOT FOUND THEN RETURN false; END IF;

  IF p_succeeded AND p_response_code BETWEEN 200 AND 299 THEN
    INSERT INTO public.rust_operation_receipts(operation_id, family, command)
    VALUES (p_operation, 'webhook', 'dispatch'),
           (v_payload, 'webhook', 'dispatch_payload');
    GET DIAGNOSTICS v_written = ROW_COUNT;
    IF v_written <> 2 THEN
      RAISE EXCEPTION 'Missing webhook dispatch receipt'
        USING ERRCODE='BZ301', HINT='{"type":"invalidArguments"}';
    END IF;
  END IF;
  RETURN true;
END $$;

ALTER FUNCTION public.webhook_delivery_settle(bigint,uuid,boolean,boolean,integer,text,integer,text,uuid,boolean) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_settle(bigint,uuid,boolean,boolean,integer,text,integer,text,uuid,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_settle(bigint,uuid,boolean,boolean,integer,text,integer,text,uuid,boolean) TO setjoin_worker;

-- Preserve the installed eight-argument worker API. New workers also bind
-- the stable subscription/event operation observed at claim time. Both
-- paths settle the immutable envelope and companion marker under the lease.
CREATE OR REPLACE FUNCTION public.webhook_delivery_complete(
  p_delivery_id bigint,
  p_worker_id uuid,
  p_succeeded boolean,
  p_retryable boolean,
  p_response_code integer DEFAULT NULL,
  p_response_body text DEFAULT NULL,
  p_latency_ms integer DEFAULT NULL,
  p_error text DEFAULT NULL
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
BEGIN
  RETURN public.webhook_delivery_settle(
    p_delivery_id,p_worker_id,p_succeeded,p_retryable,p_response_code,
    p_response_body,p_latency_ms,p_error,
    (SELECT public.webhook_delivery_operation(d) FROM webhook_deliveries d
      WHERE d.id=p_delivery_id AND d.lease_owner=p_worker_id),
    false);
END $$;

ALTER FUNCTION public.webhook_delivery_complete(bigint,uuid,boolean,boolean,integer,text,integer,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.webhook_delivery_complete(bigint,uuid,boolean,boolean,integer,text,integer,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.webhook_delivery_complete(bigint,uuid,boolean,boolean,integer,text,integer,text) FROM setjoin_app;
GRANT EXECUTE ON FUNCTION public.webhook_delivery_complete(bigint,uuid,boolean,boolean,integer,text,integer,text) TO setjoin_worker;

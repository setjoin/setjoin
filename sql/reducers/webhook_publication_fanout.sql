CREATE OR REPLACE FUNCTION webhook_publication_fanout(
  p_publication_id bigint,
  p_worker_id uuid
) RETURNS integer LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
DECLARE v_count integer;
BEGIN
  WITH fact AS (
    SELECT * FROM webhook_publications
     WHERE id=p_publication_id AND state='leased' AND lease_owner=p_worker_id
       AND lease_expires_at>=statement_timestamp()
     FOR UPDATE
  ), deliveries AS (
    INSERT INTO webhook_deliveries AS d(
      subscription_id,event_id,event_type,request_body,attempt,status)
    SELECT s.id,f.event_id,f.event_type,
      jsonb_build_object(
        'specversion','1.0','id',f.event_id,'source',f.source,
        'type',f.event_type,'time',f.created_at,'data',f.payload
      ),0,'pending'
      FROM fact f
      JOIN webhook_subscriptions s
        ON s.is_active
       AND s.event_types @> jsonb_build_array(f.event_type)
       AND (s.scope='organization'
            OR (s.scope='self' AND s.user_id=f.subject_user_id))
     ORDER BY s.id
    -- A concurrent insert can be invisible to the initial guard. Recheck
    -- the winning row under the unique key lock before counting admissions.
    ON CONFLICT (subscription_id,event_id) DO UPDATE
      SET request_body = CASE WHEN public.webhook_delivery_payload(d) = public.webhook_delivery_payload(EXCLUDED)
                              THEN d.request_body ELSE EXCLUDED.request_body END,
          event_type = CASE WHEN public.webhook_delivery_payload(d) = public.webhook_delivery_payload(EXCLUDED)
                            THEN d.event_type ELSE EXCLUDED.event_type END
    RETURNING (d.xmax = 0) AS inserted
  ) SELECT (count(*) FILTER (WHERE inserted))::integer INTO v_count FROM deliveries;

  IF NOT EXISTS (SELECT 1 FROM webhook_publications
                  WHERE id=p_publication_id AND state='leased'
                    AND lease_owner=p_worker_id) THEN
    RAISE EXCEPTION 'webhook publication lease lost' USING ERRCODE='BZ301';
  END IF;
  RETURN v_count;
END $$;

ALTER FUNCTION webhook_publication_fanout(bigint,uuid) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION webhook_publication_fanout(bigint,uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION webhook_publication_fanout(bigint,uuid) FROM setjoin_app;
GRANT EXECUTE ON FUNCTION webhook_publication_fanout(bigint,uuid) TO setjoin_worker;

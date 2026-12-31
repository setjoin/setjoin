-- audit: EXEMPT system DMARC aggregates and outbound queue, no mailbox mutation.
CREATE OR REPLACE FUNCTION public.dmarc_report_settle(
  p_domain text, p_report_uri text, p_versions text[],
  p_message_id text, p_sender text, p_recipients text[], p_raw text
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_deleted bigint;
  v_queue_id bigint;
BEGIN
  IF public.rls_caller_is_privileged() IS NOT TRUE THEN
    RAISE EXCEPTION 'insufficient privilege for worker-only reducer' USING ERRCODE = '42501';
  END IF;

  -- The worker selects one mailbox from the original RUA list and checks its size limit.
  IF NULLIF(pg_catalog.btrim(p_domain), '') IS NULL
     OR NULLIF(pg_catalog.btrim(p_report_uri), '') IS NULL
     OR NULLIF(pg_catalog.btrim(p_message_id), '') IS NULL
     OR NULLIF(pg_catalog.btrim(p_sender), '') IS NULL
     OR pg_catalog.array_ndims(p_recipients) IS DISTINCT FROM 1
     OR pg_catalog.cardinality(p_recipients) <> 1
     OR NULLIF(pg_catalog.btrim(p_recipients[1]), '') IS NULL
     OR NULLIF(p_raw, '') IS NULL THEN
    RAISE EXCEPTION 'Invalid DMARC report envelope' USING ERRCODE = '22023';
  END IF;

  IF pg_catalog.array_ndims(p_versions) IS DISTINCT FROM 1
     OR pg_catalog.cardinality(p_versions) <> (
       SELECT pg_catalog.count(DISTINCT s.version COLLATE pg_catalog."C")
         FROM pg_catalog.unnest(p_versions) AS s(version)
        WHERE s.version COLLATE pg_catalog."C" ~ '^-?[0-9]+:[0-9]+:\([0-9]+,[0-9]+\)$'
     ) THEN
    RAISE EXCEPTION 'Invalid DMARC report snapshot' USING ERRCODE = '22023';
  END IF;

  DELETE FROM public.dmarc_reports AS r
   WHERE r.domain COLLATE pg_catalog."C" = p_domain
     AND r.report_uri COLLATE pg_catalog."C" = p_report_uri
     AND (r.id::text || ':' || r.xmin::text || ':' || r.ctid::text) COLLATE pg_catalog."C" = ANY(p_versions);
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  IF v_deleted = 0 OR v_deleted <> pg_catalog.cardinality(p_versions) THEN
    RAISE EXCEPTION 'DMARC report snapshot changed' USING ERRCODE = '40001';
  END IF;

  INSERT INTO public.outbound_queue AS q (message_id, from_addr, rcpt_addrs, raw_ref, status)
  VALUES (p_message_id, p_sender, p_recipients, p_raw, 'pending')
  RETURNING q.id INTO v_queue_id;
  IF v_queue_id IS NULL THEN
    RAISE EXCEPTION 'Missing DMARC queue entry' USING ERRCODE = 'P0002';
  END IF;
  RETURN v_queue_id;
END $$;

REVOKE ALL ON FUNCTION public.dmarc_report_settle(text,text,text[],text,text,text[],text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.dmarc_report_settle(text,text,text[],text,text,text[],text) TO setjoin_worker;

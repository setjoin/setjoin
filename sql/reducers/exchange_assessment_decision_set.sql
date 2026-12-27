CREATE OR REPLACE FUNCTION public.exchange_assessment_decision_set(
  p_actor_id bigint, p_run_id bigint, p_expected_generation bigint,
  p_capability_id text, p_outcome_mapping text, p_decision text,
  p_reason text, p_waiver_expires_at timestamptz DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_now timestamptz := pg_catalog.statement_timestamp();
  v_run public.exchange_assessment_runs%ROWTYPE;
  v_row public.exchange_assessment_decisions%ROWTYPE;
  v_mappings CONSTANT text[] := ARRAY['none','alternative','transformed','native'];
BEGIN
  SELECT r.* INTO v_run FROM public.exchange_assessment_runs r
  JOIN public.exchange_assessment_projects p ON p.id=r.project_id
  WHERE r.id=p_run_id AND public.exchange_assessment_domain_authorized(p_actor_id,p.domain_id,'exchange.assessment.decide')
  FOR UPDATE OF r;
  IF NOT FOUND THEN RAISE EXCEPTION 'Exchange assessment run not found' USING ERRCODE='BZ317', HINT='{"type":"notFound"}'; END IF;
  IF v_run.generation IS DISTINCT FROM p_expected_generation THEN
    RAISE EXCEPTION 'Exchange assessment generation is stale' USING ERRCODE='BZ318', HINT='{"type":"stateMismatch"}';
  END IF;

  -- Unknown capabilities, mappings and ceilings cannot satisfy the comparison.
  IF v_run.state NOT IN ('partial','blocked','ready')
     OR p_decision IS NULL OR p_decision NOT IN ('pending','accepted','rejected','waived')
     OR (p_decision IN ('accepted','rejected','waived') AND
         (p_reason IS NULL OR pg_catalog.octet_length(pg_catalog.btrim(p_reason)) NOT BETWEEN 1 AND 2048))
     OR ((p_decision='waived')<>(p_waiver_expires_at IS NOT NULL))
     OR (p_decision='waived' AND (NOT pg_catalog.isfinite(p_waiver_expires_at)
                                  OR p_waiver_expires_at <= v_now))
     OR NOT EXISTS (
       SELECT 1 FROM public.exchange_registry_snapshots s
       CROSS JOIN LATERAL pg_catalog.jsonb_array_elements(s.projection->'capabilities') c
       WHERE s.registry_version=v_run.registry_version AND s.source_digest=v_run.registry_digest
         AND c->>'id'=p_capability_id
         AND pg_catalog.array_position(v_mappings,p_outcome_mapping)
             <= pg_catalog.array_position(v_mappings,c->>'mappingMaximum')
         AND c->>'claimMaximum' IN ('excluded','unsupported','unassessed','experimental','provisional','supported')
     ) THEN
    RAISE EXCEPTION 'Invalid Exchange assessment decision' USING ERRCODE='BZ316', HINT='{"type":"invalidArguments"}';
  END IF;
  INSERT INTO public.exchange_assessment_decisions(run_id,capability_id,outcome_mapping,decision,reason,waiver_expires_at,actor_id,decided_at)
  VALUES(v_run.id,p_capability_id,p_outcome_mapping,p_decision,pg_catalog.btrim(p_reason),p_waiver_expires_at,p_actor_id,v_now)
  ON CONFLICT(run_id,capability_id) DO UPDATE SET outcome_mapping=excluded.outcome_mapping,decision=excluded.decision,
    reason=excluded.reason,waiver_expires_at=excluded.waiver_expires_at,actor_id=excluded.actor_id,decided_at=v_now
  RETURNING * INTO v_row;
  UPDATE public.exchange_assessment_runs SET generation=generation+1,updated_at=v_now
    WHERE id=v_run.id AND project_id=v_run.project_id;
  UPDATE public.exchange_assessment_claim_snapshots SET invalidated_at=v_now,invalidation_reason='decision_changed'
    WHERE run_id=v_run.id AND invalidated_at IS NULL;
  PERFORM public.audit_write(p_actor_id,'exchange.assessment.decision.set','exchange_assessment_run',v_run.id,NULL,pg_catalog.to_jsonb(v_row),NULL,p_reason,'core');
  PERFORM public.app_notify('exchange_assessment',pg_catalog.jsonb_build_object('event','decision.set','runId',v_run.id,'capabilityId',p_capability_id)::text);
  RETURN pg_catalog.to_jsonb(v_row) || CASE WHEN v_row.decision='waived' THEN
    pg_catalog.jsonb_build_object('waiverExpiresAt',pg_catalog.to_char(v_row.waiver_expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
    ELSE '{}'::jsonb END;
END;
$$;

REVOKE ALL ON FUNCTION public.exchange_assessment_decision_set(bigint,bigint,bigint,text,text,text,text,timestamptz) FROM PUBLIC;
DO $ownership$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.exchange_assessment_decision_set(bigint,bigint,bigint,text,text,text,text,timestamptz) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$ownership$;
GRANT EXECUTE ON FUNCTION public.exchange_assessment_decision_set(bigint,bigint,bigint,text,text,text,text,timestamptz) TO setjoin_app, setjoin_worker;

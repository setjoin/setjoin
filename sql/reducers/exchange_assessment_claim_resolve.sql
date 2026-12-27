CREATE OR REPLACE FUNCTION public.exchange_assessment_claim_resolve(
  p_actor_id bigint, p_run_id bigint, p_expected_generation bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_now timestamptz := pg_catalog.statement_timestamp();
  v_run public.exchange_assessment_runs%ROWTYPE;
  v_row public.exchange_assessment_claim_snapshots%ROWTYPE;
  v_registry jsonb;
  v_projection jsonb;
  v_digest text;
  v_support_stale boolean;
  v_mappings CONSTANT text[] := ARRAY['none','alternative','transformed','native'];
BEGIN
  SELECT r.* INTO v_run FROM public.exchange_assessment_runs r
  JOIN public.exchange_assessment_projects p ON p.id=r.project_id
  WHERE r.id=p_run_id AND public.exchange_assessment_domain_authorized(p_actor_id,p.domain_id,'exchange.assessment.audit')
  FOR UPDATE OF r;
  IF NOT FOUND THEN RAISE EXCEPTION 'Exchange assessment run not found' USING ERRCODE='BZ317', HINT='{"type":"notFound"}'; END IF;
  IF v_run.generation IS DISTINCT FROM p_expected_generation THEN
    RAISE EXCEPTION 'Exchange assessment generation is stale' USING ERRCODE='BZ318', HINT='{"type":"stateMismatch"}';
  END IF;
  SELECT s.projection,(s.source_digest<>v_run.registry_digest) INTO v_registry,v_support_stale
  FROM public.exchange_registry_snapshots s WHERE s.registry_version=v_run.registry_version;
  v_support_stale:=COALESCE(v_support_stale,true) OR v_registry IS NULL OR NOT EXISTS(
    SELECT 1 FROM pg_catalog.jsonb_array_elements(v_registry->'supportCells') cell
    WHERE cell->>'id'=v_run.support_cell_id AND cell->>'digest'=v_run.support_cell_digest);
  IF v_support_stale THEN
    UPDATE public.exchange_assessment_evidence SET invalidated_at=v_now,
      invalidation_reason=COALESCE(invalidation_reason,'registry_or_support_cell_drift')
      WHERE run_id=v_run.id AND invalidated_at IS NULL;
    UPDATE public.exchange_assessment_claim_snapshots SET invalidated_at=v_now,
      invalidation_reason=COALESCE(invalidation_reason,'registry_or_support_cell_drift')
      WHERE run_id=v_run.id AND invalidated_at IS NULL;
  END IF;

  SELECT pg_catalog.jsonb_build_object(
    'schemaVersion','setjoin.exchange.claim-snapshot/v1','phase','V1A',
    'replacementReady',false,'runId',v_run.id,'runGeneration',v_run.generation,
    'registryDigest',v_run.registry_digest,'supportCellDigest',v_run.support_cell_digest,
    'supportCellStale',v_support_stale,
    'rows',COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
      'capabilityId',c->>'id','mapping',CASE WHEN policy.mapping_allowed THEN d.outcome_mapping ELSE 'none' END,
      'decision',COALESCE(d.decision,'pending'),
      'assessmentState',CASE WHEN probe.total=0 THEN 'unassessed'
        WHEN probe.failures>0 THEN 'failed'
        WHEN probe.terminals=probe.total THEN 'complete' ELSE 'partial' END,
      'evidenceTier',COALESCE(e.tier,'unassessed'),
      'claimState',CASE
        WHEN v_support_stale THEN 'stale'
        WHEN d.id IS NULL THEN 'unassessed'
        WHEN policy.mapping_allowed IS NOT TRUE THEN 'stale'
        WHEN d.decision<>'waived' AND d.waiver_expires_at IS NOT NULL THEN 'stale'
        WHEN d.decision='waived' AND (d.waiver_expires_at IS NULL OR NOT pg_catalog.isfinite(d.waiver_expires_at)
                                     OR d.waiver_expires_at <= v_now) THEN 'stale'
        WHEN d.decision NOT IN ('accepted','waived') THEN 'unassessed'
        WHEN e.id IS NULL THEN CASE WHEN stale.has_stale THEN 'stale' ELSE 'unassessed' END
        WHEN c->>'claimMaximum' IN ('excluded','unsupported','unassessed') THEN c->>'claimMaximum'
        WHEN c->>'claimMaximum' IS NULL OR c->>'claimMaximum' NOT IN ('experimental','provisional','supported') THEN 'unassessed'
        WHEN d.decision='waived' OR e.tier='T0' OR c->>'claimMaximum'='experimental' THEN 'experimental'
        WHEN e.tier='T1' OR c->>'claimMaximum'='provisional' THEN 'provisional'
        WHEN e.tier='T2' THEN 'supported' ELSE 'unassessed' END
    ) || CASE WHEN d.decision='waived' THEN
      pg_catalog.jsonb_build_object('waiverExpiresAt',pg_catalog.to_char(d.waiver_expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
      ELSE '{}'::jsonb END ORDER BY c->>'id'),'[]'::jsonb))
  INTO v_projection
  FROM pg_catalog.jsonb_array_elements(v_registry->'capabilities') c
  LEFT JOIN public.exchange_assessment_decisions d ON d.run_id=v_run.id AND d.capability_id=c->>'id'
  CROSS JOIN LATERAL (SELECT pg_catalog.array_position(v_mappings,d.outcome_mapping)
      <= pg_catalog.array_position(v_mappings,c->>'mappingMaximum') AS mapping_allowed) policy
  LEFT JOIN LATERAL (SELECT pg_catalog.count(*)::integer total,
      pg_catalog.count(*) FILTER (WHERE pr.terminal_state IN ('collected','not_applicable'))::integer terminals,
      pg_catalog.count(*) FILTER (WHERE pr.terminal_state='collection_failed')::integer failures
    FROM public.exchange_assessment_probe_results pr WHERE pr.run_id=v_run.id AND pr.capability_id=c->>'id') probe ON true
  LEFT JOIN LATERAL (SELECT ev.* FROM public.exchange_assessment_evidence ev
    WHERE ev.run_id=v_run.id AND ev.capability_id=c->>'id'
      AND ev.support_cell_digest=v_run.support_cell_digest AND ev.invalidated_at IS NULL
      AND ev.expires_at>v_now
    ORDER BY ev.tier DESC,ev.captured_at DESC,ev.id DESC LIMIT 1) e ON true
  LEFT JOIN LATERAL (SELECT EXISTS(SELECT 1 FROM public.exchange_assessment_evidence ev
    WHERE ev.run_id=v_run.id AND ev.capability_id=c->>'id') has_stale) stale ON true;

  v_digest:=pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(v_projection::text,'UTF8')),'hex');
  -- A waiver can expire without a generation bump. Retire the prior publishable digest.
  UPDATE public.exchange_assessment_claim_snapshots
    SET invalidated_at=v_now,invalidation_reason='claim_changed'
    WHERE run_id=v_run.id AND run_generation=v_run.generation
      AND projection_digest<>v_digest AND invalidated_at IS NULL;
  INSERT INTO public.exchange_assessment_claim_snapshots(run_id,run_generation,registry_digest,support_cell_digest,projection,projection_digest,resolved_by,resolved_at)
  VALUES(v_run.id,v_run.generation,v_run.registry_digest,v_run.support_cell_digest,v_projection,v_digest,p_actor_id,v_now)
  ON CONFLICT(run_id,run_generation,projection_digest) DO UPDATE SET projection=excluded.projection RETURNING * INTO v_row;
  PERFORM public.audit_write(p_actor_id,'exchange.assessment.claim.resolve','exchange_assessment_run',v_run.id,NULL,pg_catalog.jsonb_build_object('projectionDigest',v_digest),NULL,NULL,'core');
  RETURN pg_catalog.to_jsonb(v_row);
END;
$$;

REVOKE ALL ON FUNCTION public.exchange_assessment_claim_resolve(bigint,bigint,bigint) FROM PUBLIC;
DO $ownership$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.exchange_assessment_claim_resolve(bigint,bigint,bigint) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$ownership$;
GRANT EXECUTE ON FUNCTION public.exchange_assessment_claim_resolve(bigint,bigint,bigint) TO setjoin_app, setjoin_worker;

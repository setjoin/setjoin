CREATE OR REPLACE FUNCTION public.exchange_assessment_publish(
  p_actor_id bigint, p_run_id bigint, p_projection_digest text, p_receipt_artifact_id bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE
  v_now timestamptz := pg_catalog.statement_timestamp();
  v_run public.exchange_assessment_runs%ROWTYPE;
  v_snapshot public.exchange_assessment_claim_snapshots%ROWTYPE;
  v_row public.exchange_assessment_publications%ROWTYPE;
BEGIN
  SELECT r.* INTO v_run FROM public.exchange_assessment_runs r JOIN public.exchange_assessment_projects p ON p.id=r.project_id
  WHERE r.id=p_run_id AND public.exchange_assessment_domain_authorized(p_actor_id,p.domain_id,'exchange.assessment.publish') FOR UPDATE OF r;
  IF NOT FOUND THEN RAISE EXCEPTION 'Exchange assessment run not found' USING ERRCODE='BZ317'; END IF;

  IF EXISTS (
    SELECT 1 FROM public.exchange_assessment_decisions d
    WHERE d.run_id=p_run_id AND (
      (d.decision='waived' AND (d.waiver_expires_at IS NULL OR NOT pg_catalog.isfinite(d.waiver_expires_at)
                                OR d.waiver_expires_at <= v_now))
      OR (d.decision<>'waived' AND d.waiver_expires_at IS NOT NULL)
    )
  ) THEN
    RAISE EXCEPTION 'Exchange assessment publication evidence is incomplete' USING ERRCODE='BZ320',HINT='{"type":"evidenceIncomplete"}';
  END IF;

  SELECT * INTO v_snapshot FROM public.exchange_assessment_claim_snapshots WHERE run_id=p_run_id AND projection_digest=p_projection_digest AND invalidated_at IS NULL;
  IF NOT FOUND OR v_snapshot.run_generation<>v_run.generation OR v_run.state<>'ready'
     OR v_snapshot.projection->>'supportCellStale'='true'
     OR EXISTS(SELECT 1 FROM jsonb_array_elements(v_snapshot.projection->'rows') r WHERE r->>'claimState' IN ('unassessed','stale')) THEN
    RAISE EXCEPTION 'Exchange assessment publication evidence is incomplete' USING ERRCODE='BZ320',HINT='{"type":"evidenceIncomplete"}';
  END IF;
  IF EXISTS(SELECT 1 FROM public.exchange_assessment_decisions d WHERE d.run_id=p_run_id AND d.actor_id=p_actor_id AND d.decision='waived') THEN
    RAISE EXCEPTION 'Waiver decider cannot publish the dependent claim' USING ERRCODE='BZ320',HINT='{"type":"separation_of_duties"}';
  END IF;
  IF NOT EXISTS(SELECT 1 FROM public.exchange_assessment_artifacts a WHERE a.id=p_receipt_artifact_id AND a.run_id=p_run_id AND a.kind='receipt') THEN
    RAISE EXCEPTION 'Publication receipt artifact not found' USING ERRCODE='BZ317';
  END IF;
  INSERT INTO public.exchange_assessment_publications(run_id,projection_digest,receipt_artifact_id,published_by,published_at)
  VALUES(p_run_id,p_projection_digest,p_receipt_artifact_id,p_actor_id,v_now)
  ON CONFLICT(run_id,projection_digest) DO UPDATE SET revoked_at=NULL RETURNING * INTO v_row;
  PERFORM public.audit_write(p_actor_id,'exchange.assessment.publish','exchange_assessment_run',p_run_id,NULL,to_jsonb(v_row),NULL,NULL,'core');
  PERFORM public.app_notify('exchange_assessment',jsonb_build_object('event','publication.created','runId',p_run_id)::text);
  RETURN to_jsonb(v_row);
END;
$$;

REVOKE ALL ON FUNCTION public.exchange_assessment_publish(bigint,bigint,text,bigint) FROM PUBLIC;
DO $ownership$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.exchange_assessment_publish(bigint,bigint,text,bigint) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$ownership$;
GRANT EXECUTE ON FUNCTION public.exchange_assessment_publish(bigint,bigint,text,bigint) TO setjoin_app, setjoin_worker;

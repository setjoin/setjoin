CREATE OR REPLACE FUNCTION public.exchange_assessment_publish_signed(
  p_actor_id bigint, p_run_id bigint, p_projection_digest text,
  p_receipt_sha256 text, p_object_key text, p_crypto_profile text, p_key_id text,
  p_ciphertext_size bigint, p_nonce bytea, p_wrapped_dek bytea, p_aad_sha256 text,
  p_receipt jsonb, p_signature_algorithm text, p_signing_key_id text, p_signature bytea
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_now timestamptz := pg_catalog.statement_timestamp();
  v_run public.exchange_assessment_runs%ROWTYPE;
  v_claims jsonb;
  v_snapshot public.exchange_assessment_claim_snapshots%ROWTYPE;
  v_artifact public.exchange_assessment_artifacts%ROWTYPE;
  v_publication public.exchange_assessment_publications%ROWTYPE;
BEGIN
  SELECT r.* INTO v_run FROM public.exchange_assessment_runs r
  JOIN public.exchange_assessment_projects p ON p.id=r.project_id
  WHERE r.id=p_run_id AND public.exchange_assessment_domain_authorized(p_actor_id,p.domain_id,'exchange.assessment.publish')
  FOR UPDATE OF r;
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

  v_claims := p_receipt->'claims';
  IF (
    p_projection_digest ~ '^[0-9a-f]{64}$'
    AND octet_length(p_receipt::text)<=262144
    AND p_signing_key_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9_:.-]{0,63}$'
    AND v_claims->>'receiptId' ~ '^[0-9a-f]{64}$'
    AND v_claims->>'installationId'<>''
    AND v_claims->>'issuedAt' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
    AND EXISTS (
      SELECT 1 FROM public.exchange_assessment_projects p
      WHERE p.id=v_run.project_id
        AND v_claims=jsonb_build_object(
          'kind','publication','subjectSha256',p_projection_digest,
          'disposition','published_evidence_snapshot','keyId',p_signing_key_id,
          'projectId',p.id,'tenantId',p.domain_id,'receiptId',v_claims->>'receiptId',
          'installationId',v_claims->>'installationId','issuedAt',v_claims->>'issuedAt'
        ) || CASE
          WHEN p_signature_algorithm='ed25519' AND octet_length(p_signature)=64
            THEN '{"schemaVersion":"setjoin.exchange.receipt/v1"}'::jsonb
          WHEN p_signature_algorithm='ml-dsa-65' AND octet_length(p_signature)=3309
            THEN '{"schemaVersion":"setjoin.exchange.receipt/v2","signing_algorithm":"ml-dsa-65"}'::jsonb
        END
    )
    AND p_receipt=jsonb_build_object('claims',v_claims,'algorithm',p_signature_algorithm,
      'signature',translate(encode(p_signature,'base64'),E'+/\n=','-_'))
  ) IS NOT TRUE THEN
    RAISE EXCEPTION 'Invalid signed Exchange publication receipt' USING ERRCODE='BZ316';
  END IF;

  SELECT * INTO v_publication FROM public.exchange_assessment_publications
  WHERE run_id=p_run_id AND projection_digest=p_projection_digest AND revoked_at IS NULL;
  IF FOUND THEN RETURN to_jsonb(v_publication)||'{"replayed":true}'::jsonb; END IF;

  SELECT * INTO v_snapshot FROM public.exchange_assessment_claim_snapshots
  WHERE run_id=p_run_id AND projection_digest=p_projection_digest AND invalidated_at IS NULL;
  IF NOT FOUND OR v_snapshot.run_generation<>v_run.generation OR v_run.state<>'ready'
     OR v_snapshot.projection->>'supportCellStale'='true'
     OR EXISTS(SELECT 1 FROM jsonb_array_elements(v_snapshot.projection->'rows') row
       WHERE row->>'claimState' IN ('unassessed','stale')) THEN
    RAISE EXCEPTION 'Exchange assessment publication evidence is incomplete' USING ERRCODE='BZ320',HINT='{"type":"evidenceIncomplete"}';
  END IF;
  IF EXISTS(SELECT 1 FROM public.exchange_assessment_decisions d
    WHERE d.run_id=p_run_id AND d.actor_id=p_actor_id AND d.decision='waived') THEN
    RAISE EXCEPTION 'Waiver decider cannot publish the dependent claim' USING ERRCODE='BZ320',HINT='{"type":"separation_of_duties"}';
  END IF;
  IF p_receipt_sha256 !~ '^[0-9a-f]{64}$'
     OR p_aad_sha256 !~ '^[0-9a-f]{64}$' OR octet_length(p_object_key) NOT BETWEEN 1 AND 1024
     OR p_crypto_profile NOT IN ('standard','smx','hybrid') OR octet_length(p_key_id) NOT BETWEEN 1 AND 128
     OR p_ciphertext_size NOT BETWEEN 1 AND 1073741952 OR octet_length(p_nonce) NOT BETWEEN 12 AND 32
     OR octet_length(p_wrapped_dek) NOT BETWEEN 32 AND 4096 THEN
    RAISE EXCEPTION 'Invalid signed Exchange publication receipt' USING ERRCODE='BZ316';
  END IF;

  INSERT INTO public.exchange_assessment_artifacts(run_id,kind,object_key,sha256,crypto_profile,key_id,
    disposition,ciphertext_size,nonce,wrapped_dek,aad_sha256,created_at)
  VALUES(p_run_id,'receipt',p_object_key,p_receipt_sha256,p_crypto_profile,p_key_id,'active',
    p_ciphertext_size,p_nonce,p_wrapped_dek,p_aad_sha256,v_now) RETURNING * INTO v_artifact;
  INSERT INTO public.exchange_assessment_receipts(run_id,kind,subject_digest,receipt,
    signature_algorithm,signing_key_id,signature,created_by,created_at)
  VALUES(p_run_id,'publication',p_projection_digest,p_receipt,p_signature_algorithm,
    p_signing_key_id,p_signature,p_actor_id,v_now);
  INSERT INTO public.exchange_assessment_publications(run_id,projection_digest,receipt_artifact_id,published_by,published_at)
  VALUES(p_run_id,p_projection_digest,v_artifact.id,p_actor_id,v_now) RETURNING * INTO v_publication;
  PERFORM public.audit_write(p_actor_id,'exchange.assessment.publish','exchange_assessment_run',p_run_id,NULL,
    jsonb_build_object('projectionDigest',p_projection_digest,'receiptArtifactId',v_artifact.id),NULL,NULL,'core');
  PERFORM public.app_notify('exchange_assessment',jsonb_build_object('event','publication.created','runId',p_run_id)::text);
  RETURN to_jsonb(v_publication)||jsonb_build_object('receiptArtifactId',v_artifact.id);
END;
$$;

REVOKE ALL ON FUNCTION public.exchange_assessment_publish_signed(bigint,bigint,text,text,text,text,text,bigint,bytea,bytea,text,jsonb,text,text,bytea) FROM PUBLIC;
DO $ownership$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.exchange_assessment_publish_signed(bigint,bigint,text,text,text,text,text,bigint,bytea,bytea,text,jsonb,text,text,bytea) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$ownership$;
GRANT EXECUTE ON FUNCTION public.exchange_assessment_publish_signed(bigint,bigint,text,text,text,text,text,bigint,bytea,bytea,text,jsonb,text,text,bytea) TO setjoin_app, setjoin_worker;

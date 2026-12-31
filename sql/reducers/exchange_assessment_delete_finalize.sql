CREATE OR REPLACE FUNCTION public.exchange_assessment_delete_finalize(
  p_request_id bigint, p_subject_digest text, p_receipt jsonb,
  p_signature_algorithm text, p_signing_key_id text, p_signature bytea
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_request exchange_assessment_deletion_requests%ROWTYPE;
  v_claims jsonb;
  v_receipt exchange_assessment_receipts%ROWTYPE;
  v_artifact exchange_assessment_artifacts%ROWTYPE;
BEGIN
  SELECT * INTO v_request FROM exchange_assessment_deletion_requests
  WHERE id=p_request_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange assessment deletion request not found' USING ERRCODE='BZ317';
  END IF;
  v_claims := p_receipt->'claims';
  IF (
    p_subject_digest ~ '^[0-9a-f]{64}$'
    AND octet_length(p_receipt::text)<=262144
    AND p_signing_key_id COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9_:.-]{0,63}$'
    AND v_claims->>'receiptId' ~ '^[0-9a-f]{64}$'
    AND v_claims->>'installationId'<>''
    AND v_claims->>'issuedAt' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
    AND EXISTS (
      SELECT 1 FROM public.exchange_assessment_projects p
      WHERE p.id=v_request.project_id
        AND v_claims=jsonb_build_object(
          'kind','deletion','subjectSha256',p_subject_digest,
          'disposition','backup_expiry_pending','keyId',p_signing_key_id,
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
    RAISE EXCEPTION 'Invalid Exchange assessment deletion receipt' USING ERRCODE='BZ316';
  END IF;
  SELECT * INTO v_receipt FROM exchange_assessment_receipts
  WHERE kind='deletion' AND subject_digest=p_subject_digest;
  IF FOUND THEN
    IF v_request.state='backup_pending' THEN
      RETURN to_jsonb(v_request)||jsonb_build_object('replayed',true,'receiptId',v_receipt.id);
    END IF;
    RAISE EXCEPTION 'Conflicting Exchange assessment deletion receipt' USING ERRCODE='BZ319';
  END IF;
  IF v_request.state<>'requested' THEN
    RAISE EXCEPTION 'Exchange assessment deletion request is not executable' USING ERRCODE='BZ319';
  END IF;

  INSERT INTO exchange_assessment_receipts(run_id,kind,subject_digest,receipt,
    signature_algorithm,signing_key_id,signature,created_by)
  VALUES(v_request.run_id,'deletion',p_subject_digest,p_receipt,
    p_signature_algorithm,p_signing_key_id,p_signature,v_request.requested_by)
  RETURNING * INTO v_receipt;

  FOR v_artifact IN
    SELECT a.* FROM exchange_assessment_artifacts a
    JOIN exchange_assessment_runs r ON r.id=a.run_id
    WHERE (v_request.scope='artifact' AND a.id=v_request.artifact_id)
       OR (v_request.scope='run' AND a.run_id=v_request.run_id)
       OR (v_request.scope='project' AND r.project_id=v_request.project_id)
    FOR UPDATE OF a
  LOOP
    UPDATE exchange_assessment_artifacts SET disposition='backup_expiry_pending',
      deleted_at=COALESCE(deleted_at,statement_timestamp())
    WHERE id=v_artifact.id AND run_id=v_artifact.run_id;
    INSERT INTO exchange_assessment_tombstones(artifact_digest,run_id,disposition,
      requested_by,receipt_id)
    VALUES(v_artifact.sha256,v_artifact.run_id,'backup_expiry_pending',
      v_request.requested_by,(p_receipt#>>'{claims,receiptId}')||'-'||v_artifact.id::text)
    ON CONFLICT(run_id,artifact_digest) DO NOTHING;
  END LOOP;

  UPDATE exchange_assessment_deletion_requests SET state='backup_pending',
    updated_at=statement_timestamp() WHERE id=v_request.id AND project_id=v_request.project_id;
  PERFORM audit_write(v_request.requested_by,'exchange.assessment.delete.active_store',
    'exchange_assessment_project',v_request.project_id,NULL,
    jsonb_build_object('requestId',v_request.id,'receiptId',v_receipt.id,
      'disposition','backup_expiry_pending'),NULL,v_request.reason,'core');
  PERFORM app_notify('exchange_assessment',jsonb_build_object('event','deletion.backup_pending',
    'projectId',v_request.project_id,'requestId',v_request.id)::text);
  RETURN to_jsonb(v_request)||jsonb_build_object('state','backup_pending',
    'receiptId',v_receipt.id,'disposition','backup_expiry_pending');
END;
$$;

REVOKE ALL ON FUNCTION public.exchange_assessment_delete_finalize(bigint,text,jsonb,text,text,bytea) FROM PUBLIC;
DO $ownership$
DECLARE
  v_had_create boolean := pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
  IF NOT v_had_create THEN
    GRANT CREATE ON SCHEMA public TO setjoin_worker;
  END IF;
  ALTER FUNCTION public.exchange_assessment_delete_finalize(bigint,text,jsonb,text,text,bytea) OWNER TO setjoin_worker;
  IF NOT v_had_create THEN
    REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
  END IF;
END;
$ownership$;
GRANT EXECUTE ON FUNCTION public.exchange_assessment_delete_finalize(bigint,text,jsonb,text,text,bytea) TO setjoin_app, setjoin_worker, setjoin_owner;

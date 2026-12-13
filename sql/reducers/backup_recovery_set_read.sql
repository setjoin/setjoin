CREATE OR REPLACE FUNCTION public.backup_recovery_set_read(
    p_actor BIGINT,
    p_recovery_set_id UUID DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_set public.backup_recovery_sets%ROWTYPE;
    v_proof public.backup_restore_proofs%ROWTYPE;
    v_now timestamptz;
BEGIN
    PERFORM public.backup_require_authority(p_actor);
    SELECT s.* INTO v_set FROM public.backup_recovery_sets s
      JOIN public.installation_identity i USING (installation_id, timeline_id)
     WHERE i.singleton AND (p_recovery_set_id IS NULL OR s.recovery_set_id=p_recovery_set_id)
     ORDER BY s.created_at DESC,s.recovery_set_id DESC LIMIT 1;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT * INTO v_proof FROM public.backup_restore_proofs
     WHERE recovery_set_id=v_set.recovery_set_id
     ORDER BY proved_at DESC,proof_id DESC LIMIT 1;
    v_now := clock_timestamp();
    RETURN jsonb_build_object(
        'recoverySetId',v_set.recovery_set_id::text,
        'installationId',v_set.installation_id::text,
        'timelineId',v_set.timeline_id::text,
        'sourceReleaseId',v_set.source_release_id,
        'schemaVersion',v_set.schema_version,
        'manifestDigest',encode(v_set.manifest_digest,'hex'),
        'status',v_set.status,'checks',v_set.checks,
        'createdAt',v_set.created_at,'expiresAt',v_set.expires_at,
        'fresh',(v_set.status='verified' AND v_set.created_at <= v_now
                 AND v_set.created_at > v_now - interval '24 hours' AND v_set.expires_at > v_now),
        'restoreProof',CASE WHEN v_proof.proof_id IS NULL THEN NULL ELSE jsonb_build_object(
            'proofId',v_proof.proof_id::text,'targetId',v_proof.target_id,
            'checks',v_proof.checks,'provedAt',v_proof.proved_at,
            'staleWarning',(v_proof.proved_at<v_now-interval '90 days')
        ) END
    );
END;
$$;

DO $acl$
DECLARE
    v_create boolean := FALSE;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        v_create := has_schema_privilege('setjoin_worker','public','CREATE');
        IF NOT v_create THEN
            GRANT CREATE ON SCHEMA public TO setjoin_worker;
        END IF;
        ALTER FUNCTION public.backup_recovery_set_read(bigint,uuid) OWNER TO setjoin_worker;
        IF NOT v_create THEN
            REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
        END IF;
    END IF;
    REVOKE ALL ON FUNCTION public.backup_recovery_set_read(bigint,uuid) FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        GRANT EXECUTE ON FUNCTION public.backup_recovery_set_read(bigint,uuid) TO setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.backup_recovery_set_read(bigint,uuid) TO setjoin_worker;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        GRANT EXECUTE ON FUNCTION public.backup_recovery_set_read(bigint,uuid) TO setjoin_owner;
    END IF;
END;
$acl$;

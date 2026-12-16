CREATE OR REPLACE FUNCTION public.backup_restore_proof_record(
    p_actor BIGINT,
    p_proof_id UUID,
    p_recovery_set_id UUID,
    p_target_id TEXT,
    p_checks JSONB,
    p_proved_at TIMESTAMPTZ
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_set public.backup_recovery_sets%ROWTYPE;
BEGIN
    PERFORM public.backup_require_authority(p_actor);
    IF p_proof_id IS NULL OR p_recovery_set_id IS NULL OR p_target_id IS NULL
       OR p_target_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
       OR p_checks IS NULL OR jsonb_typeof(p_checks)<>'object'
       OR octet_length(p_checks::text)>65536
       OR NOT (p_checks @> '{"isolated":true,"schema":true,"login":true,"mail":true,"blob":true,"protectedConfig":true,"productionEndpointsAbsent":true}'::jsonb)
       OR p_proved_at IS NULL OR p_proved_at > clock_timestamp() THEN
        RAISE EXCEPTION 'invalid isolated restore proof'
            USING ERRCODE='BZ251',HINT='{"type":"upgrade_argument_invalid","field":"restoreProof"}';
    END IF;
    SELECT s.* INTO v_set FROM public.backup_recovery_sets s
      JOIN public.installation_identity i USING (installation_id, timeline_id)
     WHERE i.singleton AND s.recovery_set_id=p_recovery_set_id AND s.status='verified'
     FOR SHARE OF s;
    IF NOT FOUND OR lower(p_target_id)=v_set.installation_id::text OR p_proved_at<v_set.created_at THEN
        RAISE EXCEPTION 'restore proof target is not a new isolated target'
            USING ERRCODE='BZ243',HINT='{"type":"upgrade_readiness_stale","reason":"restore_not_isolated"}';
    END IF;
    INSERT INTO public.backup_restore_proofs(
        proof_id,recovery_set_id,target_id,checks,proved_at,recorded_by_user_id
    ) VALUES(p_proof_id,p_recovery_set_id,p_target_id,p_checks,p_proved_at,p_actor)
    ON CONFLICT DO NOTHING;
    IF FOUND THEN
        PERFORM public.audit_write(
            p_actor,'backup_restore_proof_recorded','backup_recovery_set',NULL,NULL,
            jsonb_build_object('recoverySetId',p_recovery_set_id,'proofId',p_proof_id,
                'targetId',p_target_id,'provedAt',p_proved_at),NULL,NULL,'core');
        PERFORM public.app_notify('backup_restore_proof_changed',json_build_object(
            'recovery_set_id',p_recovery_set_id,'proof_id',p_proof_id)::text);
    ELSIF NOT EXISTS (
        SELECT FROM public.backup_restore_proofs
         WHERE proof_id=p_proof_id AND recovery_set_id=p_recovery_set_id
           AND target_id=p_target_id AND checks=p_checks AND proved_at=p_proved_at
    ) THEN
        RAISE EXCEPTION 'conflicting restore proof'
            USING ERRCODE='BZ245',HINT='{"type":"upgrade_manifest_trust","reason":"proof_equivocation"}';
    END IF;
    RETURN jsonb_build_object('proofId',p_proof_id,'recoverySetId',p_recovery_set_id,
        'targetId',p_target_id,'provedAt',p_proved_at);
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
        ALTER FUNCTION public.backup_restore_proof_record(bigint,uuid,uuid,text,jsonb,timestamptz) OWNER TO setjoin_worker;
        IF NOT v_create THEN
            REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
        END IF;
    END IF;
    REVOKE ALL ON FUNCTION public.backup_restore_proof_record(bigint,uuid,uuid,text,jsonb,timestamptz) FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        GRANT EXECUTE ON FUNCTION public.backup_restore_proof_record(bigint,uuid,uuid,text,jsonb,timestamptz) TO setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.backup_restore_proof_record(bigint,uuid,uuid,text,jsonb,timestamptz) TO setjoin_worker;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        GRANT EXECUTE ON FUNCTION public.backup_restore_proof_record(bigint,uuid,uuid,text,jsonb,timestamptz) TO setjoin_owner;
    END IF;
END;
$acl$;

CREATE OR REPLACE FUNCTION public.backup_recovery_set_record(
    p_actor BIGINT,
    p_recovery_set_id UUID,
    p_timeline_id UUID,
    p_source_release_id TEXT,
    p_schema_version INTEGER,
    p_manifest_digest TEXT,
    p_checks JSONB,
    p_created_at TIMESTAMPTZ,
    p_expires_at TIMESTAMPTZ
) RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_control public.installation_identity%ROWTYPE;
    v_digest BYTEA;
    v_set public.backup_recovery_sets%ROWTYPE;
    v_replayed boolean;
    v_now timestamptz;
BEGIN
    PERFORM public.backup_require_authority(p_actor);
    IF p_recovery_set_id IS NULL OR p_timeline_id IS NULL
       OR p_source_release_id IS NULL
       OR p_source_release_id !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
       OR p_schema_version IS NULL OR p_schema_version<=0
       OR p_manifest_digest IS NULL OR p_manifest_digest !~ '^[0-9a-f]{64}$'
       OR p_checks IS NULL OR jsonb_typeof(p_checks)<>'object'
       OR octet_length(p_checks::text)>65536
       OR NOT (p_checks @> '{"database":true,"databaseRestoreList":true,"blobs":true,"configuration":true,"protectedKey":true,"featureToggles":true,"hmac":true}'::jsonb)
       OR p_created_at IS NULL OR p_expires_at IS NULL THEN
        RAISE EXCEPTION 'invalid application recovery-set evidence'
            USING ERRCODE='BZ251',HINT='{"type":"upgrade_argument_invalid","field":"recoverySet"}';
    END IF;
    v_digest := decode(p_manifest_digest,'hex');
    SELECT * INTO STRICT v_control FROM public.installation_identity WHERE singleton;
    IF p_timeline_id <> v_control.timeline_id THEN
        RAISE EXCEPTION 'recovery set timeline differs from current installation timeline'
            USING ERRCODE='BZ245',HINT='{"type":"upgrade_manifest_trust","reason":"timeline_mismatch"}';
    END IF;
    v_now := clock_timestamp();
    IF p_created_at > v_now OR p_created_at <= v_now - interval '24 hours'
       OR p_expires_at <= v_now OR p_expires_at > p_created_at + interval '24 hours' THEN
        RAISE EXCEPTION 'invalid application recovery-set lifetime'
            USING ERRCODE='BZ251',HINT='{"type":"upgrade_argument_invalid","field":"recoverySet"}';
    END IF;
    INSERT INTO public.backup_recovery_sets(
        recovery_set_id,installation_id,timeline_id,source_release_id,
        schema_version,manifest_digest,status,checks,created_at,expires_at,recorded_by_user_id
    ) VALUES (
        p_recovery_set_id,v_control.installation_id,p_timeline_id,p_source_release_id,
        p_schema_version,v_digest,'verified',p_checks,p_created_at,p_expires_at,p_actor
    ) ON CONFLICT DO NOTHING RETURNING * INTO v_set;
    v_replayed := NOT FOUND;
    IF v_replayed THEN
        -- The insert also serializes concurrent first submissions. Never
        -- refresh a timestamp or revive a previously invalidated registration.
        SELECT * INTO v_set FROM public.backup_recovery_sets
         WHERE recovery_set_id=p_recovery_set_id FOR SHARE;
        IF NOT FOUND OR v_set.status <> 'verified'
           OR (v_set.installation_id,v_set.timeline_id,v_set.source_release_id,
               v_set.schema_version,v_set.manifest_digest,v_set.checks,v_set.created_at,v_set.expires_at)
              IS DISTINCT FROM
              (v_control.installation_id,p_timeline_id,p_source_release_id,
               p_schema_version,v_digest,p_checks,p_created_at,p_expires_at) THEN
            RAISE EXCEPTION 'conflicting or invalidated recovery set'
                USING ERRCODE='BZ245',HINT='{"type":"upgrade_manifest_trust","reason":"recovery_set_equivocation"}';
        END IF;
    ELSE
        PERFORM public.audit_write(
            p_actor,'backup_recovery_set_verified','backup_recovery_set',NULL,NULL,
            jsonb_build_object('recoverySetId',p_recovery_set_id,'manifestDigest',p_manifest_digest,
                'timelineId',p_timeline_id,'expiresAt',p_expires_at),NULL,NULL,'core');
        PERFORM public.app_notify('backup_recovery_set_changed',json_build_object(
            'recovery_set_id',p_recovery_set_id,'status','verified')::text);
    END IF;
    IF v_set.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'recovery set expired during registration'
            USING ERRCODE='BZ243',HINT='{"type":"upgrade_readiness_stale","reason":"expired"}';
    END IF;
    RETURN jsonb_build_object(
        'recoverySetId',v_set.recovery_set_id,'manifestDigest',encode(v_set.manifest_digest,'hex'),
        'status',v_set.status,'expiresAt',v_set.expires_at,'replayed',v_replayed);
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
        ALTER FUNCTION public.backup_recovery_set_record(bigint,uuid,uuid,text,integer,text,jsonb,timestamptz,timestamptz) OWNER TO setjoin_worker;
        IF NOT v_create THEN
            REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
        END IF;
    END IF;
    REVOKE ALL ON FUNCTION public.backup_recovery_set_record(bigint,uuid,uuid,text,integer,text,jsonb,timestamptz,timestamptz) FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        GRANT EXECUTE ON FUNCTION public.backup_recovery_set_record(bigint,uuid,uuid,text,integer,text,jsonb,timestamptz,timestamptz) TO setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.backup_recovery_set_record(bigint,uuid,uuid,text,integer,text,jsonb,timestamptz,timestamptz) TO setjoin_worker;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        GRANT EXECUTE ON FUNCTION public.backup_recovery_set_record(bigint,uuid,uuid,text,integer,text,jsonb,timestamptz,timestamptz) TO setjoin_owner;
    END IF;
END;
$acl$;

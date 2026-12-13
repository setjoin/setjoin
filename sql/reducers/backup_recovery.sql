-- Durable installation identity and operator evidence. Only aggregate counts
-- and opaque sample IDs leave the application recovery context.
CREATE OR REPLACE FUNCTION public.installation_identity_read()
RETURNS TABLE (installation_id uuid, timeline_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT i.installation_id, i.timeline_id FROM public.installation_identity i WHERE i.singleton
$$;

CREATE OR REPLACE FUNCTION public.backup_require_authority(p_actor bigint)
RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM public.users u
        CROSS JOIN LATERAL public.admin_effective_authority(u.id, true) a
        WHERE u.id = p_actor AND u.enabled AND 'system.upgrade' = ANY(a.perms)
          AND a.scope IS NULL AND a.is_unconfined
    ) THEN
        RAISE EXCEPTION 'global system.upgrade authority is required'
            USING ERRCODE='BZ250', HINT='{"type":"upgrade_authorization_invalid"}';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.backup_recovery_context_read(
    p_actor BIGINT
) RETURNS JSONB
LANGUAGE plpgsql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_control public.installation_identity%ROWTYPE;
    v_schema INTEGER;
    v_users BIGINT;
    v_mailboxes BIGINT;
    v_blobs BIGINT;
    v_blob_bytes BIGINT;
    v_representative_ids JSONB;
BEGIN
    PERFORM public.backup_require_authority(p_actor);
    SELECT * INTO STRICT v_control FROM public.installation_identity WHERE singleton;
    SELECT COALESCE(max(version),0) INTO v_schema FROM schema_migrations;
    SELECT count(*) INTO v_users FROM users;
    SELECT count(*) INTO v_mailboxes FROM mailboxes;
    SELECT count(*),COALESCE(sum(size_bytes),0) INTO v_blobs,v_blob_bytes
      FROM public.blob_live_catalog();
    SELECT COALESCE(jsonb_agg(candidate ORDER BY candidate),'[]'::jsonb)
      INTO v_representative_ids
      FROM (
        (SELECT 'user:'||id::text AS candidate FROM users ORDER BY id LIMIT 4)
        UNION ALL
        (SELECT 'mailbox:'||id::text FROM mailboxes ORDER BY id LIMIT 4)
        UNION ALL
        (SELECT 'blob:'||sha256 FROM public.blob_live_catalog() ORDER BY sha256 LIMIT 4)
      ) sample;
    RETURN jsonb_build_object(
        'installationId',v_control.installation_id::text,
        'timelineId',v_control.timeline_id::text,
        'schemaVersion',v_schema,
        'counts',jsonb_build_object(
            'users',v_users,'mailboxes',v_mailboxes,
            'blobs',v_blobs,'blobBytes',v_blob_bytes
        ),
        'representativeIds',v_representative_ids
    );
END;
$$;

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
       OR NOT (p_checks @> '{"isolated":true,"schema":true,"login":true,"mail":true,"blob":true,"productionEndpointsAbsent":true}'::jsonb)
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

-- Return the newest matching registration, even if invalidated or expired.
-- The locked verifier must independently check the signed source and bytes.
CREATE OR REPLACE FUNCTION public.backup_upgrade_input()
RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_identity public.installation_identity%ROWTYPE;
    v_set public.backup_recovery_sets%ROWTYPE;
    v_schema integer;
    v_now timestamptz;
BEGIN
    IF current_user <> 'setjoin_owner' THEN
        RAISE insufficient_privilege USING MESSAGE='migration owner required';
    END IF;
    SELECT * INTO STRICT v_identity FROM public.installation_identity WHERE singleton;
    SELECT max(version) INTO v_schema FROM public.schema_migrations;
    SELECT * INTO v_set FROM public.backup_recovery_sets
     WHERE installation_id=v_identity.installation_id AND timeline_id=v_identity.timeline_id
       AND schema_version=v_schema
     ORDER BY created_at DESC,recovery_set_id DESC LIMIT 1;
    v_now := clock_timestamp();
    RETURN jsonb_build_object(
        'installationId',v_identity.installation_id,'timelineId',v_identity.timeline_id,
        'schemaVersion',v_schema,'recoverySetId',v_set.recovery_set_id,
        'sourceReleaseId',v_set.source_release_id,'manifestDigest',encode(v_set.manifest_digest,'hex'),
        'status',v_set.status,'checks',v_set.checks,'createdAt',v_set.created_at,'expiresAt',v_set.expires_at,
        'fresh',coalesce(v_set.status='verified' AND v_set.created_at <= v_now
            AND v_set.created_at > v_now - interval '24 hours' AND v_now < v_set.expires_at,false));
END;
$$;

ALTER FUNCTION public.backup_upgrade_input() OWNER TO setjoin_owner;
REVOKE ALL ON FUNCTION public.backup_upgrade_input() FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT EXECUTE ON FUNCTION public.backup_upgrade_input() TO setjoin_owner;

DO $acl$
DECLARE
    v_fn regprocedure;
    v_create boolean := has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
    IF NOT v_create THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    FOREACH v_fn IN ARRAY ARRAY[
        'public.installation_identity_read()'::regprocedure,
        'public.backup_require_authority(bigint)'::regprocedure,
        'public.backup_recovery_context_read(bigint)'::regprocedure,
        'public.backup_recovery_set_record(bigint,uuid,uuid,text,integer,text,jsonb,timestamptz,timestamptz)'::regprocedure,
        'public.backup_recovery_set_read(bigint,uuid)'::regprocedure,
        'public.backup_restore_proof_record(bigint,uuid,uuid,text,jsonb,timestamptz)'::regprocedure
    ] LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO setjoin_worker',v_fn);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, setjoin_app',v_fn);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_worker, setjoin_owner',v_fn);
        IF v_fn <> 'public.backup_require_authority(bigint)'::regprocedure THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO setjoin_app',v_fn);
        END IF;
    END LOOP;
    IF NOT v_create THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$acl$;

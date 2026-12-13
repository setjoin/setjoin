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

DO $acl$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        ALTER FUNCTION public.backup_upgrade_input() OWNER TO setjoin_owner;
    END IF;
    REVOKE ALL ON FUNCTION public.backup_upgrade_input() FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        REVOKE ALL ON FUNCTION public.backup_upgrade_input() FROM setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        REVOKE ALL ON FUNCTION public.backup_upgrade_input() FROM setjoin_worker;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        GRANT EXECUTE ON FUNCTION public.backup_upgrade_input() TO setjoin_owner;
    END IF;
END;
$acl$;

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

DO $acl$
DECLARE
    v_create boolean := FALSE;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        v_create := has_schema_privilege('setjoin_worker','public','CREATE');
        IF NOT v_create THEN
            GRANT CREATE ON SCHEMA public TO setjoin_worker;
        END IF;
        ALTER FUNCTION public.backup_require_authority(bigint) OWNER TO setjoin_worker;
        IF NOT v_create THEN
            REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
        END IF;
    END IF;
    REVOKE ALL ON FUNCTION public.backup_require_authority(bigint) FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        REVOKE ALL ON FUNCTION public.backup_require_authority(bigint) FROM setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.backup_require_authority(bigint) TO setjoin_worker;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        GRANT EXECUTE ON FUNCTION public.backup_require_authority(bigint) TO setjoin_owner;
    END IF;
END;
$acl$;

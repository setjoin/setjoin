-- Durable installation identity and operator evidence. Only aggregate counts
-- and opaque sample IDs leave the application recovery context.
CREATE OR REPLACE FUNCTION public.installation_identity_read()
RETURNS TABLE (installation_id uuid, timeline_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT i.installation_id, i.timeline_id FROM public.installation_identity i WHERE i.singleton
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
        ALTER FUNCTION public.installation_identity_read() OWNER TO setjoin_worker;
        IF NOT v_create THEN
            REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
        END IF;
    END IF;
    REVOKE ALL ON FUNCTION public.installation_identity_read() FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        GRANT EXECUTE ON FUNCTION public.installation_identity_read() TO setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.installation_identity_read() TO setjoin_worker;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        GRANT EXECUTE ON FUNCTION public.installation_identity_read() TO setjoin_owner;
    END IF;
END;
$acl$;

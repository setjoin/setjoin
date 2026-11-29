-- #299: worker-owned retention prune for webauthn_login_replays. Login
-- challenges expire in 300s (Max-Age=300), so rows older than p_max_age_secs
-- (default 3600s, minimum 600s = 2x challenge lifetime) can no longer match a
-- live challenge cookie and are safely dropped with an audit entry.
CREATE OR REPLACE FUNCTION rust_identity_webauthn_replays_prune(
    p_max_age_secs integer DEFAULT 3600
) RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE
    v_deleted bigint;
BEGIN
    IF p_max_age_secs IS NULL OR p_max_age_secs < 600 THEN
        RAISE EXCEPTION 'rust_identity_webauthn_replays_prune: p_max_age_secs must be >= 600 (got %)',
            COALESCE(p_max_age_secs, -1)
            USING ERRCODE = 'BZ040',
            HINT = '{"type":"invalidArguments","param":"p_max_age_secs"}'::text;
    END IF;

    DELETE FROM public.webauthn_login_replays
     WHERE created_at < now() - make_interval(secs => p_max_age_secs);
    GET DIAGNOSTICS v_deleted = ROW_COUNT;

    IF v_deleted > 0 THEN
        PERFORM audit_write(
            NULL,
            'webauthn_login_replays_pruned',
            'system',
            NULL,
            NULL,
            jsonb_build_object('deleted', v_deleted, 'max_age_secs', p_max_age_secs),
            NULL,
            'worker retention prune',
            'core'
        );
    END IF;

    RETURN v_deleted;
END;
$$;
SELECT apply_worker_ownership('rust_identity_webauthn_replays_prune(integer)'::regprocedure);
DO $$ BEGIN
    REVOKE ALL ON FUNCTION public.rust_identity_webauthn_replays_prune(integer) FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        REVOKE ALL ON FUNCTION public.rust_identity_webauthn_replays_prune(integer) FROM setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.rust_identity_webauthn_replays_prune(integer) TO setjoin_worker;
    END IF;
END $$;

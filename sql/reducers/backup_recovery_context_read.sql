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

DO $acl$
DECLARE
    v_create boolean := FALSE;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        v_create := has_schema_privilege('setjoin_worker','public','CREATE');
        IF NOT v_create THEN
            GRANT CREATE ON SCHEMA public TO setjoin_worker;
        END IF;
        ALTER FUNCTION public.backup_recovery_context_read(bigint) OWNER TO setjoin_worker;
        IF NOT v_create THEN
            REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
        END IF;
    END IF;
    REVOKE ALL ON FUNCTION public.backup_recovery_context_read(bigint) FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        GRANT EXECUTE ON FUNCTION public.backup_recovery_context_read(bigint) TO setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.backup_recovery_context_read(bigint) TO setjoin_worker;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        GRANT EXECUTE ON FUNCTION public.backup_recovery_context_read(bigint) TO setjoin_owner;
    END IF;
END;
$acl$;

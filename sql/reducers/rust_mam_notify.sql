-- Preserve the compact wire payload and distinguish a rejected notification
-- from a failed policy/event statement without exposing database diagnostics.
CREATE OR REPLACE FUNCTION public.rust_mam_notify(p_device_id bigint, p_version bigint, p_action text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    -- Empty global/group maps have no DML to enforce the writer policy.
    IF NOT public.drive_has_admin_perm(NULLIF(current_setting('app.current_user_id', true), '')::bigint,
                                       'mam.write') THEN
        RAISE EXCEPTION 'MAM write required' USING ERRCODE = 'BZ002', HINT = '{"type":"forbidden"}';
    END IF;
    BEGIN
        PERFORM pg_catalog.pg_notify('device_policy',
            format('{"device_id":%s,"version":%s,"action":%s}', p_device_id, p_version, to_json(p_action)));
    EXCEPTION WHEN OTHERS THEN
        RAISE EXCEPTION 'MAM policy notification failed'
            USING ERRCODE = SQLSTATE, HINT = '{"type":"mam_notify_failed"}';
    END;
END;
$$;

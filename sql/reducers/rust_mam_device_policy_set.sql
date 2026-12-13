CREATE OR REPLACE FUNCTION public.rust_mam_device_policy_set(p_device_id bigint, p_domain_scope bigint, p_policies jsonb)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_key text;
    v_value text;
BEGIN
    FOR v_key, v_value IN SELECT key, value FROM jsonb_each_text(COALESCE(p_policies, '{}'::jsonb)) LOOP
        INSERT INTO public.device_policy(device_id, policy_key, policy_value, updated_at)
        SELECT p_device_id, v_key, v_value, now()
         WHERE public.rust_mam_device_reachable(p_device_id, p_domain_scope)
        ON CONFLICT (device_id, policy_key) DO UPDATE
            SET policy_value = EXCLUDED.policy_value, updated_at = now();
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Device not found' USING ERRCODE = 'BZ081', HINT = '{"type":"not_found"}';
        END IF;
    END LOOP;

    -- Always recheck reach, including for empty maps. Losing it after the
    -- final key must abort the map, not commit a false result.
    INSERT INTO public.device_events(device_id, event_type, severity, details, occurred_at)
    SELECT p_device_id, 'policy_applied', 'info',
           jsonb_build_object('source', 'admin', 'keys', p_policies), clock_timestamp()
     WHERE public.rust_mam_device_reachable(p_device_id, p_domain_scope);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Device not found' USING ERRCODE = 'BZ081', HINT = '{"type":"not_found"}';
    END IF;
    PERFORM public.rust_mam_notify(p_device_id, 0, 'policy_updated');
    RETURN true;
END;
$$;

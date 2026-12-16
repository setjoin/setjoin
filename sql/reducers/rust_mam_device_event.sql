-- Lock/unlock are evidence-only actions. Derive the complete event here.
CREATE OR REPLACE FUNCTION public.rust_mam_device_event(p_device_id bigint, p_domain_scope bigint, p_lock boolean)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_event text := CASE WHEN p_lock THEN 'device_locked' ELSE 'device_unlocked' END;
BEGIN
    INSERT INTO public.device_events(device_id, event_type, severity, details, occurred_at)
    SELECT p_device_id, v_event, CASE WHEN p_lock THEN 'warn' ELSE 'info' END,
           CASE WHEN p_lock THEN '{"locked_by":"admin"}'::jsonb ELSE '{"unlocked_by":"admin"}'::jsonb END,
           clock_timestamp()
     WHERE p_lock IS NOT NULL AND public.rust_mam_device_reachable(p_device_id, p_domain_scope);
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.rust_mam_notify(p_device_id, 0, v_event);
    RETURN true;
END;
$$;

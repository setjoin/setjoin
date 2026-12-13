CREATE OR REPLACE FUNCTION public.rust_mam_device_policy_delete(p_device_id bigint, p_key text, p_domain_scope bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    DELETE FROM public.device_policy
     WHERE device_id = p_device_id AND policy_key = p_key
       AND public.rust_mam_device_reachable(device_id, p_domain_scope);
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.rust_mam_notify(p_device_id, 0, 'policy_updated');
    RETURN true;
END;
$$;

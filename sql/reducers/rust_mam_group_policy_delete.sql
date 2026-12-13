CREATE OR REPLACE FUNCTION public.rust_mam_group_policy_delete(p_group_type text, p_group_id bigint, p_key text)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    DELETE FROM public.device_policy_groups
     WHERE group_type = p_group_type AND group_id = p_group_id AND policy_key = p_key;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.rust_mam_notify(0, 0, 'group_policy_updated');
    RETURN true;
END;
$$;

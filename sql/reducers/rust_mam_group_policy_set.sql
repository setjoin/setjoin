-- Group/global policy configuration is organization-wide under mam.write.
CREATE OR REPLACE FUNCTION public.rust_mam_group_policy_set(p_group_type text, p_group_id bigint, p_policies jsonb)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    INSERT INTO public.device_policy_groups(policy_key, policy_value, group_type, group_id, updated_at)
    SELECT key, value, p_group_type, p_group_id, now()
      FROM jsonb_each_text(COALESCE(p_policies, '{}'::jsonb))
    ON CONFLICT (policy_key, group_type, group_id) DO UPDATE
        SET policy_value = EXCLUDED.policy_value, updated_at = now();

    PERFORM public.rust_mam_notify(0, 0, 'group_policy_updated');
    RETURN true;
END;
$$;

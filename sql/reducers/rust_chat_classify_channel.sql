-- The worker receives the verified administrator's id. Serialize presets with
-- other channel changes and keep the granting rows locked through the audit.
CREATE OR REPLACE FUNCTION public.rust_chat_classify_channel(
    p_actor bigint, p_channel_id bigint, p_classification text, p_retention_days integer, p_worm_mode text
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_classification text;
    v_channel_id bigint;
BEGIN
    IF NOT public.rls_caller_is_privileged() OR p_actor IS NULL OR p_actor <= 0 THEN
        RAISE EXCEPTION 'chat compliance authority required'
            USING ERRCODE = '42501', HINT = '{"type":"forbidden"}';
    END IF;

    SELECT classification INTO v_classification
      FROM public.chat_channels WHERE id = p_channel_id FOR UPDATE;
    IF NOT FOUND OR v_classification IS DISTINCT FROM 'regular'
       OR p_classification IS DISTINCT FROM 'gxp'
       OR p_retention_days IS NULL OR p_retention_days <= 0
       OR p_worm_mode IS NULL OR p_worm_mode NOT IN ('governance', 'compliance') THEN
        RAISE EXCEPTION 'invalid chat classification transition'
            USING ERRCODE = 'BZ195', HINT = '{"type":"invalidArguments"}';
    END IF;

    UPDATE public.chat_channels
       SET retention_days = p_retention_days, worm_mode = p_worm_mode
     WHERE id = p_channel_id AND classification = 'regular'
       AND EXISTS (
           SELECT 1
             FROM public.admin_role_assignments ra
             JOIN public.admin_role_groups rg ON rg.id = ra.role_group_id
             JOIN public.users u ON u.id = ra.user_id AND u.enabled
            WHERE ra.user_id = p_actor AND 'chat.compliance_manage' = ANY(rg.permissions)
              AND (ra.expires_at IS NULL OR ra.expires_at > now())
              AND public.admin_assignment_active(ra.eligible, ra.activated_until)
              FOR SHARE OF ra, rg, u
       )
    RETURNING id INTO v_channel_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'chat compliance authority required'
            USING ERRCODE = '42501', HINT = '{"type":"forbidden"}';
    END IF;

    -- The existing transition enforces the feature switch and federation
    -- restriction, appends the channel audit and retains attachment chunks.
    PERFORM public.chat_channel_set_classification(p_actor, v_channel_id, p_classification);
    RETURN v_channel_id;
END;
$$;

REVOKE ALL ON FUNCTION public.rust_chat_classify_channel(bigint, bigint, text, integer, text) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        REVOKE EXECUTE ON FUNCTION public.rust_chat_classify_channel(bigint, bigint, text, integer, text) FROM setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.rust_chat_classify_channel(bigint, bigint, text, integer, text) TO setjoin_worker;
    END IF;
END;
$$;

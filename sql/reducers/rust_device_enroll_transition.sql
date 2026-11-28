-- Device enrollment transition adapter (#217 / #435).
-- Preserves the caller's authenticated user GUC (removing frozen Go's missing
-- GUC bug so app-role own-device transitions succeed under FORCE RLS), keeps
-- invoker rights, and enforces permission-aware reach computed in the mutating
-- statement: a device outside the caller's reach answers identically to a
-- missing one (BZ095 device_not_found), avoiding any existence oracle.
DROP FUNCTION IF EXISTS rust_device_enroll_transition(bigint, bigint, text, text);
CREATE OR REPLACE FUNCTION rust_device_enroll_transition(
    p_actor_user_id bigint,
    p_device_id bigint,
    p_to_state text,
    p_reason text,
    p_in_scope boolean
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
BEGIN
    IF p_in_scope IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'Device % not found', p_device_id
            USING ERRCODE = 'BZ095',
                  HINT = jsonb_build_object('type','device_not_found',
                                            'device_id', p_device_id)::TEXT;
    END IF;
    RETURN public.device_enroll_transition(p_actor_user_id, p_device_id, p_to_state, p_reason);
END;
$$;

-- Admin-write wrapper (#217 / #435): computes permission-aware reach inside the
-- reducer so the Rust AdminWrite SqlContract stays a single top-level SELECT call.
CREATE OR REPLACE FUNCTION rust_device_enroll_transition_admin(
    p_actor_user_id bigint,
    p_device_id bigint,
    p_to_state text,
    p_reason text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
DECLARE
    v_in_scope boolean;
BEGIN
    v_in_scope := public.admin_can_reach_perm(
        p_actor_user_id,
        (SELECT d.user_id FROM public.devices d WHERE d.id = p_device_id),
        ARRAY['mam.write']
    );
    RETURN public.rust_device_enroll_transition(
        p_actor_user_id,
        p_device_id,
        p_to_state,
        p_reason,
        v_in_scope
    );
END;
$$;

-- Compatibility wrappers for GET/PUT /user/vip-senders (Issue #235).
-- Preserves caller's verified app.current_user_id GUC under FORCE RLS on vip_senders.
CREATE OR REPLACE FUNCTION rust_vip_sender_set(
    p_user_id bigint, p_email text, p_on boolean
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
BEGIN
    RETURN public.vip_sender_set(p_user_id, p_email, p_on);
END;
$$;

CREATE OR REPLACE FUNCTION rust_vip_senders_list(p_user_id bigint)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER AS $$
BEGIN
    RETURN public.vip_senders_list(p_user_id);
END;
$$;

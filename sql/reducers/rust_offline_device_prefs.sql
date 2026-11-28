-- Compatibility wrapper for PUT /user/offline/sync-preferences (Issue #235).
-- Preserves caller's verified app.current_user_id GUC under FORCE RLS on user_devices.
CREATE OR REPLACE FUNCTION rust_offline_device_set_preferences(
    p_mailbox_id bigint, p_device_id bigint, p_opt_in boolean, p_window_days int,
    p_background boolean, p_network text, p_prefetch text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
BEGIN
    PERFORM public.offline_device_set_preferences(p_mailbox_id, p_device_id, p_opt_in,
        p_window_days, p_background, p_network, p_prefetch);
END;
$$;

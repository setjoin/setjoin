-- #277: idempotent WebPush subscription registration. pgp_sym_encrypt uses a
-- random salt per call, so plain ON CONFLICT DO NOTHING cannot deduplicate
-- identical subscriptions; serialize per user and skip insert when an active
-- matching subscription already exists.
CREATE OR REPLACE FUNCTION rust_identity_webpush_register(
    p_user_id bigint,
    p_subscription text,
    p_device_name text
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
    v_key text := current_setting('app.encryption_key');
BEGIN
    IF p_user_id IS NULL OR p_user_id <= 0 OR
       NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM p_user_id THEN
        RAISE EXCEPTION 'unauthorized webpush registration' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('webpush:' || p_user_id::text, 0));
    IF EXISTS (
        SELECT 1 FROM push_devices
         WHERE user_id = p_user_id
           AND push_provider = 'webpush'
           AND revoked_at IS NULL
           AND pgp_sym_decrypt(push_token_enc, v_key) = p_subscription
    ) THEN
        RETURN;
    END IF;
    INSERT INTO push_devices(user_id, push_provider, push_token_enc, device_public_key, device_name)
    VALUES (p_user_id, 'webpush', pgp_sym_encrypt(p_subscription, v_key)::bytea, NULL, p_device_name);
END;
$$;

-- Runtime callers use channel-scoped guest preview and canonical user settings.
DROP FUNCTION IF EXISTS
    public.guest_active_preview(bigint, text),
    public.rust_vip_sender_set(bigint, text, boolean),
    public.rust_vip_senders_list(bigint),
    public.rust_offline_device_set_preferences(bigint, bigint, boolean, integer, boolean, text, text)
    RESTRICT;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (315, now())
ON CONFLICT (version) DO NOTHING;

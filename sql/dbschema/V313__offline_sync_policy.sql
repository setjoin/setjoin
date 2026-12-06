-- ARCH-042: offline sync is always scheduled under the admin and device policy.
-- The reduced-arity writer is installed by the normal reducer reload.
DROP FUNCTION IF EXISTS public.offline_policy_set_v2(
    bigint, bigint, text, text, bigint, boolean, integer, boolean, text, integer,
    boolean, text, text, boolean, text
);
ALTER TABLE public.offline_policies
    DROP COLUMN opportunistic_requires_charging,
    DROP COLUMN connectivity_sync_mode;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (313, now())
ON CONFLICT (version) DO NOTHING;

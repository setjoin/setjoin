-- V302__auth_identity_wave5_hardening.sql — Auth, Identity, WebAuthn & OIDC OP
-- hardening (#286, #299, #306):
--   1. webauthn_login_replays.created_at + index for bounded worker retention (#299).
--   2. passkey_credentials.backup_eligible for WebAuthn backup flag persistence (#286).
--   3. oidc_tokens.auth_time/acr/amr so OIDC refresh preserves authentication context (#306).
--   4. oidc_auth_requests.prompt/max_age so /authorize & /op/complete enforce them (#306).

ALTER TABLE public.webauthn_login_replays
    ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS webauthn_login_replays_created_at_idx
    ON public.webauthn_login_replays (created_at);

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT SELECT, DELETE ON public.webauthn_login_replays TO setjoin_worker;
    END IF;
END $$;

ALTER TABLE public.passkey_credentials
    ADD COLUMN IF NOT EXISTS backup_eligible boolean;

ALTER TABLE public.oidc_tokens
    ADD COLUMN IF NOT EXISTS auth_time timestamptz,
    ADD COLUMN IF NOT EXISTS acr text,
    ADD COLUMN IF NOT EXISTS amr text[];

ALTER TABLE public.oidc_auth_requests
    ADD COLUMN IF NOT EXISTS prompt text,
    ADD COLUMN IF NOT EXISTS max_age bigint;

-- Drop old function overloads whose parameter or return signatures expand in reducers.
DROP FUNCTION IF EXISTS public.rust_identity_webauthn_finish(
    bigint, jsonb, text, text, bytea, bytea, text, integer, boolean, text
);
DROP FUNCTION IF EXISTS public.rust_identity_oidc_consume(bigint, bytea, text);
DROP FUNCTION IF EXISTS public.rust_identity_oidc_refresh_anchor(text);

INSERT INTO public.schema_migrations (version, applied_at) VALUES (302, now())
    ON CONFLICT (version) DO NOTHING;

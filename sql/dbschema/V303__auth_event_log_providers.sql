-- V303__auth_event_log_providers.sql — Fix #224: allow 'threat', 'rate_limit',
-- and 'conditional_access' providers in auth_event_log_provider_check so IMAP
-- (and other protocol) security denial events are persisted instead of being
-- silently dropped by the CHECK constraint.

BEGIN;

ALTER TABLE public.auth_event_log
  DROP CONSTRAINT IF EXISTS auth_event_log_provider_check;

ALTER TABLE public.auth_event_log
  ADD CONSTRAINT auth_event_log_provider_check CHECK (
    provider = ANY (ARRAY[
      'bcrypt'::text,
      'app_password'::text,
      'kerberos'::text,
      'jwt'::text,
      'ldap'::text,
      'webauthn'::text,
      'basic'::text,
      'threat'::text,
      'rate_limit'::text,
      'conditional_access'::text
    ])
  );

INSERT INTO public.schema_migrations (version, applied_at) VALUES (303, now())
  ON CONFLICT (version) DO NOTHING;

COMMIT;

-- Preserve the original names. Also accept the ASCII form of an
-- internationalized suffix. This checks label syntax, not IDNA conversion.
-- A Punycode payload ends in a letter and the xn-- prefix takes four octets.
BEGIN;
ALTER TABLE public.domains
    DROP CONSTRAINT domains_name_check,
    ADD CONSTRAINT domains_name_check CHECK (
        name ~* '^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$'
        OR (octet_length(name) <= 253
            AND name COLLATE "C" ~* '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+xn--[a-z0-9][a-z0-9-]{0,57}[a-z]$')
    );

INSERT INTO public.schema_migrations (version, applied_at) VALUES (325, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;

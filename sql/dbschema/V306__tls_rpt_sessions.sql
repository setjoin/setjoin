-- V306__tls_rpt_sessions.sql — Fix #244: add tls_rpt_sessions to the active
-- schema (replaces archived 035_tls_rpt.sql) with worker-only system_only
-- ENABLE + FORCE ROW LEVEL SECURITY posture (V291/V299 pattern).

BEGIN;

CREATE TABLE IF NOT EXISTS public.tls_rpt_sessions (
    id              BIGSERIAL PRIMARY KEY,
    policy_domain   TEXT        NOT NULL,
    policy_type     TEXT        NOT NULL DEFAULT 'sts',
    mx_host         TEXT        NOT NULL,
    mx_ip           TEXT,
    result          TEXT        NOT NULL,
    failure_reason  TEXT,
    session_count   INT         NOT NULL DEFAULT 1,
    report_uri      TEXT,
    report_date     DATE        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS tls_rpt_sessions_date_idx
    ON public.tls_rpt_sessions (report_date);
CREATE INDEX IF NOT EXISTS tls_rpt_sessions_domain_idx
    ON public.tls_rpt_sessions (policy_domain, report_date);
CREATE UNIQUE INDEX IF NOT EXISTS tls_rpt_sessions_uniq_idx
    ON public.tls_rpt_sessions (policy_domain, mx_host, mx_ip, result, report_date);

COMMENT ON TABLE public.tls_rpt_sessions IS
  'TLS-RPT (RFC 8460) daily outbound session aggregates (V306, #244). '
  'FORCE RLS deny-all to setjoin_app; setjoin_worker only.';

ALTER TABLE public.tls_rpt_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tls_rpt_sessions FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.tls_rpt_sessions FROM PUBLIC;
REVOKE ALL ON SEQUENCE public.tls_rpt_sessions_id_seq FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        ALTER TABLE public.tls_rpt_sessions OWNER TO setjoin_owner;
        ALTER SEQUENCE public.tls_rpt_sessions_id_seq OWNER TO setjoin_owner;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        REVOKE ALL ON TABLE public.tls_rpt_sessions FROM setjoin_app;
        REVOKE ALL ON SEQUENCE public.tls_rpt_sessions_id_seq FROM setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        REVOKE ALL ON TABLE public.tls_rpt_sessions FROM setjoin_worker;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.tls_rpt_sessions TO setjoin_worker;
        REVOKE ALL ON SEQUENCE public.tls_rpt_sessions_id_seq FROM setjoin_worker;
        GRANT USAGE, SELECT ON SEQUENCE public.tls_rpt_sessions_id_seq TO setjoin_worker;
    END IF;
END $$;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (306, now())
    ON CONFLICT (version) DO NOTHING;

COMMIT;

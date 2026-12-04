-- V308: Agent Access 2 — OAuth 2.1 + PKCE, RFC 9728 / RFC 8707 / CIMD (#720)
--
-- Depends on V307__agent_access_foundation.sql.
--
--   1. Relaxes agent_grants.client_id length cap from 255 to 512 bytes so HTTPS
--      CIMD URL client identifiers fit without truncation.
--   2. Creates `agent_oauth_clients` (org_global: admin-allowlisted OAuth
--      clients and cached SSRF-verified CIMD metadata documents). Read-only
--      for setjoin_app; writes go through worker/operator or narrow
--      SECURITY DEFINER CIMD cache upsert.
--   3. Creates `agent_oauth_auth_requests` (user_scoped, ENABLE + FORCE RLS on
--      app.current_user_id) for single-use PKCE S256 + RFC 8707 authorization
--      codes.
--   4. Creates `agent_oauth_refresh_tokens` (user_scoped, ENABLE + FORCE RLS on
--      app.current_user_id) for rotating grant-bound refresh token families
--      with reuse detection that revokes the entire family and bound grant.

-- ── 1. Allow up to 512-byte HTTPS client_id URLs on agent_grants ─────────────
ALTER TABLE public.agent_grants
  DROP CONSTRAINT IF EXISTS agent_grants_client_id_check,
  ADD CONSTRAINT agent_grants_client_id_check CHECK (
    octet_length(btrim(client_id)) BETWEEN 1 AND 512
  );

-- ── 2. OAuth clients / cached CIMD metadata (org_global) ─────────────────────
CREATE TABLE public.agent_oauth_clients (
  client_id TEXT PRIMARY KEY
    CHECK (octet_length(btrim(client_id)) BETWEEN 1 AND 512),
  client_name TEXT NOT NULL
    CHECK (octet_length(btrim(client_name)) BETWEEN 1 AND 128),
  source_kind TEXT NOT NULL
    CHECK (source_kind IN ('allowlist', 'cimd')),
  redirect_uris TEXT[] NOT NULL
    CHECK (cardinality(redirect_uris) >= 1),
  allowed_scopes TEXT[] NOT NULL DEFAULT ARRAY[
    'mail:read',
    'calendar:read',
    'drive:read',
    'chat:read'
  ]::TEXT[],
  cimd_document JSONB,
  fetched_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT agent_oauth_clients_scopes_valid CHECK (
    cardinality(allowed_scopes) > 0
    AND allowed_scopes <@ ARRAY[
      'mail:read',
      'mail:write_local',
      'mail:act',
      'calendar:read',
      'calendar:write_local',
      'calendar:act',
      'drive:read',
      'drive:write_local',
      'drive:act',
      'chat:read',
      'chat:act'
    ]::TEXT[]
  )
);

CREATE INDEX agent_oauth_clients_source_idx
  ON public.agent_oauth_clients USING btree (source_kind)
  WHERE revoked_at IS NULL;

REVOKE ALL ON public.agent_oauth_clients FROM PUBLIC;
GRANT SELECT ON public.agent_oauth_clients TO setjoin_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.agent_oauth_clients TO setjoin_worker;

-- ── 3. Per-user OAuth authorization requests / PKCE S256 codes (FORCE RLS) ───
CREATE TABLE public.agent_oauth_auth_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id BIGINT NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  client_id TEXT NOT NULL
    CHECK (octet_length(btrim(client_id)) BETWEEN 1 AND 512),
  client_name TEXT NOT NULL
    CHECK (octet_length(btrim(client_name)) BETWEEN 1 AND 128),
  redirect_uri TEXT NOT NULL
    CHECK (octet_length(btrim(redirect_uri)) BETWEEN 1 AND 2048),
  resource TEXT NOT NULL
    CHECK (octet_length(btrim(resource)) BETWEEN 1 AND 512),
  code_challenge TEXT NOT NULL
    CHECK (octet_length(code_challenge) BETWEEN 43 AND 128),
  code_challenge_method TEXT NOT NULL DEFAULT 'S256'
    CHECK (code_challenge_method = 'S256'),
  code_hash TEXT NOT NULL UNIQUE
    CHECK (octet_length(code_hash) = 64),
  scopes TEXT[] NOT NULL,
  allow_delegated_mailboxes BOOLEAN NOT NULL DEFAULT FALSE,
  state TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  issued_grant_id UUID REFERENCES public.agent_grants (id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT agent_oauth_auth_requests_scopes_valid CHECK (
    cardinality(scopes) > 0
    AND scopes <@ ARRAY[
      'mail:read',
      'mail:write_local',
      'mail:act',
      'calendar:read',
      'calendar:write_local',
      'calendar:act',
      'drive:read',
      'drive:write_local',
      'drive:act',
      'chat:read',
      'chat:act'
    ]::TEXT[]
  )
);

CREATE INDEX agent_oauth_auth_requests_user_idx
  ON public.agent_oauth_auth_requests USING btree (user_id, created_at DESC);

CREATE INDEX agent_oauth_auth_requests_active_code_idx
  ON public.agent_oauth_auth_requests USING btree (code_hash)
  WHERE consumed_at IS NULL;

ALTER TABLE public.agent_oauth_auth_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_oauth_auth_requests FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS agent_oauth_auth_requests_app_all ON public.agent_oauth_auth_requests;
CREATE POLICY agent_oauth_auth_requests_app_all ON public.agent_oauth_auth_requests
  FOR ALL TO setjoin_app
  USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint)
  WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint);

GRANT SELECT, INSERT, UPDATE, DELETE ON public.agent_oauth_auth_requests TO setjoin_app, setjoin_worker;

-- ── 4. Per-user rotating OAuth refresh token families (FORCE RLS) ────────────
CREATE TABLE public.agent_oauth_refresh_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  family_id UUID NOT NULL,
  grant_id UUID NOT NULL REFERENCES public.agent_grants (id) ON DELETE CASCADE,
  user_id BIGINT NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  client_id TEXT NOT NULL
    CHECK (octet_length(btrim(client_id)) BETWEEN 1 AND 512),
  resource TEXT NOT NULL
    CHECK (octet_length(btrim(resource)) BETWEEN 1 AND 512),
  token_hash TEXT NOT NULL UNIQUE
    CHECK (octet_length(token_hash) = 64),
  scopes TEXT[] NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  family_expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  replaced_by_id UUID,
  revoked_at TIMESTAMPTZ,
  revoked_reason TEXT,
  CONSTRAINT agent_oauth_refresh_tokens_scopes_valid CHECK (
    cardinality(scopes) > 0
    AND scopes <@ ARRAY[
      'mail:read',
      'mail:write_local',
      'mail:act',
      'calendar:read',
      'calendar:write_local',
      'calendar:act',
      'drive:read',
      'drive:write_local',
      'drive:act',
      'chat:read',
      'chat:act'
    ]::TEXT[]
  )
);

CREATE INDEX agent_oauth_refresh_tokens_user_grant_idx
  ON public.agent_oauth_refresh_tokens USING btree (user_id, grant_id);

CREATE INDEX agent_oauth_refresh_tokens_family_idx
  ON public.agent_oauth_refresh_tokens USING btree (family_id);

ALTER TABLE public.agent_oauth_refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_oauth_refresh_tokens FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS agent_oauth_refresh_tokens_app_all ON public.agent_oauth_refresh_tokens;
CREATE POLICY agent_oauth_refresh_tokens_app_all ON public.agent_oauth_refresh_tokens
  FOR ALL TO setjoin_app
  USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint)
  WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint);

GRANT SELECT, INSERT, UPDATE, DELETE ON public.agent_oauth_refresh_tokens TO setjoin_app, setjoin_worker;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (308, now())
  ON CONFLICT (version) DO NOTHING;

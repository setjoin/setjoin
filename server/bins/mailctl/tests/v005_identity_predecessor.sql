-- scim_upsert_user: Create or update a user from SCIM provisioning.
-- Matches on scim_external_id for idempotent upsert.
-- Returns the user ID.
--
-- Thin caller of provision_account() (the ONE provisioning seam): this reducer
-- only resolves the SCIM-specific bits — department-by-name and manager-by-
-- external-id — then hands the user + primary-mailbox lifecycle (domain resolve,
-- username derive, NOT NULL columns, primary mailbox) to provision_account so
-- the schema-correct INSERTs live in exactly one place.

CREATE OR REPLACE FUNCTION scim_upsert_user(
  p_external_id    TEXT,
  p_email          TEXT,
  p_display_name   TEXT,
  p_first_name     TEXT,
  p_last_name      TEXT,
  p_job_title      TEXT,
  p_phone          TEXT,
  p_department     TEXT,
  p_manager_external_id TEXT,
  p_active         BOOL,
  p_is_admin       BOOL
) RETURNS BIGINT AS $$
DECLARE
  v_department_id BIGINT;
  v_manager_id    BIGINT;
  v_result        JSONB;
  v_user_id       BIGINT;
BEGIN
  -- Resolve department by name (case-insensitive)
  IF p_department IS NOT NULL AND p_department != '' THEN
    SELECT id INTO v_department_id FROM departments WHERE name ILIKE p_department LIMIT 1;
  END IF;

  -- Resolve manager by SCIM external ID
  IF p_manager_external_id IS NOT NULL AND p_manager_external_id != '' THEN
    SELECT id INTO v_manager_id FROM users WHERE scim_external_id = p_manager_external_id LIMIT 1;
  END IF;

  -- Provision the person + primary mailbox via the single seam. Idempotent by
  -- scim_external_id (falls back to email) — matching the prior behaviour.
  v_result := provision_account(
    p_email            => p_email,
    p_display_name     => p_display_name,
    p_is_local_admin   => p_is_admin,
    p_enabled          => p_active,
    p_sync_source      => 'scim',
    p_first_name       => p_first_name,
    p_last_name        => p_last_name,
    p_job_title        => p_job_title,
    p_phone            => p_phone,
    p_department_id    => v_department_id,
    p_scim_external_id => p_external_id
  );

  v_user_id := (v_result->>'user_id')::BIGINT;

  -- Manager is SCIM-specific (resolved by external id above); set it directly.
  -- provision_account uses COALESCE so a NULL manager from here never clobbers.
  IF v_manager_id IS NOT NULL THEN
    UPDATE users SET manager_id = v_manager_id WHERE id = v_user_id;
  END IF;

  RETURN v_user_id;
END;
$$ LANGUAGE plpgsql;

-- Pre-V020 helpers retained after the retirement.
CREATE OR REPLACE FUNCTION public.identity_address_claims(p_address text) RETURNS TABLE(user_id bigint)
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  SELECT u.id
    FROM public.users u
   WHERE u.enabled = TRUE
     AND (
       lower(u.email) = lower(p_address)
       OR lower(u.ad_upn) = lower(p_address)
       OR EXISTS (
         SELECT 1 FROM public.aliases a
         JOIN public.mailboxes m ON m.id = a.mailbox_id
         WHERE m.user_id = u.id AND lower(a.email) = lower(p_address)
       )
     )
$$;

CREATE OR REPLACE FUNCTION public.identity_address_claim_count(p_address text) RETURNS bigint
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'public'
    AS $$
  SELECT count(*)::bigint FROM identity_address_claims(p_address)
$$;

CREATE OR REPLACE FUNCTION resolve_identity(
  p_address TEXT
) RETURNS TABLE(
  user_id          BIGINT,
  primary_mailbox  BIGINT,
  domain_id        BIGINT
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF NULLIF(current_setting('app.current_user_id', true), '') IS NULL
       AND NULLIF(current_setting('app.current_mailbox_id', true), '') IS NULL THEN
      RETURN;
    END IF;
  END IF;

  RETURN QUERY
  SELECT
    u.id,
    (SELECT mb.id FROM mailboxes mb
       WHERE mb.user_id = u.id AND mb.is_primary
       ORDER BY mb.id LIMIT 1),
    u.domain_id
  FROM users u
  WHERE u.enabled = TRUE
    AND p_address IS NOT NULL
    AND (
      lower(u.email) = lower(p_address)
      OR lower(u.ad_upn) = lower(p_address)
      OR EXISTS (
        SELECT 1 FROM aliases a
        JOIN mailboxes m ON m.id = a.mailbox_id
        WHERE m.user_id = u.id AND lower(a.email) = lower(p_address)
      )
    )
    AND identity_address_claim_count(lower(p_address)) = 1
    AND NOT identity_address_quarantined(lower(p_address))
  ORDER BY u.id
  LIMIT 1;
END;
$$;

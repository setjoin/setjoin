-- EX13-06. Request scope selects the mailbox. Directory data never supplies a tenant.
-- A single command keeps upsert and removal on the same authorization and audit path.
CREATE OR REPLACE FUNCTION public.mailbox_proxy_address_set(
  p_mailbox_id bigint, p_operation text, p_scheme text, p_address_value text,
  p_is_primary boolean DEFAULT NULL, p_is_legacy_exchange_dn boolean DEFAULT false
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_selected bigint := nullif(current_setting('app.current_mailbox_id',true),'')::bigint;
  v_tenant bigint;
  v_owner bigint;
  v_assignments bigint[];
  v_key text;
  v_value text;
  v_primary boolean := coalesce(p_is_primary, p_scheme = 'SMTP');
  v_legacy boolean := coalesce(p_is_legacy_exchange_dn, false);
  v_id bigint;
BEGIN
  IF v_actor IS NULL OR v_selected IS NULL OR p_mailbox_id IS DISTINCT FROM v_selected THEN
    RAISE EXCEPTION 'Proxy address access denied' USING ERRCODE='42501';
  END IF;

  SELECT s.user_id, s.domain_id INTO v_owner, v_tenant
    FROM public.account_scope(p_mailbox_id) s WHERE s.mailbox_id = v_selected;

  -- Match rust_admin_role_assign's group-before-user lock order. Even the owner
  -- needs one active, unrestricted assignment covering the target domain.
  SELECT array_agg(locked.id) INTO v_assignments FROM (
    SELECT a.id FROM public.admin_role_groups g
      JOIN public.admin_role_assignments a ON a.role_group_id = g.id
      WHERE a.user_id = v_actor AND 'users.create' = ANY(g.permissions)
        AND a.scope_type IS NULL
        AND coalesce(a.domain_override, g.domain_scope, v_tenant) = v_tenant
        AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
        AND public.admin_assignment_active(a.eligible,
          CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END)
      ORDER BY g.id, a.id FOR SHARE OF g, a
  ) locked;
  IF v_assignments IS NULL THEN
    RAISE EXCEPTION 'Proxy address access denied' USING ERRCODE='42501';
  END IF;

  -- Revalidate the original binding on the locked mailbox.
  PERFORM 1 FROM public.users u WHERE u.id IN (v_actor, v_owner)
    ORDER BY u.id FOR NO KEY UPDATE;
  PERFORM 1 FROM public.mailboxes m
    JOIN public.users actor ON actor.id = v_actor AND actor.enabled
    WHERE m.id = p_mailbox_id AND m.id = v_selected AND m.enabled
      AND m.domain_id = v_tenant AND m.user_id IS NOT DISTINCT FROM v_owner
      AND (v_owner IS NULL OR EXISTS (SELECT 1 FROM public.users u WHERE u.id = v_owner AND u.enabled))
    FOR UPDATE OF m;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Proxy address access denied' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM public.mailbox_lifecycle l WHERE l.mailbox_id = p_mailbox_id FOR SHARE;
  IF public.mailbox_lifecycle_access_allowed(p_mailbox_id) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'Proxy address access denied' USING ERRCODE='42501';
  END IF;

  -- A grant or JIT window can expire while waiting for the locks above.
  IF NOT EXISTS (
    SELECT 1 FROM public.admin_role_assignments a
      WHERE a.user_id = v_actor AND a.id = ANY(v_assignments)
        AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
        AND public.admin_assignment_active(a.eligible,
          CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END)
  ) THEN
    RAISE EXCEPTION 'Proxy address access denied' USING ERRCODE='42501';
  END IF;

  IF p_operation IS NULL OR p_operation NOT IN ('upsert','remove')
     OR p_scheme IS NULL OR p_scheme NOT IN ('SMTP','smtp','X500','x500','SIP','sip')
     OR p_address_value IS NULL OR octet_length(p_address_value) NOT BETWEEN 1 AND 1024
     OR (p_scheme IN ('X500','x500') AND left(btrim(p_address_value),1) <> '/')
     OR p_address_value COLLATE "C" ~ '[^ -~]' THEN
    RAISE EXCEPTION 'Invalid proxy address' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  IF p_scheme IN ('X500','x500') THEN
    v_value := btrim(p_address_value);
    v_key := lower(v_value COLLATE "C");
  ELSE
    v_value := p_address_value;
    v_key := lower((p_scheme || ':' || v_value) COLLATE "C");
  END IF;

  IF p_operation = 'remove' THEN
    DELETE FROM public.mailbox_proxy_addresses
      WHERE mailbox_id = p_mailbox_id AND tenant_id = v_tenant AND lookup_key = v_key
      RETURNING id INTO v_id;
    IF NOT FOUND THEN RETURN NULL; END IF;
  ELSE
    -- Keep the previous LegacyExchangeDN as an ordinary, replyable X500 alias.
    IF v_legacy THEN
      UPDATE public.mailbox_proxy_addresses SET is_legacy_exchange_dn = false, is_primary = false
        WHERE mailbox_id = p_mailbox_id AND tenant_id = v_tenant
          AND is_legacy_exchange_dn AND lookup_key <> v_key;
    END IF;
    INSERT INTO public.mailbox_proxy_addresses AS existing
      (tenant_id, mailbox_id, scheme, address_value, lookup_key, is_primary, is_legacy_exchange_dn)
    VALUES (v_tenant, v_selected, p_scheme, v_value, v_key, v_primary, v_legacy)
    ON CONFLICT (tenant_id, lookup_key) DO UPDATE
      SET scheme = excluded.scheme, address_value = excluded.address_value,
          is_primary = excluded.is_primary, is_legacy_exchange_dn = excluded.is_legacy_exchange_dn
      WHERE existing.mailbox_id = p_mailbox_id AND existing.tenant_id = v_tenant
    RETURNING existing.id INTO v_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Proxy address unavailable' USING ERRCODE='23505';
    END IF;
  END IF;

  -- Identity/changes uses the owner's timestamp. Do not put addresses in notifications.
  UPDATE public.users u SET updated_at = clock_timestamp()
    WHERE u.id = v_owner AND EXISTS (
      SELECT 1 FROM public.mailboxes m WHERE m.id = p_mailbox_id
        AND m.user_id = u.id AND m.domain_id = v_tenant);
  INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, details)
    VALUES (v_selected, v_actor, 'proxy_address_' || p_operation,
            jsonb_build_object('id', v_id, 'scheme', p_scheme));
  PERFORM public.app_notify('identity:' || v_selected, '{"event":"proxy_addresses_changed"}');
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.mailbox_proxy_address_list(p_mailbox_id bigint)
RETURNS SETOF public.mailbox_proxy_addresses LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT a.* FROM public.mailbox_proxy_addresses a
    JOIN public.mailboxes m ON m.id = a.mailbox_id AND m.domain_id = a.tenant_id
    JOIN public.users u ON u.id = m.user_id AND u.enabled
    WHERE a.mailbox_id = p_mailbox_id AND m.enabled
      AND m.id = nullif(current_setting('app.current_mailbox_id',true),'')::bigint
      AND u.id = nullif(current_setting('app.current_user_id',true),'')::bigint
      AND public.mailbox_lifecycle_access_allowed(m.id)
    ORDER BY a.lookup_key
$$;

-- The directory codec decodes IMCEAEX once before calling this seam.
-- Bare DNs and X500 proxies share one namespace, including embedded colons.
CREATE OR REPLACE FUNCTION public.mailbox_proxy_address_resolve(p_mailbox_id bigint, p_lookup_key text)
RETURNS text LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
  WITH input AS (
    SELECT lower(btrim(p_lookup_key) COLLATE "C") AS key
    WHERE octet_length(p_lookup_key) BETWEEN 1 AND 1029 AND p_lookup_key COLLATE "C" !~ '[^ -~]'
  )
  SELECT reply.address_value FROM input
    JOIN public.mailbox_proxy_addresses target ON target.lookup_key = CASE
      WHEN input.key LIKE 'x500:%' THEN
        CASE WHEN btrim(substr(input.key,6)) LIKE '/%' THEN btrim(substr(input.key,6)) END
      ELSE input.key END
    JOIN public.mailboxes m ON m.id = target.mailbox_id AND m.domain_id = target.tenant_id
    JOIN public.users u ON u.id = m.user_id AND u.enabled
    JOIN public.mailbox_proxy_addresses reply
      ON reply.mailbox_id = target.mailbox_id AND reply.tenant_id = target.tenant_id
    WHERE target.mailbox_id = p_mailbox_id AND reply.scheme = 'SMTP' AND reply.is_primary
      AND m.id = nullif(current_setting('app.current_mailbox_id',true),'')::bigint
      AND u.id = nullif(current_setting('app.current_user_id',true),'')::bigint
      AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
$$;

ALTER FUNCTION public.mailbox_proxy_address_set(bigint,text,text,text,boolean,boolean) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mailbox_proxy_address_set(bigint,text,text,text,boolean,boolean),
  public.mailbox_proxy_address_list(bigint), public.mailbox_proxy_address_resolve(bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.mailbox_proxy_address_set(bigint,text,text,text,boolean,boolean),
  public.mailbox_proxy_address_list(bigint), public.mailbox_proxy_address_resolve(bigint,text)
  TO setjoin_app, setjoin_worker;

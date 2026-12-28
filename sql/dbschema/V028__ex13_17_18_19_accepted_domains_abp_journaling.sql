-- EX13-17 (#1565), EX13-18 (#1566), EX13-19 (#1567). Runner owns the transaction.
DO $preflight$
BEGIN
  IF current_user <> session_user OR current_user IN ('setjoin_app','setjoin_worker')
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V028 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21846) THEN
    RAISE EXCEPTION 'V028 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27] THEN
    RAISE EXCEPTION 'V028 requires the V027 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                    AND rolbypassrls AND NOT rolsuper)
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','USAGE')
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','SET')
     OR pg_catalog.pg_has_role('setjoin_worker','setjoin_owner','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_worker','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_owner','MEMBER')
     OR pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V028 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

SELECT pg_catalog.set_config('search_path','public',true);

-- Trusted transport and directory imports. Endpoints, TLS and list membership
-- stay with the corresponding Rust providers. IDs are local to a tenant.
CREATE TABLE public.coexistence_connectors (
  tenant_id bigint NOT NULL REFERENCES public.domains(id),
  connector_id bigint NOT NULL CHECK (connector_id > 0),
  destination text COLLATE "C" NOT NULL,
  enabled boolean NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, connector_id),
  UNIQUE (tenant_id, connector_id, destination)
);

CREATE TABLE public.accepted_domains (
  tenant_id bigint NOT NULL REFERENCES public.domains(id),
  domain_name text COLLATE "C" NOT NULL UNIQUE CHECK (
    octet_length(domain_name) BETWEEN 4 AND 253
    AND domain_name ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9][a-z0-9-]{0,57}[a-z])$'),
  kind text NOT NULL CHECK (kind IN ('Authoritative','InternalRelay','ExternalRelay')),
  connector_id bigint,
  enabled boolean NOT NULL,
  revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, domain_name),
  CHECK ((kind = 'Authoritative') = (connector_id IS NULL)),
  FOREIGN KEY (tenant_id, connector_id, domain_name)
    REFERENCES public.coexistence_connectors(tenant_id, connector_id, destination)
);
CREATE INDEX accepted_domains_connector_idx ON public.accepted_domains (tenant_id, connector_id, domain_name);

CREATE TABLE public.address_book_lists (
  tenant_id bigint NOT NULL REFERENCES public.domains(id),
  list_id bigint NOT NULL CHECK (list_id > 0),
  kind text NOT NULL CHECK (kind IN ('GlobalAddressList','RoomList','OfflineAddressBook','AddressList')),
  enabled boolean NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, list_id),
  UNIQUE (tenant_id, list_id, kind)
);

CREATE TABLE public.address_book_policies (
  tenant_id bigint NOT NULL REFERENCES public.domains(id),
  policy_id bigint NOT NULL CHECK (policy_id > 0),
  name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 256 AND name ~ '[^[:space:]]' AND name !~ '[[:cntrl:]]'),
  global_address_list_id bigint NOT NULL,
  room_list_id bigint NOT NULL,
  offline_address_book_id bigint NOT NULL,
  address_list_ids bigint[] NOT NULL CHECK (
    array_ndims(address_list_ids) = 1 AND cardinality(address_list_ids) BETWEEN 1 AND 256),
  enabled boolean NOT NULL,
  generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
  gal_kind text GENERATED ALWAYS AS ('GlobalAddressList'::text) STORED,
  room_kind text GENERATED ALWAYS AS ('RoomList'::text) STORED,
  oab_kind text GENERATED ALWAYS AS ('OfflineAddressBook'::text) STORED,
  PRIMARY KEY (tenant_id, policy_id),
  UNIQUE (tenant_id, name),
  FOREIGN KEY (tenant_id, global_address_list_id, gal_kind)
    REFERENCES public.address_book_lists(tenant_id, list_id, kind),
  FOREIGN KEY (tenant_id, room_list_id, room_kind)
    REFERENCES public.address_book_lists(tenant_id, list_id, kind),
  FOREIGN KEY (tenant_id, offline_address_book_id, oab_kind)
    REFERENCES public.address_book_lists(tenant_id, list_id, kind)
);
CREATE INDEX abp_gal_idx ON public.address_book_policies (tenant_id, global_address_list_id, gal_kind);
CREATE INDEX abp_room_idx ON public.address_book_policies (tenant_id, room_list_id, room_kind);
CREATE INDEX abp_oab_idx ON public.address_book_policies (tenant_id, offline_address_book_id, oab_kind);

-- A tombstone preserves the generation on revoke. Reconnecting to a different
-- user cannot transfer the old viewer's assignment.
CREATE TABLE public.address_book_policy_assignments (
  tenant_id bigint NOT NULL,
  mailbox_id bigint NOT NULL,
  user_id bigint NOT NULL,
  policy_id bigint NOT NULL,
  generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, mailbox_id),
  FOREIGN KEY (mailbox_id, tenant_id) REFERENCES public.mailboxes(id, domain_id) ON DELETE CASCADE,
  FOREIGN KEY (user_id, tenant_id) REFERENCES public.users(id, domain_id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, policy_id) REFERENCES public.address_book_policies(tenant_id, policy_id)
);
CREATE INDEX abp_owner_idx ON public.address_book_policy_assignments (user_id, tenant_id);
CREATE INDEX abp_mailbox_idx ON public.address_book_policy_assignments (mailbox_id, tenant_id);
CREATE INDEX abp_policy_idx ON public.address_book_policy_assignments (tenant_id, policy_id);

CREATE TABLE public.journaling_rules (
  tenant_id bigint NOT NULL REFERENCES public.domains(id),
  rule_id bigint NOT NULL CHECK (rule_id > 0),
  scope text NOT NULL CHECK (scope IN ('Global','Internal','External')),
  recipient_group_id bigint REFERENCES public.distribution_groups(id),
  journal_mailbox_id bigint NOT NULL,
  alternate_mailbox_id bigint NOT NULL CHECK (alternate_mailbox_id <> journal_mailbox_id),
  failure_policy text NOT NULL CHECK (failure_policy IN ('fail_closed','defer')),
  enabled boolean NOT NULL,
  revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
  PRIMARY KEY (tenant_id, rule_id),
  FOREIGN KEY (journal_mailbox_id, tenant_id) REFERENCES public.mailboxes(id, domain_id),
  FOREIGN KEY (alternate_mailbox_id, tenant_id) REFERENCES public.mailboxes(id, domain_id)
);
CREATE INDEX journal_rule_group_idx ON public.journaling_rules (recipient_group_id);
CREATE INDEX journal_rule_target_idx ON public.journaling_rules (journal_mailbox_id, tenant_id);
CREATE INDEX journal_rule_alternate_idx ON public.journaling_rules (alternate_mailbox_id, tenant_id);

-- Persist one immutable report and deduplicate by transport identity and by
-- receipt key. Original Message-Id alone is not a transport identity.
CREATE TABLE public.journaling_envelopes (
  tenant_id bigint NOT NULL,
  incident_id uuid NOT NULL DEFAULT gen_random_uuid(),
  transport_id uuid NOT NULL CHECK (transport_id <> '00000000-0000-0000-0000-000000000000'),
  rule_id bigint NOT NULL,
  rule_revision bigint NOT NULL CHECK (rule_revision > 0),
  journal_mailbox_id bigint NOT NULL,
  alternate_mailbox_id bigint NOT NULL CHECK (alternate_mailbox_id <> journal_mailbox_id),
  journal_address text NOT NULL,
  alternate_address text NOT NULL,
  message_id text NOT NULL CHECK (octet_length(message_id) BETWEEN 1 AND 512 AND message_id !~ '[[:space:][:cntrl:]]'),
  participants text[] NOT NULL CHECK (array_ndims(participants) = 1 AND cardinality(participants) BETWEEN 2 AND 10000),
  report bytea NOT NULL CHECK (octet_length(report) BETWEEN 1 AND 104857600),
  report_sha256 bytea GENERATED ALWAYS AS (sha256(report)) STORED,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, incident_id),
  UNIQUE (tenant_id, journal_mailbox_id, transport_id),
  UNIQUE (tenant_id, journal_mailbox_id, report_sha256),
  FOREIGN KEY (tenant_id, rule_id) REFERENCES public.journaling_rules(tenant_id, rule_id),
  FOREIGN KEY (journal_mailbox_id, tenant_id) REFERENCES public.mailboxes(id, domain_id),
  FOREIGN KEY (alternate_mailbox_id, tenant_id) REFERENCES public.mailboxes(id, domain_id)
);
CREATE INDEX journal_envelope_rule_idx ON public.journaling_envelopes (tenant_id, rule_id);
CREATE INDEX journal_envelope_target_idx ON public.journaling_envelopes (journal_mailbox_id, tenant_id);
CREATE INDEX journal_envelope_alternate_idx ON public.journaling_envelopes (alternate_mailbox_id, tenant_id);

-- Append one snapshot per attempt. A deadline transition consumes a version
-- but no delivery attempt. Delivered and quarantined snapshots are terminal.
CREATE TABLE public.journaling_dead_letter (
  tenant_id bigint NOT NULL,
  incident_id uuid NOT NULL,
  generation integer NOT NULL CHECK (generation BETWEEN 1 AND 10),
  attempt_count integer NOT NULL CHECK (attempt_count BETWEEN 1 AND 10),
  status text NOT NULL CHECK (status IN ('deferred','quarantined','delivered')),
  outcome text NOT NULL CHECK (outcome IN ('transient','terminal','expired','delivered')),
  recorded_at timestamptz NOT NULL,
  next_attempt_at timestamptz,
  retention_until timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, incident_id, generation),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES public.journaling_envelopes(tenant_id, incident_id),
  CHECK (generation = attempt_count + CASE WHEN outcome = 'expired' THEN 1 ELSE 0 END),
  CHECK ((status = 'delivered') = (outcome = 'delivered')),
  CHECK ((status = 'deferred') = (next_attempt_at IS NOT NULL)),
  CHECK (status <> 'deferred' OR (outcome = 'transient' AND attempt_count < 10
    AND next_attempt_at > recorded_at AND next_attempt_at < retention_until))
);
CREATE INDEX journal_retry_due_idx ON public.journaling_dead_letter (tenant_id, next_attempt_at);

ALTER TABLE public.accepted_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.accepted_domains FORCE ROW LEVEL SECURITY;
ALTER TABLE public.coexistence_connectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.coexistence_connectors FORCE ROW LEVEL SECURITY;
ALTER TABLE public.address_book_lists ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.address_book_lists FORCE ROW LEVEL SECURITY;
ALTER TABLE public.address_book_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.address_book_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE public.address_book_policy_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.address_book_policy_assignments FORCE ROW LEVEL SECURITY;
ALTER TABLE public.journaling_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.journaling_rules FORCE ROW LEVEL SECURITY;
ALTER TABLE public.journaling_envelopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.journaling_envelopes FORCE ROW LEVEL SECURITY;
ALTER TABLE public.journaling_dead_letter ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.journaling_dead_letter FORCE ROW LEVEL SECURITY;
-- All other tables default-deny. Only the live viewer can read an assignment.
CREATE POLICY abp_viewer_select ON public.address_book_policy_assignments
  FOR SELECT TO setjoin_app USING (
    tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
    AND mailbox_id = (SELECT nullif(current_setting('app.current_mailbox_id',true),'')::bigint)
    AND user_id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint)
    AND revoked_at IS NULL
    AND EXISTS (
      SELECT 1 FROM public.mailboxes m JOIN public.users u
        ON u.id = m.user_id AND u.enabled AND u.domain_id = m.domain_id
      WHERE m.id = address_book_policy_assignments.mailbox_id
        AND m.domain_id = address_book_policy_assignments.tenant_id
        AND u.id = address_book_policy_assignments.user_id
        AND m.enabled AND public.mailbox_lifecycle_access_allowed(m.id)
    )
  );

REVOKE ALL ON TABLE
  public.accepted_domains, public.coexistence_connectors, public.address_book_lists,
  public.address_book_policies, public.address_book_policy_assignments, public.journaling_rules,
  public.journaling_envelopes, public.journaling_dead_letter FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT ON TABLE public.address_book_policy_assignments TO setjoin_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.accepted_domains, public.address_book_policies,
  public.address_book_policy_assignments, public.journaling_rules TO setjoin_worker;
GRANT SELECT, INSERT, UPDATE (enabled) ON TABLE public.coexistence_connectors,
  public.address_book_lists TO setjoin_worker;
GRANT SELECT, INSERT ON TABLE public.journaling_envelopes, public.journaling_dead_letter TO setjoin_worker;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- Source: sql/reducers/ex13_17_18_19_routing_abp_journal.sql
-- EX13-17/18/19. All policy writers take the authority fence before any
-- row locks. Check again in the audit trigger after potentially blocking DML.
CREATE OR REPLACE FUNCTION public.ex13_policy_admin(p_permission text)
RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
  v_allowed boolean;
BEGIN
  PERFORM 1 FROM public.admin_role_groups g
    JOIN public.admin_role_assignments a ON a.role_group_id = g.id
    WHERE a.user_id = v_actor AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
      AND public.admin_assignment_active(a.eligible,
        CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END)
    ORDER BY g.id, a.id FOR SHARE OF g, a;
  PERFORM 1 FROM public.users u
    WHERE u.id = v_actor AND u.domain_id = v_tenant AND u.enabled FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Exchange administrator required' USING ERRCODE='42501';
  END IF;
  SELECT bool_or(p_permission = ANY(g.permissions) AND a.scope_type IS NULL)
      AND NOT bool_or(coalesce(a.domain_override, g.domain_scope) IS NOT NULL)
    INTO v_allowed
    FROM public.admin_role_groups g JOIN public.admin_role_assignments a ON a.role_group_id = g.id
    WHERE a.user_id = v_actor AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
      AND public.admin_assignment_active(a.eligible,
        CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END);
  IF v_allowed IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'Unrestricted Exchange authority required' USING ERRCODE='42501';
  END IF;
  RETURN v_tenant;
END;
$$;

-- Include the original scope and the complete successor in the existing
-- chained, append-only admin log. No report or participant enters the log.
CREATE OR REPLACE FUNCTION public.ex13_policy_audit()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
BEGIN
  PERFORM public.admin_authority_fence();
  IF NEW.tenant_id IS DISTINCT FROM public.ex13_policy_admin(TG_ARGV[0]) THEN
    RAISE EXCEPTION 'Exchange tenant mismatch' USING ERRCODE='42501';
  END IF;
  PERFORM public.audit_write(
    v_actor,
    'exchange.' || TG_TABLE_NAME,
    TG_TABLE_NAME,
    NEW.tenant_id,
    CASE WHEN TG_OP = 'UPDATE' THEN to_jsonb(OLD) END,
    to_jsonb(NEW),
    NULL,
    NULL,
    'core'
  );
  PERFORM public.app_notify('exchange:' || NEW.tenant_id, jsonb_build_object('event',TG_TABLE_NAME)::text);
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.accepted_domain_apply(
  p_domain text, p_revision bigint, p_kind text, p_connector_id bigint, p_enabled boolean
) RETURNS public.accepted_domains LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_tenant bigint;
  v_domain text := lower(p_domain COLLATE "C");
  v_row public.accepted_domains%ROWTYPE;
BEGIN
  PERFORM public.admin_authority_fence();
  v_tenant := public.ex13_policy_admin('domains.write');
  IF EXISTS (SELECT 1 FROM public.domains d WHERE lower(d.name COLLATE "C") = v_domain AND d.id <> v_tenant)
     OR (p_enabled AND p_connector_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM public.coexistence_connectors c WHERE c.tenant_id = v_tenant
         AND c.connector_id = p_connector_id AND c.destination = v_domain AND c.enabled FOR SHARE)) THEN
    RAISE EXCEPTION 'Unbound domain or connector' USING ERRCODE='42501';
  END IF;
  IF p_revision = 0 THEN
    INSERT INTO public.accepted_domains (tenant_id,domain_name,kind,connector_id,enabled)
      VALUES (v_tenant,v_domain,p_kind,p_connector_id,p_enabled) RETURNING * INTO v_row;
  ELSE
    UPDATE public.accepted_domains d SET kind = p_kind, connector_id = p_connector_id,
        enabled = p_enabled, revision = d.revision + 1, updated_at = clock_timestamp()
      WHERE d.tenant_id = v_tenant AND d.domain_name = v_domain AND d.revision = p_revision
      RETURNING * INTO v_row;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Stale accepted domain' USING ERRCODE='40001';
    END IF;
  END IF;
  RETURN v_row;
END;
$$;

-- Worker-only candidate. SMTP still verifies trace, MX, socket and TLS.
CREATE OR REPLACE FUNCTION public.accepted_domain_route(
  p_tenant_id bigint, p_domain text, p_local_recipient boolean
) RETURNS TABLE (route text, connector_id bigint, revision bigint) LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_domain text := lower(p_domain COLLATE "C");
  v_rule public.accepted_domains%ROWTYPE;
BEGIN
  SELECT d.* INTO v_rule FROM public.accepted_domains d
    WHERE d.tenant_id = p_tenant_id AND d.domain_name = v_domain AND d.enabled
      AND NOT EXISTS (SELECT 1 FROM public.domains f
        WHERE lower(f.name COLLATE "C") = v_domain AND f.id <> p_tenant_id)
    FOR SHARE;
  IF NOT FOUND OR p_local_recipient IS NULL THEN
    RAISE EXCEPTION 'Domain not accepted' USING ERRCODE='42501';
  END IF;
  revision := v_rule.revision;
  IF p_local_recipient AND v_rule.kind <> 'ExternalRelay' THEN
    route := 'DeliverLocal';
  ELSIF v_rule.kind = 'Authoritative' THEN
    route := 'RejectUnknownRecipient';
  ELSE
    SELECT c.connector_id INTO connector_id FROM public.coexistence_connectors c
      WHERE c.tenant_id = p_tenant_id AND c.connector_id = v_rule.connector_id
        AND c.destination = v_domain AND c.enabled FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Relay connector unavailable' USING ERRCODE='42501';
    END IF;
    route := v_rule.kind;
  END IF;
  RETURN NEXT;
END;
$$;

CREATE OR REPLACE FUNCTION public.abp_owner_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.mailboxes m WHERE m.id = NEW.mailbox_id
      AND m.domain_id = NEW.tenant_id AND m.user_id = NEW.user_id FOR SHARE) THEN
    RAISE EXCEPTION 'ABP mailbox owner mismatch' USING ERRCODE='23503';
  END IF;
  RETURN NEW;
END;
$$;

-- The three named lists have typed composite FKs. Count distinct live
-- directory rows against the full input length to reject duplicates and NULLs.
CREATE OR REPLACE FUNCTION public.abp_check_lists(p_policy public.address_book_policies)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_count integer;
BEGIN
  PERFORM 1 FROM public.address_book_lists l WHERE l.tenant_id = p_policy.tenant_id AND l.enabled AND (
       (l.kind = 'GlobalAddressList' AND l.list_id = p_policy.global_address_list_id)
    OR (l.kind = 'RoomList' AND l.list_id = p_policy.room_list_id)
    OR (l.kind = 'OfflineAddressBook' AND l.list_id = p_policy.offline_address_book_id)
    OR (l.kind = 'AddressList' AND l.list_id = ANY(p_policy.address_list_ids)))
    ORDER BY l.list_id FOR SHARE;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count IS DISTINCT FROM 3 + cardinality(p_policy.address_list_ids) THEN
    RAISE EXCEPTION 'Invalid address book lists' USING ERRCODE='42501';
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.address_book_policy_apply(
  p_policy_id bigint, p_generation bigint, p_name text, p_gal bigint, p_room bigint,
  p_oab bigint, p_lists bigint[], p_enabled boolean
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_tenant bigint;
  v_policy public.address_book_policies%ROWTYPE;
BEGIN
  PERFORM public.admin_authority_fence();
  v_tenant := public.ex13_policy_admin('identity.write');
  IF p_generation = 0 THEN
    INSERT INTO public.address_book_policies
      (tenant_id,policy_id,name,global_address_list_id,room_list_id,offline_address_book_id,address_list_ids,enabled)
      VALUES (v_tenant,p_policy_id,p_name,p_gal,p_room,p_oab,p_lists,p_enabled) RETURNING * INTO v_policy;
  ELSE
    UPDATE public.address_book_policies b SET name = p_name, global_address_list_id = p_gal,
        room_list_id = p_room, offline_address_book_id = p_oab, address_list_ids = p_lists,
        enabled = p_enabled, generation = b.generation + 1
      WHERE b.tenant_id = v_tenant AND b.policy_id = p_policy_id AND b.generation = p_generation
      RETURNING * INTO v_policy;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Stale address book policy' USING ERRCODE='40001';
    END IF;
  END IF;
  IF p_enabled THEN
    PERFORM public.abp_check_lists(v_policy);
  END IF;
  RETURN v_policy.generation;
END;
$$;

CREATE OR REPLACE FUNCTION public.address_book_policy_assign(
  p_mailbox_id bigint, p_generation bigint, p_policy_id bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_tenant bigint;
  v_owner bigint;
  v_policy public.address_book_policies%ROWTYPE;
  v_generation bigint;
BEGIN
  PERFORM public.admin_authority_fence();
  v_tenant := public.ex13_policy_admin('identity.write');
  SELECT s.user_id INTO v_owner FROM public.account_scope(p_mailbox_id) s
    WHERE s.domain_id = v_tenant AND s.mailbox_id = nullif(current_setting('app.current_mailbox_id',true),'')::bigint;
  -- Match ex13_lock_mailbox lock order and recheck the original owner binding.
  PERFORM 1 FROM public.users u
    WHERE u.id = v_owner AND u.domain_id = v_tenant AND u.enabled FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invalid policy viewer' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM public.mailboxes m
    WHERE m.id = p_mailbox_id AND m.domain_id = v_tenant AND m.user_id = v_owner AND m.enabled FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invalid policy viewer' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM public.mailbox_lifecycle l WHERE l.mailbox_id = p_mailbox_id FOR SHARE;
  IF public.mailbox_lifecycle_access_allowed(p_mailbox_id) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'Invalid policy viewer' USING ERRCODE='42501';
  END IF;
  IF p_policy_id IS NULL THEN
    UPDATE public.address_book_policy_assignments a SET revoked_at = clock_timestamp(), generation = a.generation + 1
      WHERE a.tenant_id = v_tenant AND a.mailbox_id = p_mailbox_id AND a.user_id = v_owner
        AND a.generation = p_generation AND a.revoked_at IS NULL RETURNING a.generation INTO v_generation;
  ELSE
    SELECT b.* INTO v_policy FROM public.address_book_policies b
      WHERE b.tenant_id = v_tenant AND b.policy_id = p_policy_id AND b.enabled FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Unknown address book policy' USING ERRCODE='42501';
    END IF;
    PERFORM public.abp_check_lists(v_policy);
    IF p_generation = 0 THEN
      INSERT INTO public.address_book_policy_assignments (tenant_id,mailbox_id,user_id,policy_id)
        VALUES (v_tenant,p_mailbox_id,v_owner,p_policy_id) RETURNING generation INTO v_generation;
    ELSE
      UPDATE public.address_book_policy_assignments a SET policy_id = p_policy_id, user_id = v_owner,
          generation = a.generation + 1, revoked_at = NULL
        WHERE a.tenant_id = v_tenant AND a.mailbox_id = p_mailbox_id AND a.generation = p_generation
        RETURNING a.generation INTO v_generation;
    END IF;
  END IF;
  IF v_generation IS NULL THEN
    RAISE EXCEPTION 'Stale policy assignment' USING ERRCODE='40001';
  END IF;
  RETURN v_generation;
END;
$$;

CREATE OR REPLACE FUNCTION public.address_book_policy_resolve(p_mailbox_id bigint)
RETURNS TABLE (policy public.address_book_policies, assignment_generation bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_owner bigint := public.ex13_lock_mailbox(p_mailbox_id,NULL,false);
  v_tenant bigint := current_setting('app.current_tenant_id')::bigint;
  v_match record;
BEGIN
  SELECT b AS policy, a.generation INTO STRICT v_match
    FROM public.address_book_policy_assignments a JOIN public.address_book_policies b
      ON b.tenant_id = a.tenant_id AND b.policy_id = a.policy_id AND b.enabled
    WHERE a.tenant_id = v_tenant AND a.mailbox_id = p_mailbox_id AND a.user_id = v_owner
      AND a.revoked_at IS NULL FOR SHARE OF a, b;
  PERFORM public.abp_check_lists(v_match.policy);
  policy := v_match.policy;
  assignment_generation := v_match.generation;
  RETURN NEXT;
EXCEPTION WHEN no_data_found OR too_many_rows THEN
  RAISE EXCEPTION 'No unique address book policy' USING ERRCODE='42501';
END;
$$;

-- The trusted wrapper validates MIME and expands all participants (including
-- blind copies). Independently bind both bare addresses to live mailboxes.
CREATE OR REPLACE FUNCTION public.journaling_targets(
  p_tenant_id bigint, p_journal bigint, p_alternate bigint, p_participants text[]
) RETURNS text[] LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_targets text[];
BEGIN
  SELECT array_agg(t.email ORDER BY t.id = p_journal DESC) INTO v_targets FROM (
    SELECT m.id, lower(m.email COLLATE "C") AS email FROM public.mailboxes m
      WHERE m.domain_id = p_tenant_id AND m.id IN (p_journal,p_alternate)
        AND m.enabled AND m.receive_enabled AND public.mailbox_lifecycle_access_allowed(m.id)
      ORDER BY m.id FOR SHARE
  ) t;
  IF cardinality(v_targets) IS DISTINCT FROM 2 OR v_targets[1] = v_targets[2]
     OR EXISTS (
       SELECT 1 FROM unnest(v_targets || p_participants) addr
       WHERE addr IS NULL OR octet_length(addr) > 254 OR octet_length(split_part(addr,'@',1)) > 64
         OR lower(addr COLLATE "C") !~ '^[a-z0-9!#$%&''*+/=?^_`{|}~-]+(\.[a-z0-9!#$%&''*+/=?^_`{|}~-]+)*@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9][a-z0-9-]{0,57}[a-z])$'
     ) OR EXISTS (
       SELECT 1 FROM unnest(p_participants) addr WHERE lower(addr COLLATE "C") = ANY(v_targets)
     ) THEN
    RAISE EXCEPTION 'Invalid journal route or participant loop' USING ERRCODE='42501';
  END IF;
  RETURN v_targets;
END;
$$;

CREATE OR REPLACE FUNCTION public.journaling_rule_apply(
  p_rule_id bigint, p_revision bigint, p_scope text, p_group_id bigint,
  p_journal bigint, p_alternate bigint, p_failure_policy text, p_enabled boolean
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_tenant bigint;
  v_revision bigint;
BEGIN
  PERFORM public.admin_authority_fence();
  v_tenant := public.ex13_policy_admin('compliance.write');
  IF p_group_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.distribution_groups g JOIN public.mailboxes m ON m.id = g.mailbox_id
      WHERE g.id = p_group_id AND m.domain_id = v_tenant AND m.enabled FOR SHARE OF g, m
  ) THEN
    RAISE EXCEPTION 'Invalid journal group' USING ERRCODE='42501';
  END IF;
  IF p_enabled THEN
    PERFORM public.journaling_targets(v_tenant,p_journal,p_alternate,'{}');
  END IF;
  IF p_revision = 0 THEN
    INSERT INTO public.journaling_rules
      (tenant_id,rule_id,scope,recipient_group_id,journal_mailbox_id,alternate_mailbox_id,failure_policy,enabled)
      VALUES (v_tenant,p_rule_id,p_scope,p_group_id,p_journal,p_alternate,p_failure_policy,p_enabled)
      RETURNING revision INTO v_revision;
  ELSE
    UPDATE public.journaling_rules r SET scope = p_scope, recipient_group_id = p_group_id,
        journal_mailbox_id = p_journal, alternate_mailbox_id = p_alternate,
        failure_policy = p_failure_policy, enabled = p_enabled, revision = r.revision + 1
      WHERE r.tenant_id = v_tenant AND r.rule_id = p_rule_id AND r.revision = p_revision
      RETURNING revision INTO v_revision;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Stale journaling rule' USING ERRCODE='40001';
    END IF;
  END IF;
  RETURN v_revision;
END;
$$;

-- Worker-only settlement. Serialize on the immutable incident, then re-read
-- the latest version. Use claim before delivery, then settle in the same transaction.
CREATE OR REPLACE FUNCTION public.journaling_retry(
  p_tenant_id bigint, p_incident uuid, p_generation integer, p_outcome text,
  p_journal bigint, p_report_sha256 bytea
) RETURNS public.journaling_dead_letter LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_envelope public.journaling_envelopes%ROWTYPE;
  v_row public.journaling_dead_letter%ROWTYPE;
  v_now timestamptz;
  v_next timestamptz;
BEGIN
  PERFORM pg_catalog.pg_advisory_xact_lock(21323,hashtext(p_incident::text));
  SELECT e.* INTO v_envelope FROM public.journaling_envelopes e
    WHERE e.tenant_id = p_tenant_id AND e.incident_id = p_incident
      AND e.journal_mailbox_id = p_journal AND e.report_sha256 = p_report_sha256;
  IF NOT FOUND OR p_outcome IS NULL OR p_outcome NOT IN ('claim','transient','terminal','delivered','expired') THEN
    RAISE EXCEPTION 'Unverified journal attempt' USING ERRCODE='42501';
  END IF;
  SELECT d.* INTO v_row FROM public.journaling_dead_letter d
    WHERE d.tenant_id = p_tenant_id AND d.incident_id = p_incident ORDER BY d.generation DESC LIMIT 1;
  v_now := clock_timestamp();
  IF NOT FOUND THEN
    IF p_generation IS DISTINCT FROM 0 OR p_outcome NOT IN ('transient','terminal') THEN
      RAISE EXCEPTION 'Invalid initial journal failure' USING ERRCODE='42501';
    END IF;
    v_row.tenant_id := p_tenant_id;
    v_row.incident_id := p_incident;
    v_row.generation := 0;
    v_row.attempt_count := 0;
    v_row.retention_until := v_envelope.created_at + interval '7 days';
  ELSIF v_row.generation IS DISTINCT FROM p_generation OR v_row.status <> 'deferred'
        OR v_row.next_attempt_at > v_now OR (v_now >= v_row.retention_until) <> (p_outcome = 'expired') THEN
    RAISE EXCEPTION 'Journal retry stale, terminal or outside window' USING ERRCODE='42501';
  END IF;
  IF p_outcome <> 'expired' THEN
    IF public.journaling_targets(p_tenant_id,p_journal,v_envelope.alternate_mailbox_id,v_envelope.participants)
        IS DISTINCT FROM ARRAY[v_envelope.journal_address,v_envelope.alternate_address] THEN
      RAISE EXCEPTION 'Journal route changed' USING ERRCODE='42501';
    END IF;
    IF p_outcome = 'claim' THEN
      IF clock_timestamp() >= v_row.retention_until THEN
        RAISE EXCEPTION 'Journal retry deadline reached' USING ERRCODE='42501';
      END IF;
      RETURN v_row;
    END IF;
    v_row.attempt_count := v_row.attempt_count + 1;
  END IF;
  v_row.generation := v_row.generation + 1;
  v_row.recorded_at := v_now;
  v_row.outcome := p_outcome;
  v_row.next_attempt_at := NULL;
  v_row.status := CASE WHEN p_outcome = 'delivered' THEN 'delivered' ELSE 'quarantined' END;
  IF p_outcome = 'transient' AND v_row.attempt_count < 10 THEN
    v_next := v_now + make_interval(secs => least(3600,60 << (v_row.attempt_count - 1)));
    IF v_next < v_row.retention_until THEN
      v_row.next_attempt_at := v_next;
      v_row.status := 'deferred';
    END IF;
  END IF;
  INSERT INTO public.journaling_dead_letter SELECT (v_row).*;
  IF v_row.status <> 'delivered' THEN
    PERFORM public.app_notify('admin:alert',jsonb_build_object(
      'type','journal_dead_letter','incident',p_incident,'failure',p_outcome,
      'severity',CASE WHEN v_row.status = 'deferred' THEN 'warning' ELSE 'critical' END)::text);
  ELSE
    PERFORM public.app_notify('journal:' || p_tenant_id,'{"event":"delivered"}');
  END IF;
  RETURN v_row;
END;
$$;

-- On any error the transport must stop primary delivery. The bytes and
-- participant set come from a validated, already-wrapped report.
CREATE OR REPLACE FUNCTION public.journaling_failure(
  p_tenant_id bigint, p_rule_id bigint, p_revision bigint, p_transport_id uuid,
  p_journal bigint, p_alternate bigint, p_journal_address text, p_alternate_address text,
  p_message_id text, p_participants text[], p_report bytea, p_already_journaled boolean, p_outcome text
) RETURNS public.journaling_dead_letter LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_targets text[];
  v_incident uuid;
  v_digest bytea;
BEGIN
  PERFORM 1 FROM public.journaling_rules r
    WHERE r.tenant_id = p_tenant_id AND r.rule_id = p_rule_id AND r.revision = p_revision
      AND r.journal_mailbox_id = p_journal AND r.alternate_mailbox_id = p_alternate
      AND r.enabled AND r.failure_policy = 'defer'
      AND (r.recipient_group_id IS NULL OR EXISTS (
        SELECT 1 FROM public.distribution_groups g JOIN public.mailboxes m ON m.id = g.mailbox_id
        WHERE g.id = r.recipient_group_id AND m.domain_id = p_tenant_id AND m.enabled FOR SHARE OF g, m
      )) FOR SHARE OF r;
  IF NOT FOUND OR p_already_journaled IS DISTINCT FROM true
     OR p_outcome IS NULL OR p_outcome NOT IN ('transient','terminal')
     OR p_participants IS NULL OR cardinality(p_participants) NOT BETWEEN 2 AND 10000 THEN
    RAISE EXCEPTION 'Journal failure blocks primary delivery' USING ERRCODE='42501';
  END IF;
  v_targets := public.journaling_targets(p_tenant_id,p_journal,p_alternate,p_participants);
  IF v_targets IS DISTINCT FROM ARRAY[lower(p_journal_address COLLATE "C"),lower(p_alternate_address COLLATE "C")] THEN
    RAISE EXCEPTION 'Unverified journal destination' USING ERRCODE='42501';
  END IF;
  INSERT INTO public.journaling_envelopes
    (tenant_id,transport_id,rule_id,rule_revision,journal_mailbox_id,alternate_mailbox_id,
     journal_address,alternate_address,message_id,participants,report)
    VALUES (p_tenant_id,p_transport_id,p_rule_id,p_revision,p_journal,p_alternate,
      v_targets[1],v_targets[2],p_message_id,p_participants,p_report)
    RETURNING incident_id,report_sha256 INTO v_incident,v_digest;
  RETURN public.journaling_retry(p_tenant_id,v_incident,0,p_outcome,p_journal,v_digest);
END;
$$;

ALTER FUNCTION public.ex13_policy_admin(text) OWNER TO setjoin_worker;
ALTER FUNCTION public.ex13_policy_audit() OWNER TO setjoin_worker;
ALTER FUNCTION public.accepted_domain_apply(text,bigint,text,bigint,boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.accepted_domain_route(bigint,text,boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.abp_owner_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.abp_check_lists(public.address_book_policies) OWNER TO setjoin_worker;
ALTER FUNCTION public.address_book_policy_apply(bigint,bigint,text,bigint,bigint,bigint,bigint[],boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.address_book_policy_assign(bigint,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.address_book_policy_resolve(bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.journaling_targets(bigint,bigint,bigint,text[]) OWNER TO setjoin_worker;
ALTER FUNCTION public.journaling_rule_apply(bigint,bigint,text,bigint,bigint,bigint,text,boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.journaling_retry(bigint,uuid,integer,text,bigint,bytea) OWNER TO setjoin_worker;
ALTER FUNCTION public.journaling_failure(bigint,bigint,bigint,uuid,bigint,bigint,text,text,text,text[],bytea,boolean,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.ex13_policy_admin(text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.ex13_policy_audit() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.accepted_domain_apply(text,bigint,text,bigint,boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.accepted_domain_route(bigint,text,boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.abp_owner_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.abp_check_lists(public.address_book_policies) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.address_book_policy_apply(bigint,bigint,text,bigint,bigint,bigint,bigint[],boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.address_book_policy_assign(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.address_book_policy_resolve(bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.journaling_targets(bigint,bigint,bigint,text[]) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.journaling_rule_apply(bigint,bigint,text,bigint,bigint,bigint,text,boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.journaling_retry(bigint,uuid,integer,text,bigint,bytea) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.journaling_failure(bigint,bigint,bigint,uuid,bigint,bigint,text,text,text,text[],bytea,boolean,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.accepted_domain_apply(text,bigint,text,bigint,boolean) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.address_book_policy_apply(bigint,bigint,text,bigint,bigint,bigint,bigint[],boolean) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.address_book_policy_assign(bigint,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.address_book_policy_resolve(bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.journaling_rule_apply(bigint,bigint,text,bigint,bigint,bigint,text,boolean) TO setjoin_app;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

CREATE TRIGGER trg_abp_owner_guard BEFORE INSERT OR UPDATE OF mailbox_id, tenant_id, user_id
  ON public.address_book_policy_assignments FOR EACH ROW EXECUTE FUNCTION public.abp_owner_guard();
CREATE TRIGGER trg_accepted_domains_audit AFTER INSERT OR UPDATE ON public.accepted_domains
  FOR EACH ROW EXECUTE FUNCTION public.ex13_policy_audit('domains.write');
CREATE TRIGGER trg_address_book_policies_audit AFTER INSERT OR UPDATE ON public.address_book_policies
  FOR EACH ROW EXECUTE FUNCTION public.ex13_policy_audit('identity.write');
CREATE TRIGGER trg_address_book_policy_assignments_audit AFTER INSERT OR UPDATE ON public.address_book_policy_assignments
  FOR EACH ROW EXECUTE FUNCTION public.ex13_policy_audit('identity.write');
CREATE TRIGGER trg_journaling_rules_audit AFTER INSERT OR UPDATE ON public.journaling_rules
  FOR EACH ROW EXECUTE FUNCTION public.ex13_policy_audit('compliance.write');
CREATE TRIGGER trg_journaling_envelopes_immutable BEFORE UPDATE OR DELETE ON public.journaling_envelopes
  FOR EACH ROW EXECUTE FUNCTION public.trg_audit_append_only();
CREATE TRIGGER trg_journaling_dead_letter_immutable BEFORE UPDATE OR DELETE ON public.journaling_dead_letter
  FOR EACH ROW EXECUTE FUNCTION public.trg_audit_append_only();

DO $postcondition$
DECLARE
  v_table regclass;
  v_visible boolean;
  v_fn record;
  v_tables regclass[] := ARRAY[
    'public.accepted_domains'::regclass,
    'public.coexistence_connectors'::regclass,
    'public.address_book_lists'::regclass,
    'public.address_book_policies'::regclass,
    'public.address_book_policy_assignments'::regclass,
    'public.journaling_rules'::regclass,
    'public.journaling_envelopes'::regclass,
    'public.journaling_dead_letter'::regclass];
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V028 leaked schema CREATE';
  END IF;
  FOREACH v_table IN ARRAY v_tables LOOP
    v_visible := v_table = 'public.address_book_policy_assignments'::regclass;
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_class c WHERE c.oid = v_table AND c.relkind = 'r'
        AND c.relowner = current_user::regrole AND c.relrowsecurity AND c.relforcerowsecurity
        AND NOT pg_catalog.pg_has_role('setjoin_app',c.relowner,'MEMBER')
    ) OR (SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid = v_table) <> v_visible::integer
      OR (v_visible AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid = v_table
          AND polcmd = 'r' AND polpermissive AND polroles = ARRAY['setjoin_app'::regrole::oid]
          AND pg_catalog.pg_get_expr(polqual,polrelid) LIKE '%app.current_mailbox_id%'
          AND pg_catalog.pg_get_expr(polqual,polrelid) LIKE '%app.current_user_id%'
          AND pg_catalog.pg_get_expr(polqual,polrelid) LIKE '%app.current_tenant_id%'
      )) THEN
      RAISE EXCEPTION 'V028 invalid FORCE RLS on %', v_table;
    END IF;
    IF pg_catalog.has_table_privilege('public',v_table,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR pg_catalog.has_table_privilege('setjoin_app',v_table,'SELECT') <> v_visible
       OR pg_catalog.has_any_column_privilege('setjoin_app',v_table,'SELECT') <> v_visible
       OR pg_catalog.has_table_privilege('setjoin_app',v_table,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR pg_catalog.has_any_column_privilege('setjoin_app',v_table,'INSERT,UPDATE,REFERENCES')
       OR pg_catalog.has_table_privilege('setjoin_worker',v_table,'DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR NOT pg_catalog.has_table_privilege('setjoin_worker',v_table,'SELECT')
       OR NOT pg_catalog.has_table_privilege('setjoin_worker',v_table,'INSERT')
       OR pg_catalog.has_any_column_privilege('setjoin_worker',v_table,'UPDATE') <>
          (v_table NOT IN ('public.journaling_dead_letter'::regclass,'public.journaling_envelopes'::regclass)) THEN
      RAISE EXCEPTION 'V028 unexpected privileges on %', v_table;
    END IF;
  END LOOP;

  -- indkey is zero-based. Only leading key columns count, never INCLUDE.
  IF (SELECT count(*) FROM pg_catalog.pg_constraint c
      WHERE c.conrelid = ANY(v_tables) AND c.contype = 'f' AND c.conparentid = 0) <> 19
     OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_constraint c
       WHERE c.conrelid = ANY(v_tables) AND c.contype = 'f' AND c.conparentid = 0
         AND (NOT c.convalidated OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_index i
           JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
           JOIN pg_catalog.pg_am am ON am.oid = ic.relam
           WHERE i.indrelid = c.conrelid AND i.indisvalid AND i.indisready
             AND i.indpred IS NULL AND am.amname = 'btree'
             AND i.indnkeyatts >= cardinality(c.conkey)
             AND ARRAY(SELECT k.attnum FROM unnest(i.indkey) WITH ORDINALITY AS k(attnum,ord)
                       WHERE k.ord <= cardinality(c.conkey) ORDER BY k.ord) = c.conkey
         ))
     ) THEN
    RAISE EXCEPTION 'V028 requires validated foreign keys and full leading B-tree indexes';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger t
      WHERE t.tgrelid = 'public.address_book_policy_assignments'::regclass
        AND t.tgfoid = 'public.abp_owner_guard()'::regprocedure AND t.tgenabled = 'O'
        AND t.tgtype = 23 AND t.tgattr::text = '2 1 3' AND t.tgqual IS NULL
  ) THEN
    RAISE EXCEPTION 'V028 missing assignment owner guard';
  END IF;
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.ex13_policy_admin(text)'::regprocedure,false,false),
    ('public.ex13_policy_audit()'::regprocedure,false,false),
    ('public.accepted_domain_apply(text,bigint,text,bigint,boolean)'::regprocedure,true,true),
    ('public.accepted_domain_route(bigint,text,boolean)'::regprocedure,false,false),
    ('public.abp_owner_guard()'::regprocedure,false,true),
    ('public.abp_check_lists(public.address_book_policies)'::regprocedure,false,false),
    ('public.address_book_policy_apply(bigint,bigint,text,bigint,bigint,bigint,bigint[],boolean)'::regprocedure,true,true),
    ('public.address_book_policy_assign(bigint,bigint,bigint)'::regprocedure,true,true),
    ('public.address_book_policy_resolve(bigint)'::regprocedure,true,true),
    ('public.journaling_targets(bigint,bigint,bigint,text[])'::regprocedure,false,false),
    ('public.journaling_rule_apply(bigint,bigint,text,bigint,bigint,bigint,text,boolean)'::regprocedure,true,true),
    ('public.journaling_retry(bigint,uuid,integer,text,bigint,bytea)'::regprocedure,false,false),
    ('public.journaling_failure(bigint,bigint,bigint,uuid,bigint,bigint,text,text,text,text[],bytea,boolean,text)'::regprocedure,false,false)
  ) AS expected(fn,app_entry,security_definer) LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid = v_fn.fn
        AND p.prosecdef = v_fn.security_definer AND p.proowner = 'setjoin_worker'::regrole
        AND 'search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig)
        AND (NOT v_fn.app_entry OR EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc'))
        AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE') = v_fn.app_entry
        AND pg_catalog.has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
    ) THEN
      RAISE EXCEPTION 'V028 unexpected owner, settings or privileges for %', v_fn.fn;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (28);

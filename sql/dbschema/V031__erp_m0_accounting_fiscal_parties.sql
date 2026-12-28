-- ERP M0 (#1937, #1938, #1939, ARCH-049). Runner owns the transaction.
-- Shared migration gate and the V019 operator gate, in the same order.
DO $preflight$
BEGIN
  IF current_user <> session_user OR (current_user <> 'setjoin_owner' AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V031 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V031 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30] THEN
    RAISE EXCEPTION 'V031 requires the V030 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                    AND rolbypassrls AND NOT rolsuper)
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','USAGE')
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','SET')
     OR pg_catalog.pg_has_role('setjoin_worker','setjoin_owner','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_worker','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_owner','MEMBER')
     OR pg_catalog.has_database_privilege('setjoin_app',current_database(),'CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V031 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

SELECT pg_catalog.set_config('search_path','public',true);

CREATE TABLE public.erp_accounts (
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  account_id bigserial NOT NULL,
  code text NOT NULL CHECK (btrim(code) <> ''),
  name text NOT NULL CHECK (btrim(name) <> ''),
  account_type text NOT NULL CHECK (account_type IN ('asset','liability','equity','revenue','expense')),
  is_active boolean NOT NULL DEFAULT true,
  PRIMARY KEY (tenant_id, company_id, account_id),
  UNIQUE (tenant_id, company_id, code),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id)
);

CREATE TABLE public.erp_journals (
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  journal_id bigserial NOT NULL,
  code text NOT NULL CHECK (btrim(code) <> ''),
  name text NOT NULL CHECK (btrim(name) <> ''),
  journal_kind text NOT NULL CHECK (journal_kind IN ('sales','purchase','bank','cash','general','tax')),
  PRIMARY KEY (tenant_id, company_id, journal_id),
  UNIQUE (tenant_id, company_id, code),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id)
);

CREATE TABLE public.erp_fiscal_periods (
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  period_id bigserial NOT NULL,
  code text NOT NULL CHECK (btrim(code) <> ''),
  start_date date NOT NULL CHECK (isfinite(start_date)),
  end_date date NOT NULL CHECK (isfinite(end_date) AND end_date >= start_date),
  state text NOT NULL DEFAULT 'open' CHECK (state IN ('open','closing','closed')),
  reopened_reason text CHECK (reopened_reason ~ '[^[:space:]]'),
  PRIMARY KEY (tenant_id, company_id, period_id),
  UNIQUE (tenant_id, company_id, code),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id)
);

CREATE TABLE public.erp_parties (
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  party_id bigserial NOT NULL,
  code text NOT NULL CHECK (btrim(code) <> ''),
  legal_name text NOT NULL CHECK (btrim(legal_name) <> ''),
  tax_id text,
  is_customer boolean NOT NULL,
  is_vendor boolean NOT NULL,
  currency_code text NOT NULL CHECK (currency_code COLLATE "C" ~ '^[A-Z]{3}$'),
  is_active boolean NOT NULL DEFAULT true,
  PRIMARY KEY (tenant_id, company_id, party_id),
  UNIQUE (tenant_id, company_id, code),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id)
);

CREATE TABLE public.erp_sequences (
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  series_key text NOT NULL CHECK (btrim(series_key) <> ''),
  prefix text NOT NULL DEFAULT '',
  next_value bigint NOT NULL DEFAULT 1 CHECK (next_value >= 1),
  padding int NOT NULL DEFAULT 6 CHECK (padding BETWEEN 1 AND 12),
  PRIMARY KEY (tenant_id, company_id, series_key),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id)
);

CREATE TABLE public.erp_journal_entries (
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  entry_id bigserial NOT NULL,
  journal_id bigint NOT NULL,
  period_id bigint NOT NULL,
  entry_number text NOT NULL CHECK (btrim(entry_number) <> ''),
  posting_date date NOT NULL,
  currency_code text NOT NULL CHECK (currency_code COLLATE "C" ~ '^[A-Z]{3}$'),
  state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','posted','reversed')),
  reversal_of_entry_id bigint,
  created_by bigint NOT NULL,
  posted_at timestamptz,
  CHECK ((state = 'draft') = (posted_at IS NULL)),
  CHECK (reversal_of_entry_id <> entry_id),
  PRIMARY KEY (tenant_id, company_id, entry_id),
  UNIQUE (tenant_id, company_id, entry_number),
  UNIQUE (tenant_id, company_id, reversal_of_entry_id),
  FOREIGN KEY (tenant_id, company_id, journal_id) REFERENCES public.erp_journals(tenant_id, company_id, journal_id),
  FOREIGN KEY (tenant_id, company_id, period_id) REFERENCES public.erp_fiscal_periods(tenant_id, company_id, period_id),
  FOREIGN KEY (tenant_id, company_id, reversal_of_entry_id) REFERENCES public.erp_journal_entries(tenant_id, company_id, entry_id),
  FOREIGN KEY (created_by, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_entry_journal_idx ON public.erp_journal_entries (tenant_id, company_id, journal_id);
CREATE INDEX erp_entry_period_idx ON public.erp_journal_entries (tenant_id, company_id, period_id);
CREATE INDEX erp_entry_creator_idx ON public.erp_journal_entries (created_by, tenant_id);

CREATE TABLE public.erp_journal_lines (
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  line_id bigserial NOT NULL,
  entry_id bigint NOT NULL,
  account_id bigint NOT NULL,
  party_id bigint,
  debit_minor bigint NOT NULL DEFAULT 0 CHECK (debit_minor >= 0),
  credit_minor bigint NOT NULL DEFAULT 0 CHECK (credit_minor >= 0),
  CHECK ((debit_minor > 0) <> (credit_minor > 0)),
  PRIMARY KEY (tenant_id, company_id, line_id),
  FOREIGN KEY (tenant_id, company_id, entry_id) REFERENCES public.erp_journal_entries(tenant_id, company_id, entry_id),
  FOREIGN KEY (tenant_id, company_id, account_id) REFERENCES public.erp_accounts(tenant_id, company_id, account_id),
  FOREIGN KEY (tenant_id, company_id, party_id) REFERENCES public.erp_parties(tenant_id, company_id, party_id)
);
CREATE INDEX erp_line_entry_idx ON public.erp_journal_lines (tenant_id, company_id, entry_id);
CREATE INDEX erp_line_account_idx ON public.erp_journal_lines (tenant_id, company_id, account_id);
CREATE INDEX erp_line_party_idx ON public.erp_journal_lines (tenant_id, company_id, party_id);

ALTER TABLE public.erp_accounts OWNER TO setjoin_owner;
ALTER TABLE public.erp_journals OWNER TO setjoin_owner;
ALTER TABLE public.erp_fiscal_periods OWNER TO setjoin_owner;
ALTER TABLE public.erp_parties OWNER TO setjoin_owner;
ALTER TABLE public.erp_sequences OWNER TO setjoin_owner;
ALTER TABLE public.erp_journal_entries OWNER TO setjoin_owner;
ALTER TABLE public.erp_journal_lines OWNER TO setjoin_owner;
ALTER TABLE public.erp_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_journals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_fiscal_periods ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_parties ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_sequences ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_journal_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_journal_lines ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_journals FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_fiscal_periods FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_parties FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_sequences FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_journal_entries FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_journal_lines FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.erp_accounts FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_journals FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_fiscal_periods FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_parties FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_sequences FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_journal_entries FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_journal_lines FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_accounts_account_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_journals_journal_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_fiscal_periods_period_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_parties_party_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_journal_entries_entry_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_journal_lines_line_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT ON TABLE public.erp_accounts TO setjoin_app;
GRANT SELECT ON TABLE public.erp_journals TO setjoin_app;
GRANT SELECT ON TABLE public.erp_fiscal_periods TO setjoin_app;
GRANT SELECT ON TABLE public.erp_parties TO setjoin_app;
GRANT SELECT ON TABLE public.erp_sequences TO setjoin_app;
GRANT SELECT ON TABLE public.erp_journal_entries TO setjoin_app;
GRANT SELECT ON TABLE public.erp_journal_lines TO setjoin_app;
GRANT SELECT, INSERT (tenant_id,company_id,code,name,account_type) ON TABLE public.erp_accounts TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,code,name,journal_kind) ON TABLE public.erp_journals TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,code,start_date,end_date), UPDATE (state,reopened_reason) ON TABLE public.erp_fiscal_periods TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,code,legal_name,tax_id,is_customer,is_vendor,currency_code) ON TABLE public.erp_parties TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,series_key,prefix,next_value,padding), UPDATE (next_value) ON TABLE public.erp_sequences TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,journal_id,period_id,entry_number,posting_date,currency_code,reversal_of_entry_id,created_by), UPDATE (state,posted_at) ON TABLE public.erp_journal_entries TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,entry_id,account_id,party_id,debit_minor,credit_minor) ON TABLE public.erp_journal_lines TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_accounts_account_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_journals_journal_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_fiscal_periods_period_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_parties_party_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_journal_entries_entry_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_journal_lines_line_id_seq TO setjoin_worker;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- ERP M0 (#1937, #1938, #1939). Private writers run inside the worker-owned entry points.
-- Lock live authority against V030 revocation, user suspension and feature shutdown.
CREATE OR REPLACE FUNCTION public.erp_accounting_member(
  p_tenant_id bigint, p_company_id bigint, p_admin_only boolean DEFAULT false
) RETURNS public.erp_company_memberships LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships%ROWTYPE;
BEGIN
  IF p_tenant_id IS DISTINCT FROM nullif(current_setting('app.current_tenant_id',true),'')::bigint
     OR p_company_id IS DISTINCT FROM nullif(current_setting('app.current_company_id',true),'')::bigint
     OR (public.erp_current_company_roles() && ARRAY['accountant','company_admin']) IS NOT TRUE THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  SELECT m.* INTO v_member
    FROM public.erp_companies c
    JOIN public.erp_tenant_settings s USING (tenant_id)
    JOIN public.erp_company_memberships m USING (tenant_id,company_id)
    JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.tenant_id
    WHERE c.tenant_id=p_tenant_id AND c.company_id=p_company_id AND s.erp_enabled AND c.is_active
      AND m.user_id=nullif(current_setting('app.current_user_id',true),'')::bigint AND u.enabled
      AND m.revoked_at IS NULL
      AND (m.role_key='company_admin' OR (m.role_key='accountant' AND NOT p_admin_only))
    ORDER BY m.role_key LIMIT 1 FOR SHARE OF c,s,m,u;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  RETURN v_member;
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_accounting_event(
  p_member public.erp_company_memberships, p_event text, p_type text, p_id bigint, p_details jsonb
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  PERFORM public.audit_write(p_member.user_id,'erp.' || p_event,p_type,p_id,NULL,
    p_details || jsonb_build_object('tenant_id',p_member.tenant_id,'company_id',p_member.company_id),
    NULL,NULL,'core');
  PERFORM public.app_notify('erp:' || p_member.tenant_id || ':' || p_member.company_id,
    jsonb_build_object('event',p_event,'id',p_id)::text);
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_account_create(
  p_tenant_id bigint, p_company_id bigint, p_code text, p_name text, p_account_type text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id);
  v_id bigint;
BEGIN
  INSERT INTO public.erp_accounts (tenant_id,company_id,code,name,account_type)
    VALUES (v_member.tenant_id,v_member.company_id,p_code,p_name,p_account_type)
    RETURNING account_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'account.create','erp_account',v_id,
    jsonb_build_object('code',p_code,'account_type',p_account_type));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_journal_create(
  p_tenant_id bigint, p_company_id bigint, p_code text, p_name text, p_journal_kind text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id);
  v_id bigint;
BEGIN
  INSERT INTO public.erp_journals (tenant_id,company_id,code,name,journal_kind)
    VALUES (v_member.tenant_id,v_member.company_id,p_code,p_name,p_journal_kind)
    RETURNING journal_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'journal.create','erp_journal',v_id,
    jsonb_build_object('code',p_code,'journal_kind',p_journal_kind));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_party_create(
  p_tenant_id bigint, p_company_id bigint, p_code text, p_legal_name text, p_tax_id text,
  p_is_customer boolean, p_is_vendor boolean, p_currency_code text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id);
  v_id bigint;
BEGIN
  INSERT INTO public.erp_parties (tenant_id,company_id,code,legal_name,tax_id,is_customer,is_vendor,currency_code)
    VALUES (v_member.tenant_id,v_member.company_id,p_code,p_legal_name,p_tax_id,p_is_customer,p_is_vendor,p_currency_code)
    RETURNING party_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'party.create','erp_party',v_id,
    jsonb_build_object('code',p_code,'is_customer',p_is_customer,'is_vendor',p_is_vendor));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_sequence_next(
  p_tenant_id bigint, p_company_id bigint, p_series_key text
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id);
  v_number text;
BEGIN
  INSERT INTO public.erp_sequences (tenant_id,company_id,series_key)
    VALUES (v_member.tenant_id,v_member.company_id,p_series_key)
    ON CONFLICT (tenant_id,company_id,series_key) DO NOTHING;
  -- lpad truncates over-width values. Padding is a minimum, never a ceiling.
  UPDATE public.erp_sequences SET next_value = next_value + 1
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND series_key=p_series_key
    RETURNING prefix || lpad((next_value-1)::text,greatest(padding,length((next_value-1)::text)),'0')
    INTO STRICT v_number;
  PERFORM public.erp_accounting_event(v_member,'sequence.next','erp_company',v_member.company_id,
    jsonb_build_object('series_key',p_series_key,'number',v_number));
  RETURN v_number;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_fiscal_period_transition(
  p_tenant_id bigint, p_company_id bigint, p_period_id bigint, p_state text, p_reason text DEFAULT NULL
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id,p_state='open');
  v_previous text;
BEGIN
  SELECT state INTO v_previous FROM public.erp_fiscal_periods
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND period_id=p_period_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  IF (v_previous='open' AND p_state='closing' OR v_previous='closing' AND p_state='closed'
      OR v_previous='closed' AND p_state='open' AND p_reason ~ '[^[:space:]]') IS NOT TRUE THEN
    RAISE EXCEPTION 'Invalid fiscal transition' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  UPDATE public.erp_fiscal_periods SET state=p_state,
      reopened_reason=CASE WHEN p_state='open' THEN p_reason ELSE reopened_reason END
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND period_id=p_period_id
      AND state=v_previous;
  PERFORM public.erp_accounting_event(v_member,'fiscal_period.transition','erp_fiscal_period',p_period_id,
    jsonb_build_object('from',v_previous,'state',p_state,'reason',p_reason));
END;
$$;

-- Serialize line changes with posting. An existing line cannot be moved to another entry.
CREATE OR REPLACE FUNCTION public.erp_journal_line_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_line public.erp_journal_lines%ROWTYPE;
BEGIN
  IF TG_OP='UPDATE' AND (OLD.tenant_id,OLD.company_id,OLD.entry_id)
      IS DISTINCT FROM (NEW.tenant_id,NEW.company_id,NEW.entry_id) THEN
    RAISE EXCEPTION 'Cannot move a journal line' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  IF TG_OP='DELETE' THEN
    v_line := OLD;
  ELSE
    v_line := NEW;
  END IF;
  PERFORM 1 FROM public.erp_journal_entries
    WHERE tenant_id=v_line.tenant_id AND company_id=v_line.company_id AND entry_id=v_line.entry_id
      AND state='draft' FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  RETURN v_line;
END;
$$;

-- Both posting paths must pass this transition. SUM(bigint) accumulates exactly
-- in numeric. Reject totals outside the bigint contract instead of rounding.
CREATE OR REPLACE FUNCTION public.erp_journal_entry_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_debit bigint;
  v_credit bigint;
BEGIN
  IF TG_OP='INSERT' AND NEW.state='draft' THEN
    RETURN NEW;
  ELSIF TG_OP='DELETE' AND OLD.state='draft' THEN
    RETURN OLD;
  ELSIF TG_OP='UPDATE' AND OLD.state='draft' AND NEW.state='posted'
      AND (to_jsonb(NEW) - 'state' - 'posted_at') = (to_jsonb(OLD) - 'state' - 'posted_at') THEN
    PERFORM 1 FROM public.erp_fiscal_periods
      WHERE tenant_id=NEW.tenant_id AND company_id=NEW.company_id AND period_id=NEW.period_id
        AND state='open' AND NEW.posting_date BETWEEN start_date AND end_date FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Posting requires an open period' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
    END IF;
    SELECT sum(debit_minor)::bigint, sum(credit_minor)::bigint INTO v_debit,v_credit
      FROM public.erp_journal_lines
      WHERE tenant_id=NEW.tenant_id AND company_id=NEW.company_id AND entry_id=NEW.entry_id;
    IF v_debit IS NULL OR v_debit <= 0 OR v_debit <> v_credit THEN
      RAISE EXCEPTION 'Unbalanced journal entry' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
    END IF;
    RETURN NEW;
  ELSIF TG_OP='UPDATE' AND OLD.state='posted' AND NEW.state='reversed'
      AND OLD.reversal_of_entry_id IS NULL AND to_jsonb(NEW) - 'state' = to_jsonb(OLD) - 'state'
      AND EXISTS (SELECT 1 FROM public.erp_journal_entries
        WHERE tenant_id=OLD.tenant_id AND company_id=OLD.company_id
          AND reversal_of_entry_id=OLD.entry_id AND state='posted') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

-- Never accept caller-provided lines, currency or journal on a reversal.
CREATE OR REPLACE FUNCTION public.erp_book_entry(
  p_member public.erp_company_memberships, p_journal_id bigint, p_period_id bigint,
  p_posting_date date, p_currency_code text, p_lines jsonb, p_original bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_journal bigint := p_journal_id;
  v_currency text := p_currency_code;
  v_entry bigint;
  v_number text;
  v_count bigint;
  v_event text := 'journal_entry.post';
BEGIN
  IF p_original IS NOT NULL THEN
    SELECT journal_id,currency_code INTO v_journal,v_currency FROM public.erp_journal_entries
      WHERE tenant_id=p_member.tenant_id AND company_id=p_member.company_id AND entry_id=p_original
        AND state='posted' AND reversal_of_entry_id IS NULL FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
    END IF;
    v_event := 'journal_entry.reverse';
  ELSIF jsonb_typeof(p_lines) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'Expected journal lines' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;

  -- Take the period lock before numbering and its chained audit write.
  PERFORM 1 FROM public.erp_fiscal_periods
    WHERE tenant_id=p_member.tenant_id AND company_id=p_member.company_id AND period_id=p_period_id FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  v_number := public.erp_sequence_next(p_member.tenant_id,p_member.company_id,'journal');
  INSERT INTO public.erp_journal_entries
    (tenant_id,company_id,journal_id,period_id,entry_number,posting_date,currency_code,reversal_of_entry_id,created_by)
    VALUES (p_member.tenant_id,p_member.company_id,v_journal,p_period_id,v_number,p_posting_date,
            v_currency,p_original,p_member.user_id)
    RETURNING entry_id INTO v_entry;
  IF p_original IS NULL THEN
    INSERT INTO public.erp_journal_lines (tenant_id,company_id,entry_id,account_id,party_id,debit_minor,credit_minor)
      SELECT p_member.tenant_id,p_member.company_id,v_entry,l.account_id,l.party_id,
             coalesce(l.debit_minor,0),coalesce(l.credit_minor,0)
      FROM jsonb_to_recordset(p_lines) AS l(account_id bigint,party_id bigint,debit_minor bigint,credit_minor bigint)
      JOIN public.erp_accounts a ON a.tenant_id=p_member.tenant_id AND a.company_id=p_member.company_id
        AND a.account_id=l.account_id AND a.is_active
      LEFT JOIN public.erp_parties p ON p.tenant_id=p_member.tenant_id AND p.company_id=p_member.company_id
        AND p.party_id=l.party_id AND p.is_active
      WHERE l.party_id IS NULL OR p.party_id IS NOT NULL;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    IF v_count <> jsonb_array_length(p_lines) THEN
      RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
    END IF;
  ELSE
    INSERT INTO public.erp_journal_lines (tenant_id,company_id,entry_id,account_id,party_id,debit_minor,credit_minor)
      SELECT tenant_id,company_id,v_entry,account_id,party_id,credit_minor,debit_minor
      FROM public.erp_journal_lines
      WHERE tenant_id=p_member.tenant_id AND company_id=p_member.company_id AND entry_id=p_original;
  END IF;

  UPDATE public.erp_journal_entries SET state='posted',posted_at=clock_timestamp()
    WHERE tenant_id=p_member.tenant_id AND company_id=p_member.company_id AND entry_id=v_entry AND state='draft';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  IF p_original IS NOT NULL THEN
    UPDATE public.erp_journal_entries SET state='reversed'
      WHERE tenant_id=p_member.tenant_id AND company_id=p_member.company_id AND entry_id=p_original AND state='posted';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
    END IF;
  END IF;
  PERFORM public.erp_accounting_event(p_member,v_event,'erp_journal_entry',v_entry,
    jsonb_build_object('number',v_number,'period_id',p_period_id,'posting_date',p_posting_date,
                       'journal_id',v_journal,'currency_code',v_currency,'reversal_of_entry_id',p_original));
  RETURN v_entry;
EXCEPTION WHEN foreign_key_violation THEN
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_journal_entry_post(
  p_tenant_id bigint, p_company_id bigint, p_journal_id bigint, p_period_id bigint,
  p_posting_date date, p_currency_code text, p_lines jsonb
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id);
BEGIN
  RETURN public.erp_book_entry(v_member,p_journal_id,p_period_id,p_posting_date,p_currency_code,p_lines,NULL);
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_journal_entry_reverse(
  p_tenant_id bigint, p_company_id bigint, p_entry_id bigint, p_period_id bigint, p_posting_date date
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id);
BEGIN
  RETURN public.erp_book_entry(v_member,NULL,p_period_id,p_posting_date,NULL,NULL,p_entry_id);
END;
$$;

ALTER FUNCTION public.erp_accounting_member(bigint,bigint,boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_accounting_event(public.erp_company_memberships,text,text,bigint,jsonb) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_account_create(bigint,bigint,text,text,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_journal_create(bigint,bigint,text,text,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_party_create(bigint,bigint,text,text,text,boolean,boolean,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_sequence_next(bigint,bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_fiscal_period_transition(bigint,bigint,bigint,text,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_journal_line_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_journal_entry_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_book_entry(public.erp_company_memberships,bigint,bigint,date,text,jsonb,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_journal_entry_post(bigint,bigint,bigint,bigint,date,text,jsonb) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_journal_entry_reverse(bigint,bigint,bigint,bigint,date) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.erp_accounting_member(bigint,bigint,boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_accounting_event(public.erp_company_memberships,text,text,bigint,jsonb) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_account_create(bigint,bigint,text,text,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_journal_create(bigint,bigint,text,text,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_party_create(bigint,bigint,text,text,text,boolean,boolean,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_sequence_next(bigint,bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_fiscal_period_transition(bigint,bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_journal_line_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_journal_entry_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_book_entry(public.erp_company_memberships,bigint,bigint,date,text,jsonb,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_journal_entry_post(bigint,bigint,bigint,bigint,date,text,jsonb) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_journal_entry_reverse(bigint,bigint,bigint,bigint,date) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_account_create(bigint,bigint,text,text,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_journal_create(bigint,bigint,text,text,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_party_create(bigint,bigint,text,text,text,boolean,boolean,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_sequence_next(bigint,bigint,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_fiscal_period_transition(bigint,bigint,bigint,text,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_journal_entry_post(bigint,bigint,bigint,bigint,date,text,jsonb) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_journal_entry_reverse(bigint,bigint,bigint,bigint,date) TO setjoin_app;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

CREATE TRIGGER erp_journal_entry_guard BEFORE INSERT OR UPDATE OR DELETE ON public.erp_journal_entries
  FOR EACH ROW EXECUTE FUNCTION public.erp_journal_entry_guard();
CREATE TRIGGER erp_journal_line_guard BEFORE INSERT OR UPDATE OR DELETE ON public.erp_journal_lines
  FOR EACH ROW EXECUTE FUNCTION public.erp_journal_line_guard();

CREATE POLICY erp_accounts_read ON public.erp_accounts FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_journals_read ON public.erp_journals FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_fiscal_periods_read ON public.erp_fiscal_periods FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_parties_read ON public.erp_parties FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_sequences_read ON public.erp_sequences FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_journal_entries_read ON public.erp_journal_entries FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_journal_lines_read ON public.erp_journal_lines FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);

DO $postcondition$
DECLARE
  v_table regclass;
  v_fn record;
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE') THEN
    RAISE EXCEPTION 'V031 unexpected schema grants';
  END IF;
  FOREACH v_table IN ARRAY ARRAY[
    'public.erp_accounts_account_id_seq'::regclass,
    'public.erp_journals_journal_id_seq'::regclass,
    'public.erp_fiscal_periods_period_id_seq'::regclass,
    'public.erp_parties_party_id_seq'::regclass,
    'public.erp_journal_entries_entry_id_seq'::regclass,
    'public.erp_journal_lines_line_id_seq'::regclass
  ] LOOP
    IF pg_catalog.has_sequence_privilege('setjoin_app',v_table,'USAGE,SELECT,UPDATE')
       OR NOT pg_catalog.has_sequence_privilege('setjoin_worker',v_table,'USAGE') THEN
      RAISE EXCEPTION 'V031 unexpected sequence grants on %', v_table;
    END IF;
  END LOOP;
  FOREACH v_table IN ARRAY ARRAY[
    'public.erp_accounts'::regclass,
    'public.erp_journals'::regclass,
    'public.erp_fiscal_periods'::regclass,
    'public.erp_parties'::regclass,
    'public.erp_sequences'::regclass,
    'public.erp_journal_entries'::regclass,
    'public.erp_journal_lines'::regclass
  ] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid=v_table AND relrowsecurity
                   AND relforcerowsecurity AND relowner='setjoin_owner'::regrole)
       OR (SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid=v_table) <> 1
       OR pg_catalog.has_table_privilege('public',v_table,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR pg_catalog.has_table_privilege('setjoin_worker',v_table,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
       OR NOT pg_catalog.has_table_privilege('setjoin_app',v_table,'SELECT')
       OR pg_catalog.has_any_column_privilege('setjoin_app',v_table,'INSERT,UPDATE,REFERENCES')
       OR pg_catalog.has_table_privilege('setjoin_app',v_table,'DELETE,TRUNCATE,TRIGGER') THEN
      RAISE EXCEPTION 'V031 unexpected policy or privileges on %', v_table;
    END IF;
  END LOOP;
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.erp_accounting_member(bigint,bigint,boolean)'::regprocedure,false),
    ('public.erp_accounting_event(public.erp_company_memberships,text,text,bigint,jsonb)'::regprocedure,false),
    ('public.erp_account_create(bigint,bigint,text,text,text)'::regprocedure,true),
    ('public.erp_journal_create(bigint,bigint,text,text,text)'::regprocedure,true),
    ('public.erp_party_create(bigint,bigint,text,text,text,boolean,boolean,text)'::regprocedure,true),
    ('public.erp_sequence_next(bigint,bigint,text)'::regprocedure,true),
    ('public.erp_fiscal_period_transition(bigint,bigint,bigint,text,text)'::regprocedure,true),
    ('public.erp_journal_line_guard()'::regprocedure,false),
    ('public.erp_journal_entry_guard()'::regprocedure,false),
    ('public.erp_book_entry(public.erp_company_memberships,bigint,bigint,date,text,jsonb,bigint)'::regprocedure,false),
    ('public.erp_journal_entry_post(bigint,bigint,bigint,bigint,date,text,jsonb)'::regprocedure,true),
    ('public.erp_journal_entry_reverse(bigint,bigint,bigint,bigint,date)'::regprocedure,true)
  ) AS expected(fn,app_entry) LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=v_fn.fn AND p.proowner='setjoin_worker'::regrole
        AND p.prosecdef=v_fn.app_entry AND 'search_path=pg_catalog, public, pg_temp'=ANY(p.proconfig)
        AND EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc')
        AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE')=v_fn.app_entry
    ) THEN
      RAISE EXCEPTION 'V031 unexpected function authority for %', v_fn.fn;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (31);

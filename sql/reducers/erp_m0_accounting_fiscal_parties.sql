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

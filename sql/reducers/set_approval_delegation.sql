-- Worker-owned under V286 FORCE RLS. Serialize even the first set and a
-- clear with no existing delegation by locking the authenticated user.
CREATE OR REPLACE FUNCTION set_approval_delegation(
  p_user_id bigint, p_delegate_user_id bigint,
  p_starts_at timestamptz DEFAULT NULL, p_ends_at timestamptz DEFAULT NULL
) RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_domain_id bigint;
  v_revision bigint;
  v_before jsonb;
  v_after jsonb;
BEGIN
  IF p_user_id IS NULL OR (NOT public.rls_caller_is_privileged()
     AND p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'approval delegation forbidden' USING ERRCODE = '42501';
  END IF;
  SELECT domain_id INTO v_domain_id FROM public.users WHERE id = p_user_id AND enabled FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval delegation forbidden' USING ERRCODE = '42501';
  END IF;
  IF p_delegate_user_id IS NOT NULL THEN
    IF p_starts_at IS NULL OR p_ends_at IS NULL OR p_ends_at <= p_starts_at THEN
      RAISE EXCEPTION 'approval delegation end must be after start'
        USING ERRCODE = 'BZ119', HINT = jsonb_build_object('type', 'delegation_date_range',
              'starts_at', p_starts_at, 'ends_at', p_ends_at)::text;
    END IF;
    IF p_delegate_user_id = p_user_id THEN
      RAISE EXCEPTION 'cannot delegate approvals to yourself'
        USING ERRCODE = 'BZ119', HINT = '{"type":"delegate_invalid"}';
    END IF;
  END IF;

  SELECT jsonb_build_object('delegate_user_id', delegate_user_id, 'starts_at', starts_at, 'ends_at', ends_at)
    INTO v_before FROM public.approval_delegations
   WHERE delegator_user_id = p_user_id ORDER BY created_at DESC, id DESC LIMIT 1;
  DELETE FROM public.approval_delegations WHERE delegator_user_id = p_user_id;
  IF p_delegate_user_id IS NOT NULL THEN
    INSERT INTO public.approval_delegations (delegator_user_id, delegate_user_id, starts_at, ends_at)
    SELECT p_user_id, u.id, p_starts_at, p_ends_at FROM public.users u
     WHERE u.id = p_delegate_user_id AND u.domain_id = v_domain_id AND u.enabled
    RETURNING jsonb_build_object('delegate_user_id', delegate_user_id, 'starts_at', starts_at, 'ends_at', ends_at)
         INTO v_after;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'delegate not found in your organization'
        USING ERRCODE = 'BZ119', HINT = '{"type":"delegate_invalid"}';
    END IF;
  END IF;
  UPDATE public.users SET approval_delegation_revision = approval_delegation_revision + 1
   WHERE id = p_user_id AND domain_id = v_domain_id AND enabled
  RETURNING approval_delegation_revision INTO STRICT v_revision;
  PERFORM public.audit_write(p_user_id,
    CASE WHEN p_delegate_user_id IS NULL THEN 'approval_delegation_clear' ELSE 'approval_delegation_set' END,
    'approval_delegation', p_user_id, v_before, v_after, NULL, NULL, 'core');
  PERFORM public.app_notify('approval_delegation_changed',
    json_build_object('user_id', p_user_id, 'revision', v_revision, 'active', p_delegate_user_id IS NOT NULL)::text);
END;
$$;
SELECT public.apply_worker_ownership('public.set_approval_delegation(bigint,bigint,timestamptz,timestamptz)'::regprocedure);

-- Both free/busy entry points bind the caller before inspecting any target.
CREATE OR REPLACE FUNCTION public.calendar_availability_caller(p_mailbox_id bigint)
RETURNS bigint LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_viewer bigint;
BEGIN
  IF NOT public.rls_caller_is_privileged() AND public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  SELECT u.id INTO v_viewer FROM public.account_scope(p_mailbox_id) a
    JOIN public.mailboxes m ON m.id = a.mailbox_id AND m.user_id = a.user_id
    JOIN public.users u ON u.id = a.user_id
   WHERE m.id = p_mailbox_id AND m.type = 'personal' AND m.is_primary AND m.enabled AND u.enabled
     AND NOT public.is_guest_account(u.id)
     AND public.mailbox_lifecycle_access_allowed(m.id)
     AND public.check_user_app_entitlement(u.id, 'calendar');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Calendar not found' USING ERRCODE = 'BZ001';
  END IF;
  IF NOT public.rls_caller_is_privileged()
     AND v_viewer IS DISTINCT FROM nullif(current_setting('app.current_user_id',true), '')::bigint THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;
  RETURN v_viewer;
END;
$$;

REVOKE ALL ON FUNCTION public.calendar_availability_caller(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.calendar_availability_caller(bigint) TO setjoin_worker;

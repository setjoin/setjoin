CREATE OR REPLACE FUNCTION public.mail_policy_write_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_actor bigint;
BEGIN
  IF TG_OP = 'INSERT' THEN
    -- Accept the paired V035 defaults and legacy inserts that enable both.
    -- Mixed policies still require an authorized policy update.
    IF NEW.delegated_sent_policy = 'both'
       AND NEW.message_copy_for_sent_as_enabled = NEW.message_copy_for_send_on_behalf_enabled THEN
      RETURN NEW;
    END IF;

    RAISE EXCEPTION
      'mailboxes must be created with the default Sent policy'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.delegated_sent_policy
       IS NOT DISTINCT FROM OLD.delegated_sent_policy
     AND NEW.message_copy_for_sent_as_enabled IS NOT DISTINCT FROM OLD.message_copy_for_sent_as_enabled
     AND NEW.message_copy_for_send_on_behalf_enabled IS NOT DISTINCT FROM OLD.message_copy_for_send_on_behalf_enabled
  THEN
    RETURN NEW;
  END IF;

  IF current_user <> 'setjoin_worker'
     OR NOT public.rls_caller_is_privileged()
  THEN
    RAISE EXCEPTION 'administrator policy command required'
      USING ERRCODE = '42501';
  END IF;

  v_actor := NULLIF(
    current_setting('app.mail_policy_actor', true),
    ''
  )::bigint;

  IF v_actor IS NULL OR v_actor IS DISTINCT FROM NULLIF(current_setting('app.current_user_id',true),'')::bigint
     OR public.mail_delegation_admin_allowed(
       v_actor, OLD.id
     ) IS DISTINCT FROM TRUE
     OR NEW.id IS DISTINCT FROM OLD.id
     OR NEW.domain_id IS DISTINCT FROM OLD.domain_id
  THEN
    RAISE EXCEPTION 'administrator policy command required'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_policy_write_guard() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_policy_write_guard() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_policy_write_guard() TO setjoin_worker;

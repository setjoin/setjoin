CREATE OR REPLACE FUNCTION public.mail_grant_instance_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.grant_instance := gen_random_uuid();
    RETURN NEW;
  END IF;

  IF NEW.grant_instance IS DISTINCT FROM OLD.grant_instance
     OR NEW.mailbox_id IS DISTINCT FROM OLD.mailbox_id
     OR NEW.user_id IS DISTINCT FROM OLD.user_id
     OR NEW.permission IS DISTINCT FROM OLD.permission
  THEN
    RAISE EXCEPTION 'delegate grant identity is immutable'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_grant_instance_guard() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_grant_instance_guard() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_grant_instance_guard() TO setjoin_worker;

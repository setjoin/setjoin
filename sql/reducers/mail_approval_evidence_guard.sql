CREATE OR REPLACE FUNCTION public.mail_approval_evidence_guard() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public AS $$
BEGIN
  -- Application-role owner holds have no worker evidence. Reviewer and expiry
  -- transitions may change status but cannot replace a prepared submission.
  IF TG_OP='UPDATE' AND OLD.consumer_type='mail.external_send' AND OLD.payload ? 'evidence' THEN
    IF NEW.payload IS DISTINCT FROM OLD.payload OR NEW.requester_user_id IS DISTINCT FROM OLD.requester_user_id
        OR NEW.consumer_type IS DISTINCT FROM OLD.consumer_type THEN
      RAISE EXCEPTION 'Immutable submission evidence' USING ERRCODE='42501';
    END IF;
  ELSIF NEW.consumer_type='mail.external_send' AND NEW.payload ? 'evidence'
      AND NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'Worker preparation required' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.mail_approval_evidence_guard() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.mail_approval_evidence_guard() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.mail_approval_evidence_guard() TO setjoin_worker;

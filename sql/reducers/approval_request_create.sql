-- Store the resolved assignment once. App callers submit as themselves.
-- Group moderation derives the domain from the group and has no internal
-- requester. Dedicated commands run through their existing worker authority.
CREATE OR REPLACE FUNCTION approval_request_create(
  p_consumer_type text,
  p_requester     bigint,
  p_subject       text,
  p_payload       jsonb,
  p_policy_id     bigint,
  p_approver_kind text,
  p_approver_ref  bigint,
  p_ttl_minutes   int,
  p_domain_id     bigint DEFAULT NULL
) RETURNS bigint AS $$
DECLARE
  v_id        bigint;
  v_domain_id bigint;
  v_actor bigint := NULLIF(current_setting('app.current_user_id', true), '')::bigint;
BEGIN
  SELECT domain_id INTO v_domain_id FROM public.users
   WHERE id = p_requester AND (id = v_actor OR public.rls_caller_is_privileged());

  INSERT INTO public.approval_requests(
    consumer_type, requester_user_id, subject, payload,
    policy_id, approver_kind, approver_ref, expires_at, domain_id
  )
  SELECT p_consumer_type, p_requester, p_subject, p_payload,
         p_policy_id, p_approver_kind, p_approver_ref,
         now() + make_interval(mins => p_ttl_minutes), COALESCE(p_domain_id, v_domain_id)
   WHERE public.rls_caller_is_privileged()
      OR ((public.approval_personal_consumer(p_consumer_type) OR current_user = 'setjoin_worker')
          AND p_requester = v_actor AND v_domain_id IS NOT NULL
          AND (p_domain_id IS NULL OR p_domain_id = v_domain_id OR current_user = 'setjoin_worker'))
      OR (p_consumer_type = 'mail.group_moderation' AND p_requester IS NULL
          AND p_approver_kind = 'user' AND p_approver_ref = v_actor AND p_domain_id IS NOT NULL)
  RETURNING id INTO v_id;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'approval requester forbidden' USING ERRCODE = '42501';
  END IF;

  PERFORM audit_write(
    p_requester,
    'approval_created',
    'approval_request',
    v_id,
    NULL,
    jsonb_build_object('consumer_type', p_consumer_type, 'subject', p_subject),
    NULL,
    NULL,
    'core'
  );

  PERFORM app_notify('approval_created',
    json_build_object('request_id', v_id, 'consumer_type', p_consumer_type)::text);

  RETURN v_id;
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER;

-- Typed F10 entry point. The worker-owned writer also owns state, audit and notification.
CREATE OR REPLACE FUNCTION public.rust_approval_policy_reorder(p_actor bigint, p_body jsonb, p_ip text)
RETURNS bigint LANGUAGE sql VOLATILE SECURITY INVOKER AS $$
  SELECT public.approval_policy_mutate(p_actor, 'reorder', NULL, p_body, p_ip);
$$;

-- Typed F10 entry point. The worker-owned writer also owns state, audit and notification.
CREATE OR REPLACE FUNCTION public.rust_approval_policy_delete(p_actor bigint, p_id bigint, p_ip text)
RETURNS bigint LANGUAGE sql VOLATILE SECURITY INVOKER AS $$
  SELECT public.approval_policy_mutate(p_actor, 'delete', p_id, NULL, p_ip);
$$;

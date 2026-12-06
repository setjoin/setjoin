-- AdminWriteTx binds the actor. Yield no row when the actor lacks the grant
-- or the typed switch route requires a registered key. The legacy feature
-- route also admits unknown keys under the registry’s observe-mode rules.
-- audit: EXEMPT delegates the write and mandatory core audit to feature_toggle_set
CREATE OR REPLACE FUNCTION public.admin_switch_update(
  p_actor bigint, p_key text, p_enabled boolean, p_ip text, p_reason text,
  p_require_registered boolean DEFAULT true
) RETURNS SETOF jsonb LANGUAGE sql VOLATILE SECURITY INVOKER AS $$
  SELECT public.feature_toggle_set(p_key, p_enabled, p_actor, NULLIF(p_ip,'')::inet, p_reason)
   WHERE public.admin_org_wide_grant(p_actor, ARRAY['system.config'])
     AND (NOT p_require_registered OR public.feature_registry_classify(p_key) = 'known');
$$;
REVOKE ALL ON FUNCTION public.admin_switch_update(bigint,text,boolean,text,text,boolean) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.admin_switch_update(bigint,text,boolean,text,text,boolean) TO setjoin_worker;

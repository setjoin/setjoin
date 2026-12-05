-- AdminWriteTx binds the actor. Yield no row when the actor lacks the grant
-- or the key is outside the installed registry, including in observe mode.
-- audit: EXEMPT delegates the write and mandatory core audit to feature_toggle_set
CREATE OR REPLACE FUNCTION public.admin_switch_update(
  p_actor bigint, p_key text, p_enabled boolean, p_ip text, p_reason text
) RETURNS SETOF jsonb LANGUAGE sql VOLATILE SECURITY INVOKER AS $$
  SELECT public.feature_toggle_set(p_key, p_enabled, p_actor, NULLIF(p_ip,'')::inet, p_reason)
   WHERE public.admin_org_wide_grant(p_actor, ARRAY['system.config'])
     AND public.feature_registry_classify(p_key) = 'known';
$$;
REVOKE ALL ON FUNCTION public.admin_switch_update(bigint,text,boolean,text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.admin_switch_update(bigint,text,boolean,text,text) TO setjoin_worker;

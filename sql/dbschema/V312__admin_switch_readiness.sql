-- Latest independent control-plane observations, safe to include in every switch audit.
-- Return only operator status, never Office qualification facts, URLs or credentials.
CREATE TABLE public.switch_sidecar_observations (
  name text PRIMARY KEY CHECK (name IN ('LiveKit','Egress','Valkey','FunASR')),
  status text NOT NULL CHECK (status IN ('ready','unavailable','unknown')),
  observed_at timestamptz NOT NULL
);
ALTER TABLE public.switch_sidecar_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.switch_sidecar_observations FORCE ROW LEVEL SECURITY;
REVOKE ALL ON public.switch_sidecar_observations FROM PUBLIC,setjoin_app;
GRANT SELECT,INSERT,UPDATE ON public.switch_sidecar_observations TO setjoin_worker;

CREATE OR REPLACE FUNCTION public.admin_switch_readiness() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT jsonb_object_agg(name, COALESCE(status,'unknown')) FROM (
    SELECT s.name, h.status
      FROM unnest(ARRAY['LiveKit','Egress','FunASR','Valkey']) s(name)
      LEFT JOIN public.switch_sidecar_observations h ON h.name=s.name
        AND h.observed_at BETWEEN statement_timestamp() - interval '3 minutes' AND statement_timestamp()
    UNION ALL
    SELECT 'Collabora',
      (SELECT CASE WHEN h.expires_at > statement_timestamp() THEN
                CASE WHEN h.state='healthy' AND h.capacity_state='available'
                     THEN 'ready' ELSE 'unavailable' END END
         FROM public.office_provider_policies p
         JOIN public.office_provider_health_observations h
           ON h.provider_id=p.provider_id AND h.provider_generation=p.generation
        WHERE p.removed_at IS NULL AND h.observed_at <= statement_timestamp()
          AND (p.provider_id='collabora' OR EXISTS (
            SELECT 1 FROM public.office_app_revisions r WHERE r.provider_id=p.provider_id
              AND r.app_id='collabora-code' AND r.state='active'))
        ORDER BY (p.route_state='active_for_scope') DESC,h.observed_at DESC,h.id DESC LIMIT 1)
  ) observed;
$$;
SELECT public.apply_worker_ownership('public.admin_switch_readiness()'::regprocedure);
REVOKE ALL ON FUNCTION public.admin_switch_readiness() FROM PUBLIC,setjoin_app;
GRANT EXECUTE ON FUNCTION public.admin_switch_readiness() TO setjoin_worker, setjoin_owner;
REVOKE ALL ON TABLE public.feature_toggles FROM PUBLIC, setjoin_app;
GRANT SELECT ON TABLE public.feature_toggles TO setjoin_app;
REVOKE ALL ON FUNCTION public.feature_toggle_set(text,boolean,bigint,inet,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.feature_toggle_set(text,boolean,bigint,inet,text) TO setjoin_worker;
INSERT INTO public.schema_migrations(version,applied_at) VALUES (312,now()) ON CONFLICT (version) DO NOTHING;

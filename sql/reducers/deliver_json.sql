-- Public inbound JSON wrapper for mail delivery.
CREATE OR REPLACE FUNCTION deliver_json(p_params JSONB) RETURNS BIGINT
LANGUAGE sql AS $$
  SELECT public.deliver_json_internal(p_params, NULL);
$$;

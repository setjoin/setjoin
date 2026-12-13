-- Check the entire effective policy. Updates merge a partial patch into the
-- locked row first, so condition keys cannot be validated against a caller's
-- choice of consumer. JSON object keys were checked for duplicates on input.
CREATE OR REPLACE FUNCTION public.approval_policy_valid(p_body jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER AS $$
DECLARE
  v_consumer text := p_body->>'consumerType';
  v_cond jsonb := p_body->'conditions';
  v_spec jsonb := p_body->'approverSpec';
  v_step jsonb;
  v_position bigint;
  v_key text;
  v_value jsonb;
  v_ids jsonb[] := '{}';
BEGIN
  IF jsonb_typeof(p_body) IS DISTINCT FROM 'object'
     OR p_body - ARRAY['consumerType','name','enabled','conditions','requiresApproval','approverSpec'] <> '{}'
     OR jsonb_typeof(p_body->'consumerType') IS DISTINCT FROM 'string'
     OR jsonb_typeof(p_body->'name') IS DISTINCT FROM 'string'
     OR p_body->>'name' !~ '[^[:space:]]'
     OR (p_body ? 'enabled' AND jsonb_typeof(p_body->'enabled') <> 'boolean')
     OR (p_body ? 'requiresApproval' AND jsonb_typeof(p_body->'requiresApproval') <> 'boolean')
     OR jsonb_typeof(v_cond) IS DISTINCT FROM 'object'
     OR jsonb_typeof(v_spec) IS DISTINCT FROM 'object' THEN
    RETURN false;
  END IF;

  FOR v_key, v_value IN SELECT key, value FROM jsonb_each(v_cond)
  LOOP
    IF (v_consumer = 'mail.external_send' AND v_key = 'recipient_domain')
       OR (v_consumer = 'guest.invite' AND v_key = 'invited_domain') THEN
      IF jsonb_typeof(v_value) <> 'string' OR v_cond->>v_key !~ '[^[:space:]]' THEN
        RETURN false;
      END IF;
    ELSIF v_consumer = 'mail.external_send' AND v_key = 'external' THEN
      IF jsonb_typeof(v_value) <> 'boolean' THEN RETURN false; END IF;
    ELSIF (v_consumer = 'guest.invite' AND v_key = 'host_domain_id')
       OR (v_consumer IN ('drive.share','drive.export') AND v_key = 'space_id') THEN
      v_ids := array_append(v_ids, v_value);
    ELSIF v_consumer IN ('drive.share','drive.export') AND v_key = 'classification' THEN
      IF v_value NOT IN ('"regular"','"secure"','"gxp"') THEN RETURN false; END IF;
    ELSIF v_consumer = 'drive.export' AND v_key = 'action' THEN
      IF v_value NOT IN ('"download"','"print"') THEN RETURN false; END IF;
    ELSE
      RETURN false;
    END IF;
  END LOOP;

  IF v_spec ? 'fallback' AND jsonb_typeof(v_spec->'fallback') <> 'array' THEN
    RETURN false;
  END IF;
  FOR v_step, v_position IN
    SELECT value, ordinality FROM jsonb_array_elements(
      jsonb_build_array(v_spec) || COALESCE(v_spec->'fallback', '[]')) WITH ORDINALITY
  LOOP
    IF jsonb_typeof(v_step) <> 'object' THEN RETURN false; END IF;
    CASE v_step->>'kind'
      WHEN 'manager' THEN
        IF v_position <> 1 OR v_step - ARRAY['kind','fallback'] <> '{}' THEN RETURN false; END IF;
      WHEN 'named' THEN
        IF v_step - ARRAY['kind','user_id'] <> '{}' THEN RETURN false; END IF;
        v_ids := array_append(v_ids, v_step->'user_id');
      WHEN 'role_group' THEN
        IF v_position <> 1 OR v_step - ARRAY['kind','role_group_id'] <> '{}' THEN RETURN false; END IF;
        v_ids := array_append(v_ids, v_step->'role_group_id');
      WHEN 'default_admin' THEN
        IF v_step - 'kind' <> '{}' THEN RETURN false; END IF;
      WHEN 'skip' THEN
        -- Only the explicit non-Drive manager fallback may skip. Historical
        -- root skip values have always resolved through the manager path.
        IF v_position = 1 OR v_consumer IN ('drive.share','drive.export')
           OR v_step - 'kind' <> '{}' THEN RETURN false; END IF;
      ELSE
        RETURN false;
    END CASE;
  END LOOP;

  RETURN NOT EXISTS (
    SELECT 1 FROM unnest(v_ids) AS t(id)
    WHERE id IS NULL OR id::text !~ '^[1-9][0-9]{0,18}$' OR id > '9223372036854775807'::jsonb
  );
END;
$$;

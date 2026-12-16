-- The only writer of F10 policy generations. This worker-owned entry checks
-- the original user and global grant before examining even an empty set.
CREATE OR REPLACE FUNCTION public.approval_policy_mutate(
  p_actor bigint, p_action text, p_id bigint, p_body jsonb, p_ip text
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_consumer text;
  v_generation bigint;
  v_priority integer;
  v_target bigint := p_id;
  v_row public.approval_policies%ROWTYPE;
  v_policy jsonb;
  v_before jsonb;
  v_after jsonb;
  v_previous bigint[];
  v_ids bigint[];
  v_count bigint;
  v_now timestamptz;
BEGIN
  IF NOT public.approval_policy_manager(p_actor) THEN
    RAISE EXCEPTION 'approvals.manage required' USING ERRCODE = '42501';
  END IF;
  IF p_action IS NULL OR p_action NOT IN ('create','update','delete','reorder')
     OR (p_action IN ('create','reorder')) <> (p_id IS NULL)
     OR (p_action = 'delete' AND p_body IS NOT NULL)
     OR (p_action <> 'delete' AND jsonb_typeof(p_body) IS DISTINCT FROM 'object') THEN
    RAISE EXCEPTION 'invalid approval policy command' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;

  -- Lock order is the authority fence, the consumer (even if no policies
  -- remain), then the target. Repeat the lookup after the generation lock.
  PERFORM public.admin_authority_fence();
  IF NOT public.approval_policy_manager(p_actor) THEN
    RAISE EXCEPTION 'approvals.manage required' USING ERRCODE = '42501';
  END IF;
  IF p_id IS NOT NULL THEN
    SELECT consumer_type INTO v_consumer FROM public.approval_policies WHERE id = p_id;
  ELSE
    v_consumer := p_body->>'consumerType';
  END IF;
  PERFORM 1 FROM public.approval_policy_generations
   WHERE consumer_type = v_consumer FOR UPDATE;
  IF NOT FOUND THEN
    IF p_id IS NOT NULL THEN RETURN 0; END IF;
    RAISE EXCEPTION 'invalid approval policy consumer' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
  END IF;
  v_now := clock_timestamp();

  IF p_id IS NOT NULL THEN
    SELECT * INTO v_row FROM public.approval_policies
     WHERE id = p_id AND consumer_type = v_consumer FOR UPDATE;
    IF NOT FOUND THEN RETURN 0; END IF;
    v_before := jsonb_build_object('consumerType', v_consumer, 'id', v_row.id,
      'name', v_row.name, 'enabled', v_row.enabled, 'priority', v_row.priority,
      'conditions', v_row.conditions, 'requiresApproval', v_row.requires_approval,
      'approverSpec', v_row.approver_spec);
  END IF;
  IF p_action IN ('create','update') THEN
    IF p_action = 'update' THEN
      IF p_body = '{}' OR p_body ?| ARRAY['id','priority','consumerType'] THEN
        RAISE EXCEPTION 'invalid approval policy patch' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;
      v_policy := (v_before - ARRAY['id','priority']) || p_body;
    ELSE
      v_policy := '{"enabled":false,"requiresApproval":false}'::jsonb || p_body;
    END IF;
    IF NOT public.approval_policy_valid(v_policy) THEN
      RAISE EXCEPTION 'invalid approval policy' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
    END IF;
  END IF;

  CASE p_action
    WHEN 'create' THEN
      SELECT COALESCE(MAX(priority), 0) INTO v_priority
        FROM public.approval_policies WHERE consumer_type = v_consumer;
      IF v_priority = 2147483647 OR EXISTS (
        SELECT 1 FROM public.approval_policies WHERE consumer_type = v_consumer AND priority <= 0
      ) THEN
        RAISE EXCEPTION 'invalid approval priority range' USING ERRCODE = '23505';
      END IF;
      INSERT INTO public.approval_policies
        (consumer_type, name, enabled, priority, conditions, requires_approval, approver_spec)
      SELECT v_consumer, v_policy->>'name', (v_policy->>'enabled')::boolean, v_priority + 1,
             v_policy->'conditions', (v_policy->>'requiresApproval')::boolean, v_policy->'approverSpec'
       WHERE public.approval_policy_manager(p_actor)
      RETURNING * INTO v_row;
      v_target := v_row.id;
    WHEN 'update' THEN
      UPDATE public.approval_policies
         SET name = v_policy->>'name', enabled = (v_policy->>'enabled')::boolean,
             conditions = v_policy->'conditions', requires_approval = (v_policy->>'requiresApproval')::boolean,
             approver_spec = v_policy->'approverSpec', updated_at = v_now
       WHERE id = p_id AND consumer_type = v_consumer AND public.approval_policy_manager(p_actor)
      RETURNING * INTO v_row;
    WHEN 'delete' THEN
      DELETE FROM public.approval_policies
       WHERE id = p_id AND consumer_type = v_consumer AND public.approval_policy_manager(p_actor)
      RETURNING * INTO v_row;
    WHEN 'reorder' THEN
      IF p_body - ARRAY['consumerType','orderedIds'] <> '{}'
         OR jsonb_typeof(p_body->'orderedIds') IS DISTINCT FROM 'array' THEN
        RAISE EXCEPTION 'invalid approval policy order' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;
      IF jsonb_array_length(p_body->'orderedIds') = 0 OR EXISTS (
        SELECT 1 FROM jsonb_array_elements(p_body->'orderedIds')
         WHERE value::text !~ '^[1-9][0-9]{0,18}$' OR value > '9223372036854775807'::jsonb
      ) THEN
        RAISE EXCEPTION 'invalid approval policy IDs' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;
      SELECT array_agg(value::bigint ORDER BY ordinality) INTO v_ids
        FROM jsonb_array_elements_text(p_body->'orderedIds') WITH ORDINALITY;
      SELECT array_agg(id ORDER BY priority), MIN(priority) INTO v_previous, v_priority
        FROM public.approval_policies WHERE consumer_type = v_consumer;
      IF ARRAY(SELECT unnest(v_ids) ORDER BY 1) <> ARRAY(SELECT unnest(v_previous) ORDER BY 1) THEN
        RAISE EXCEPTION 'expected a complete approval policy order' USING ERRCODE = 'BZ040', HINT = '{"type":"invalidArguments"}';
      END IF;
      IF v_priority <= 0 THEN
        RAISE EXCEPTION 'invalid approval priority range' USING ERRCODE = '23505';
      END IF;

      -- Reserve the disjoint negative range while swapping unique priorities.
      UPDATE public.approval_policies p SET priority = -o.position
        FROM unnest(v_ids) WITH ORDINALITY AS o(id, position)
       WHERE p.consumer_type = v_consumer AND p.id = o.id AND public.approval_policy_manager(p_actor);
      GET DIAGNOSTICS v_count = ROW_COUNT;
      IF v_count <> cardinality(v_ids) THEN
        RAISE EXCEPTION 'approval policy order conflict' USING ERRCODE = '23505';
      END IF;
      UPDATE public.approval_policies SET priority = -priority, updated_at = v_now
       WHERE consumer_type = v_consumer AND priority < 0 AND public.approval_policy_manager(p_actor);
      GET DIAGNOSTICS v_count = ROW_COUNT;
      IF v_count <> cardinality(v_ids) THEN
        RAISE EXCEPTION 'approval policy order conflict' USING ERRCODE = '23505';
      END IF;
      v_before := jsonb_build_object('consumerType', v_consumer, 'orderedIds', v_previous);
      v_after := jsonb_build_object('consumerType', v_consumer, 'orderedIds', v_ids);
  END CASE;
  IF p_action <> 'reorder' AND v_row.id IS NULL THEN
    RAISE EXCEPTION 'approvals.manage required' USING ERRCODE = '42501';
  END IF;
  IF p_action IN ('create','update') THEN
    v_after := v_policy || jsonb_build_object('id', v_target, 'priority', v_row.priority);
  END IF;
  UPDATE public.approval_policy_generations
     SET generation = generation + 1
   WHERE consumer_type = v_consumer AND public.approval_policy_manager(p_actor)
  RETURNING generation INTO v_generation;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approvals.manage required' USING ERRCODE = '42501';
  END IF;
  PERFORM public.audit_write(p_actor, 'approval_policy_' || p_action, 'approval_policy',
                             v_target, v_before, v_after, NULLIF(p_ip, '')::inet, '', 'core');
  PERFORM public.app_notify('approval_policy_changed',
    json_build_object('action', p_action, 'consumer_type', v_consumer, 'generation', v_generation)::text);
  RETURN CASE WHEN p_action = 'create' THEN v_target ELSE 1 END;
END;
$$;
SELECT public.apply_worker_ownership('public.approval_policy_mutate(bigint,text,bigint,jsonb,text)'::regprocedure);

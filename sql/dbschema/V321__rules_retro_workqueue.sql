-- #834: Durable sweep progress and an app-readable, worker-written status seam.
BEGIN;
SET LOCAL search_path = public, pg_catalog;

CREATE TABLE IF NOT EXISTS public.rules_retro_sweeps (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mailbox_id BIGINT NOT NULL REFERENCES public.mailboxes(id) ON DELETE CASCADE,
    apply_all BOOLEAN NOT NULL DEFAULT FALSE,
    target_rule_id BIGINT,
    window_name TEXT NOT NULL CHECK (window_name IN ('90d','1y','all')),
    cutoff_at TIMESTAMPTZ,
    upper_bound_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    status TEXT NOT NULL CHECK (status IN ('pending','processing','done','failed')),
    total_estimate BIGINT NOT NULL DEFAULT 0 CHECK (total_estimate >= 0),
    processed BIGINT NOT NULL DEFAULT 0 CHECK (processed >= 0),
    truncated BOOLEAN NOT NULL DEFAULT FALSE,
    next_chunk_seq INT NOT NULL DEFAULT 0 CHECK (next_chunk_seq >= 0),
    cursor_received_at TIMESTAMPTZ,
    cursor_message_id BIGINT,
    dedup_key TEXT NOT NULL,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT rules_retro_sweeps_target_chk CHECK (apply_all = (target_rule_id IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS rules_retro_sweeps_active_dedup_idx
    ON public.rules_retro_sweeps (dedup_key) WHERE status IN ('pending','processing');
CREATE INDEX IF NOT EXISTS rules_retro_sweeps_mailbox_status_idx
    ON public.rules_retro_sweeps (mailbox_id, status);
CREATE INDEX IF NOT EXISTS messages_mailbox_retro_cursor_idx
    ON public.messages (mailbox_id, received_at DESC, id DESC);

ALTER TABLE public.rules_retro_sweeps OWNER TO setjoin_owner;
ALTER TABLE public.rules_retro_sweeps ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rules_retro_sweeps FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rules_retro_sweeps_app_select ON public.rules_retro_sweeps;
CREATE POLICY rules_retro_sweeps_app_select ON public.rules_retro_sweeps
    FOR SELECT TO setjoin_app USING (public.rls_mailbox_in_scope(mailbox_id));
REVOKE ALL ON TABLE public.rules_retro_sweeps FROM PUBLIC, setjoin_app;
GRANT SELECT ON TABLE public.rules_retro_sweeps TO setjoin_app;
GRANT ALL ON TABLE public.rules_retro_sweeps TO setjoin_worker, setjoin_owner;

-- Preserve polling and worker draining of handles created before V321.
DROP POLICY IF EXISTS scheduled_actions_app_all ON public.scheduled_actions;
DROP POLICY IF EXISTS scheduled_actions_app_select ON public.scheduled_actions;
CREATE POLICY scheduled_actions_app_select ON public.scheduled_actions
    FOR SELECT TO setjoin_app
    USING (public.rls_mailbox_in_scope(mailbox_id)
           AND action_kind IN ('send','snooze','remind','dsn','rules_retro'));
DROP POLICY IF EXISTS scheduled_actions_app_insert ON public.scheduled_actions;
CREATE POLICY scheduled_actions_app_insert ON public.scheduled_actions
    FOR INSERT TO setjoin_app
    WITH CHECK (public.rls_mailbox_in_scope(mailbox_id)
                AND action_kind IN ('send','snooze','remind','dsn'));
DROP POLICY IF EXISTS scheduled_actions_app_update ON public.scheduled_actions;
CREATE POLICY scheduled_actions_app_update ON public.scheduled_actions
    FOR UPDATE TO setjoin_app
    USING (public.rls_mailbox_in_scope(mailbox_id)
           AND action_kind IN ('send','snooze','remind','dsn'))
    WITH CHECK (public.rls_mailbox_in_scope(mailbox_id)
                AND action_kind IN ('send','snooze','remind','dsn'));
DROP POLICY IF EXISTS scheduled_actions_app_delete ON public.scheduled_actions;
CREATE POLICY scheduled_actions_app_delete ON public.scheduled_actions
    FOR DELETE TO setjoin_app
    USING (public.rls_mailbox_in_scope(mailbox_id)
           AND action_kind IN ('send','snooze','remind','dsn'));

-- Embed the canonical reducer definitions so schema apply upgrades V318 without
-- a separate reducer reload. Keep each marked source block byte-for-byte aligned.
-- Source: sql/reducers/admin_assignment_active.sql
-- admin_assignment_active: is this admin_role_assignments row currently GRANTING
-- permissions/reach? The single source of truth for the JIT eligibility gate, layered
-- ON TOP of the existing `expires_at` filter at every call site. Reads the rbac.jit
-- toggle INTERNALLY so the gate can never be forgotten at a site (D7). Toggle OFF
-- (default) ⇒ every row active (behaviorally inert). ON ⇒ an eligible row grants only
-- while its activation window is open.
CREATE OR REPLACE FUNCTION admin_assignment_active(p_eligible boolean, p_activated_until timestamptz)
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT NOT COALESCE((SELECT enabled FROM feature_toggles WHERE key = 'rbac.jit'), false)
      OR p_eligible = false
      OR (p_activated_until IS NOT NULL AND p_activated_until > now());
$$;

-- Source: sql/reducers/rule_engine_or.sql
-- Validate the stored syntax of every child. Once a group result is decided,
-- its remaining children need no message lookup, conversion or comparison.
CREATE OR REPLACE FUNCTION rule_condition_node(
  p_message RECORD, p_node JSONB, p_compare BOOLEAN
) RETURNS BOOLEAN AS $$
DECLARE
  v_field TEXT := p_node->>'field';
  v_op TEXT := p_node->>'op';
  v_value TEXT := p_node->>'value';
  v_header BOOLEAN := v_field IN ('list_id', 'to_or_cc');
  v_trim CONSTANT TEXT := E' \t\r\n\f\013';
  v_operator TEXT;
  v_item JSONB;
  v_result BOOLEAN;
  v_compare_child BOOLEAN;
  v_child BOOLEAN;
BEGIN
  IF jsonb_typeof(p_node) IS DISTINCT FROM 'object' THEN
    RAISE invalid_text_representation USING MESSAGE = 'rule group child must be a condition or group';
  END IF;
  IF p_node ? 'field' THEN
    IF p_node ? 'conditions' OR p_node ? 'operator'
       OR v_field IS NULL OR v_field NOT IN ('list_id','to_or_cc','from_addr','subject','body',
                                            'spam_score','size_bytes','has_attachments','sender_domain')
       OR v_op IS NULL OR v_op NOT IN ('equals','not_equals','contains','not_contains','starts_with',
                                      'matches_regex','in_list','gt','lt','gt_bytes','lt_bytes','is_true')
       OR (v_op <> 'is_true' AND (v_value IS NULL OR jsonb_typeof(p_node->'value') NOT IN ('string','number','boolean'))) THEN
      RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition field, operator or operand';
    END IF;
    IF v_header THEN
      v_value := btrim(v_value, v_trim);
      IF v_field = 'list_id' AND v_op IN ('equals','not_equals') THEN
        v_value := btrim(normalize_list_id(v_value), v_trim);
      END IF;
      IF jsonb_typeof(p_node->'value') IS DISTINCT FROM 'string' OR NULLIF(v_value,'') IS NULL
         OR v_op NOT IN ('equals','not_equals','contains','not_contains','starts_with','matches_regex','in_list') THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid rule header comparison';
      END IF;
    END IF;
    -- These casts/compilations concern only the stored operand. The selected
    -- comparison below may separately need to convert this message's value.
    IF v_op IN ('gt','lt') THEN
      PERFORM v_value::NUMERIC;
    ELSIF v_op IN ('gt_bytes','lt_bytes') THEN
      PERFORM v_value::BIGINT;
    ELSIF v_op = 'matches_regex' THEN
      IF v_header THEN
        PERFORM '' ~* v_value;
      ELSE
        PERFORM '' ~ lower(v_value);
      END IF;
    END IF;
    IF p_compare THEN
      RETURN eval_condition(p_message, p_node);
    END IF;
    RETURN FALSE;
  END IF;

  v_operator := CASE WHEN p_node ? 'operator' THEN upper(p_node->>'operator') ELSE 'AND' END;
  IF v_operator IS NULL OR v_operator NOT IN ('AND','OR','NOT')
     OR jsonb_typeof(p_node->'conditions') IS DISTINCT FROM 'array' OR p_node ? 'op' THEN
    RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition group';
  END IF;
  v_result := v_operator <> 'OR';
  FOR v_item IN SELECT * FROM jsonb_array_elements(p_node->'conditions') LOOP
    v_compare_child := p_compare AND CASE WHEN v_operator = 'OR' THEN NOT v_result ELSE v_result END;
    v_child := rule_condition_node(p_message, v_item, v_compare_child);
    IF v_compare_child THEN
      v_result := CASE WHEN v_operator = 'NOT' THEN NOT v_child ELSE v_child END;
    END IF;
  END LOOP;
  RETURN v_result;
END;
$$ LANGUAGE plpgsql STABLE;

-- Adapt the persisted flat-array and grouped forms at the common execution and
-- preview boundary. Only the top level can be a flat implicit conjunction.
CREATE OR REPLACE FUNCTION rule_conditions_match(p_message RECORD, p_program JSONB) RETURNS BOOL AS $$
BEGIN
  CASE jsonb_typeof(p_program)
    WHEN 'array' THEN RETURN rule_condition_node(p_message, jsonb_build_object('conditions', p_program), TRUE);
    WHEN 'object' THEN RETURN rule_condition_node(p_message, p_program, TRUE);
    ELSE RETURN FALSE;
  END CASE;
END;
$$ LANGUAGE plpgsql STABLE;

-- Earlier caller bodies evaluate one top-level leaf/group at a time.
CREATE OR REPLACE FUNCTION eval_conditions(v_msg RECORD, v_conds JSONB) RETURNS BOOL AS $$
BEGIN
  RETURN rule_conditions_match(v_msg, v_conds);
END;
$$ LANGUAGE plpgsql STABLE;

-- Historical sweeps skip the whole forwarding rule, including companion actions
-- and stop_processing. apply_action suppresses other send-time actions during sweeps.
-- p_rule_id (single-rule apply): when non-NULL, only that one rule is evaluated;
--   NULL (default) = all enabled rules, the original behaviour.
CREATE OR REPLACE FUNCTION apply_rules(
  p_message_id  BIGINT,
  p_received_at TIMESTAMPTZ,
  p_mailbox_id  BIGINT,
  p_side        TEXT,
  p_organize_only BOOLEAN DEFAULT FALSE,
  p_rule_id     BIGINT DEFAULT NULL
) RETURNS VOID AS $$
DECLARE
  v_msg        RECORD;
  v_orig_msgid TEXT;
  v_orig_from  TEXT;
  v_discarded  BOOL := FALSE;
  v_rule       RECORD;
  v_action     JSONB;
BEGIN
  -- Bound delivery-path latency here. Retro sweeps use their worker
  -- transaction's timeout for the entire chunk or legacy scheduled action.
  IF NOT p_organize_only THEN
    PERFORM set_config('statement_timeout', '1000ms', true);
  END IF;

  IF p_side NOT IN ('server', 'outbound') THEN
    RAISE EXCEPTION 'invalid rule evaluation side: %', p_side USING ERRCODE = 'BZ010';
  END IF;

  -- Guard: prevent runaway rule count from degrading delivery performance
  IF (SELECT COUNT(*) FROM rules r
      WHERE r.enabled = TRUE
        AND r.run_on IN ('server', 'both')
        AND (
          (r.is_transport_rule = TRUE)
          OR (p_side = 'server' AND r.is_transport_rule = FALSE AND r.mailbox_id = p_mailbox_id)
        )) > 200 THEN
    RAISE WARNING 'too_many_rules: mailbox % has >200 active rules, delivery performance may degrade', p_mailbox_id;
  END IF;

  SELECT * INTO v_msg FROM messages
  WHERE id = p_message_id AND received_at = p_received_at
    AND mailbox_id = p_mailbox_id;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  v_orig_msgid := v_msg.message_id;
  v_orig_from  := v_msg.from_addr;

  FOR v_rule IN
    SELECT r.* FROM rules r
    WHERE r.enabled = TRUE
      AND r.run_on IN ('server', 'both')
      AND (p_rule_id IS NULL OR r.id = p_rule_id)
      AND (NOT p_organize_only OR NOT (r.actions @> '[{"type":"forward_to"}]'::JSONB))
      AND (
        (r.is_transport_rule = TRUE)
        OR
        (p_side = 'server'
         AND r.is_transport_rule = FALSE
         AND r.mailbox_id = p_mailbox_id)
      )
    ORDER BY r.is_transport_rule DESC, r.priority ASC, r.id ASC
  LOOP
    BEGIN
      IF rule_conditions_match(v_msg, v_rule.conditions) IS NOT TRUE THEN
        CONTINUE;
      END IF;

      -- Forward each copy before a local action can remove its source. Preserve
      -- the saved order within each group. The enclosing subtransaction commits
      -- or rolls back the queue entries together with all companion actions.
      FOR v_action IN
        SELECT action FROM jsonb_array_elements(v_rule.actions) WITH ORDINALITY AS a(action, position)
        ORDER BY (action->>'type' IS DISTINCT FROM 'forward_to'), position
      LOOP
        PERFORM apply_action(p_message_id, p_received_at, p_mailbox_id, v_action, v_rule.id, p_organize_only);
        SELECT * INTO v_msg FROM messages
        WHERE id = p_message_id AND received_at = p_received_at
          AND mailbox_id = p_mailbox_id;
        IF NOT FOUND THEN
          v_discarded := TRUE;
          EXIT;
        END IF;
      END LOOP;

      PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
        NULL, jsonb_build_object('rule_id', v_rule.id, 'rule_name', v_rule.name));

      IF v_discarded OR v_rule.stop_processing THEN
        EXIT;
      END IF;
      CONTINUE;

    EXCEPTION
      WHEN invalid_text_representation OR invalid_regular_expression OR numeric_value_out_of_range THEN
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_invalid_condition'));
      WHEN OTHERS THEN
        PERFORM trace(COALESCE(v_msg.message_id, v_orig_msgid), 'rule_applied', COALESCE(v_msg.from_addr, v_orig_from), '',
          NULL, jsonb_build_object('rule_id', v_rule.id, 'status', 'skipped_error', 'error', 'rule evaluation failed'));
    END;

    -- PL/pgSQL rolls back table writes on a rule error, but retains variable values.
    -- Evaluate subsequent rules against the stored copy after rollback.
    v_discarded := FALSE;
    SELECT * INTO v_msg FROM messages
    WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id;
  END LOOP;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_validate_program.sql
-- JSONB renders separators with whitespace. Strip spaces outside JSON strings
-- when measuring the effective stored program against the personal wire cap.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_program_bytes(p_program jsonb)
RETURNS integer LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER AS $$
    SELECT octet_length(regexp_replace(p_program::text, $pattern$("(?:[^"\\]|\\.)*")| $pattern$, '\1', 'g'))
$$;

-- Syntax validation uses the same operand casts and POSIX regex engine as delivery.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_validate_conditions(
    p_program jsonb, p_personal boolean, p_template boolean DEFAULT false
) RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER AS $$
DECLARE
    v_bad boolean;
    v_count integer;
BEGIN
    IF jsonb_typeof(p_program) IS DISTINCT FROM 'array'
       AND jsonb_typeof(p_program) IS DISTINCT FROM 'object' THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid rule conditions';
    END IF;

    WITH RECURSIVE nodes(node, depth) AS (
        SELECT value, 1
        FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_program) = 'array'
            THEN p_program ELSE jsonb_build_array(p_program) END)
        UNION ALL
        SELECT child.value, n.depth + 1
        FROM nodes n
        CROSS JOIN LATERAL jsonb_array_elements(CASE
            WHEN jsonb_typeof(n.node->'conditions') = 'array'
            THEN n.node->'conditions' ELSE '[]'::jsonb END) child
        WHERE n.depth <= 8
    )
    SELECT count(*), bool_or(
        (depth > 8 AND NOT (node ? 'field')) OR jsonb_typeof(node) <> 'object'
        OR CASE WHEN node ? 'field' THEN
            node - ARRAY['field','op','value'] <> '{}'::jsonb
            OR jsonb_typeof(node->'field') IS DISTINCT FROM 'string'
            OR jsonb_typeof(node->'op') IS DISTINCT FROM 'string'
            OR (node ? 'value' AND jsonb_typeof(node->'value') NOT IN ('string','number','boolean'))
        ELSE
            node - ARRAY['operator','conditions'] <> '{}'::jsonb
            OR (node ? 'operator' AND upper(COALESCE(node->>'operator','')) NOT IN ('AND','OR','NOT'))
        END)
    INTO v_count, v_bad FROM nodes;

    IF p_personal AND public.rule_program_bytes(p_program) > 16384 THEN
        RAISE invalid_text_representation USING MESSAGE = 'conditions is too long';
    END IF;
    IF v_bad OR (p_personal AND v_count > 20) THEN
        RAISE invalid_text_representation USING MESSAGE = 'invalid rule condition shape, depth or entry count';
    END IF;
    -- Template placeholders are checked again after binding. At save time the
    -- declaration supplies an operand of the appropriate type for validation.
    IF p_template THEN
        p_program := public.rule_template_condition_sample(p_program);
    END IF;
    PERFORM public.rule_condition_node(NULL::public.messages,
        CASE WHEN jsonb_typeof(p_program) = 'array'
            THEN jsonb_build_object('conditions', p_program) ELSE p_program END, false);
END;
$$;

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_template_condition_sample(p_node jsonb)
RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER AS $$
DECLARE
    v_children jsonb;
    v_value text := p_node->>'value';
BEGIN
    IF jsonb_typeof(p_node) = 'array' THEN
        SELECT COALESCE(jsonb_agg(public.rule_template_condition_sample(value) ORDER BY ordinality), '[]')
        INTO v_children FROM jsonb_array_elements(p_node) WITH ORDINALITY;
        RETURN v_children;
    ELSIF jsonb_typeof(p_node->'conditions') = 'array' THEN
        RETURN jsonb_set(p_node, '{conditions}', public.rule_template_condition_sample(p_node->'conditions'));
    ELSIF v_value ~ '^\{\{[^{}]+\}\}$' THEN
        RETURN jsonb_set(p_node, '{value}', '"1"');
    END IF;
    RETURN p_node;
END;
$$;

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_validate_actions(
    p_actions jsonb, p_personal boolean, p_template boolean DEFAULT false
) RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER AS $$
DECLARE
    v_action jsonb;
    v_kind text;
    v_params jsonb;
    v_keys text[];
BEGIN
    IF jsonb_typeof(p_actions) IS DISTINCT FROM 'array' THEN
        RAISE invalid_text_representation USING MESSAGE = 'rule actions must be an array';
    END IF;
    IF p_personal AND public.rule_program_bytes(p_actions) > 16384 THEN
        RAISE invalid_text_representation USING MESSAGE = 'actions is too long';
    END IF;
    IF p_personal AND jsonb_array_length(p_actions) > 20 THEN
        RAISE invalid_text_representation USING MESSAGE = 'actions has too many entries';
    END IF;

    FOR v_action IN SELECT value FROM jsonb_array_elements(p_actions) LOOP
        v_kind := v_action->>'type';
        v_params := COALESCE(v_action->'params', '{}'::jsonb);
        IF jsonb_typeof(v_action) IS DISTINCT FROM 'object'
           OR jsonb_typeof(v_params) IS DISTINCT FROM 'object'
           OR v_action - ARRAY['type','params'] <> '{}'::jsonb THEN
            RAISE invalid_text_representation USING MESSAGE = 'invalid rule action';
        END IF;
        IF p_personal AND v_kind IN ('forward_to','redirect','bcc','append_footer','add_header') THEN
            RAISE invalid_text_representation USING MESSAGE =
                format('action type "%s" is not allowed on personal rules (organize-only)', v_kind);
        END IF;

        CASE v_kind
            WHEN 'move_to' THEN
                v_keys := ARRAY['folder','role'];
                IF NOT (v_params ?| v_keys) THEN
                    RAISE invalid_text_representation USING MESSAGE = 'move_to requires folder or role';
                END IF;
            WHEN 'forward_to', 'redirect', 'bcc' THEN
                v_keys := ARRAY['address'];
                IF NOT COALESCE(public.rule_forwarding_address_valid(v_params->'address'), false)
                   AND NOT (p_template AND COALESCE(v_params->>'address', '') ~ '^\{\{[^{}]+\}\}$') THEN
                    RAISE invalid_text_representation USING MESSAGE = 'invalid rule address';
                END IF;
            WHEN 'categorize' THEN v_keys := ARRAY['category'];
            WHEN 'add_header' THEN v_keys := ARRAY['value'];
            WHEN 'append_footer' THEN v_keys := ARRAY['text'];
            WHEN 'archive','mute_thread','flag','mark_read','delete','discard' THEN
                v_keys := ARRAY[]::text[];
            ELSE RAISE invalid_text_representation USING MESSAGE = 'unknown rule action type';
        END CASE;

        IF (v_kind <> 'move_to' AND NOT (v_params ?& v_keys))
           OR v_params - v_keys <> '{}'::jsonb
           OR EXISTS (SELECT 1 FROM jsonb_each(v_params) p
                      WHERE jsonb_typeof(p.value) <> 'string' OR btrim(p.value #>> '{}') = '') THEN
            RAISE invalid_text_representation USING MESSAGE = 'invalid rule action parameters';
        END IF;
    END LOOP;
END;
$$;

-- Source: sql/reducers/rule_template_crud.sql
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_has_global_pipeline(p_actor bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.admin_role_assignments ra
        JOIN public.admin_role_groups rg ON rg.id = ra.role_group_id
        WHERE ra.user_id = p_actor
          AND (ra.expires_at IS NULL OR ra.expires_at > statement_timestamp())
          AND public.admin_assignment_active(ra.eligible, ra.activated_until)
          -- OU and scope-set assignments carry scope_type/scope_id even
          -- when both domain fields are NULL.
          AND ra.scope_type IS NULL AND ra.scope_id IS NULL
          AND ra.domain_override IS NULL AND rg.domain_scope IS NULL
          AND ('mail.pipeline' = ANY(rg.permissions) OR '*' = ANY(rg.permissions))
    )
$$;

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_template_require_pipeline(p_actor bigint)
RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER AS $$
BEGIN
    IF NOT public.rule_has_global_pipeline(p_actor) THEN
        RAISE insufficient_privilege USING MESSAGE = 'global mail.pipeline permission required';
    END IF;
END;
$$;

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_template_validate_bindings(
    p_conditions jsonb, p_actions jsonb, p_parameters jsonb
) RETURNS void LANGUAGE plpgsql STABLE SECURITY INVOKER AS $$
DECLARE
    v_text text;
BEGIN
    FOR v_text IN SELECT v #>> '{}' FROM jsonb_path_query(
        jsonb_build_array(p_conditions, p_actions), 'strict $.** ? (@.type() == "string")'
    ) AS values_found(v) LOOP
        IF v_text ~ '\{\{[^{}]+\}\}' AND (
            v_text !~ '^\{\{[^{}]+\}\}$' OR NOT p_parameters @>
                jsonb_build_array(jsonb_build_object('key', substr(v_text, 3, length(v_text) - 4)))
        ) THEN
            RAISE invalid_text_representation USING MESSAGE = 'undeclared or embedded rule template placeholder';
        END IF;
    END LOOP;
END;
$$;

-- audit: MUST core
CREATE OR REPLACE FUNCTION public.rule_template_create(
    p_actor bigint, p_name text, p_description text, p_category text, p_conditions jsonb,
    p_actions jsonb, p_parameters jsonb, p_enabled boolean, p_sort_order integer
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER AS $$
DECLARE
    v_id bigint;
BEGIN
    PERFORM public.rule_template_require_pipeline(p_actor);
    PERFORM public.rule_validate_conditions(p_conditions, false, true);
    PERFORM public.rule_validate_actions(p_actions, false, true);
    PERFORM public.rule_template_validate_bindings(p_conditions, p_actions, COALESCE(p_parameters, '[]'));
    INSERT INTO public.rule_templates(name, description, category, conditions, actions, parameters, enabled, sort_order)
    VALUES (p_name, p_description, p_category, p_conditions, p_actions,
            COALESCE(p_parameters, '[]'), COALESCE(p_enabled, true), COALESCE(p_sort_order, 0))
    RETURNING id INTO v_id;

    PERFORM public.audit_write(p_actor, 'rule_template_create', 'rule_template', v_id,
        NULL, jsonb_build_object('name', p_name, 'category', p_category), NULL, NULL, 'core');
    RETURN v_id;
END;
$$;

-- audit: MUST core
CREATE OR REPLACE FUNCTION public.rule_template_update(
    p_actor bigint, p_id bigint, p_name text, p_description text, p_description_present boolean,
    p_category text, p_conditions jsonb, p_actions jsonb, p_parameters jsonb,
    p_enabled boolean, p_sort_order integer
) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER AS $$
DECLARE
    v_before public.rule_templates%ROWTYPE;
    v_after public.rule_templates%ROWTYPE;
BEGIN
    PERFORM public.rule_template_require_pipeline(p_actor);
    SELECT * INTO v_before FROM public.rule_templates WHERE id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- System programs and metadata are immutable. Availability and ordering
    -- are administrator preferences even for the built-in templates.
    IF NOT v_before.is_system THEN
        IF p_conditions IS NOT NULL THEN
            PERFORM public.rule_validate_conditions(p_conditions, false, true);
        END IF;
        IF p_actions IS NOT NULL THEN
            PERFORM public.rule_validate_actions(p_actions, false, true);
        END IF;
        IF p_conditions IS NOT NULL OR p_actions IS NOT NULL OR p_parameters IS NOT NULL THEN
            PERFORM public.rule_template_validate_bindings(
                COALESCE(p_conditions, v_before.conditions), COALESCE(p_actions, v_before.actions),
                COALESCE(p_parameters, v_before.parameters));
        END IF;
    END IF;
    UPDATE public.rule_templates SET
        name = CASE WHEN is_system THEN name ELSE COALESCE(p_name, name) END,
        description = CASE WHEN NOT is_system AND p_description_present THEN p_description ELSE description END,
        category = CASE WHEN is_system THEN category ELSE COALESCE(p_category, category) END,
        conditions = CASE WHEN is_system THEN conditions ELSE COALESCE(p_conditions, conditions) END,
        actions = CASE WHEN is_system THEN actions ELSE COALESCE(p_actions, actions) END,
        parameters = CASE WHEN is_system THEN parameters ELSE COALESCE(p_parameters, parameters) END,
        enabled = COALESCE(p_enabled, enabled), sort_order = COALESCE(p_sort_order, sort_order),
        updated_at = now()
    WHERE id = p_id RETURNING * INTO v_after;

    PERFORM public.audit_write(p_actor, 'rule_template_update', 'rule_template', p_id,
        jsonb_build_object('name', v_before.name, 'category', v_before.category,
                           'enabled', v_before.enabled, 'sort_order', v_before.sort_order),
        jsonb_build_object('name', v_after.name, 'category', v_after.category,
                           'enabled', v_after.enabled, 'sort_order', v_after.sort_order),
        NULL, NULL, 'core');
    RETURN true;
END;
$$;

-- audit: MUST core
CREATE OR REPLACE FUNCTION public.rule_template_delete(p_actor bigint, p_id bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER AS $$
DECLARE
    v_name text;
BEGIN
    PERFORM public.rule_template_require_pipeline(p_actor);
    DELETE FROM public.rule_templates WHERE id = p_id AND NOT is_system RETURNING name INTO v_name;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.audit_write(p_actor, 'rule_template_delete', 'rule_template', p_id,
        jsonb_build_object('name', v_name), NULL, NULL, NULL, 'core');
    RETURN true;
END;
$$;

-- audit: MUST core
CREATE OR REPLACE FUNCTION public.rule_template_visibility_set(
    p_actor bigint, p_id bigint, p_user_id bigint, p_hidden boolean
) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
    PERFORM public.rule_template_require_pipeline(p_actor);
    IF p_hidden THEN
        INSERT INTO public.rule_template_visibility(template_id, user_id, hidden)
        VALUES (p_id, p_user_id, true)
        ON CONFLICT (template_id, COALESCE(user_id, -1)) DO UPDATE SET hidden = true;
    ELSE
        DELETE FROM public.rule_template_visibility
        WHERE template_id = p_id AND user_id IS NOT DISTINCT FROM p_user_id;
    END IF;
    PERFORM public.audit_write(p_actor, 'rule_template_visibility_set', 'rule_template', p_id,
        NULL, jsonb_build_object('user_id', p_user_id, 'hidden', p_hidden), NULL, NULL, 'core');
    RETURN true;
END;
$$;

-- Source: sql/reducers/rule_personal_crud.sql
-- audit: EXEMPT Personal rule changes write mailbox_audit_log, not admin governance.
CREATE OR REPLACE FUNCTION public.rule_personal_changed(
    p_mailbox_id bigint, p_actor_user_id bigint, p_action text, p_rule_id bigint
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
    INSERT INTO public.mailbox_audit_log(mailbox_id, actor_user_id, action, message_id, details)
    VALUES (p_mailbox_id, p_actor_user_id, p_action, NULL, jsonb_build_object('rule_id', p_rule_id));
    PERFORM public.bump_entity_state(p_mailbox_id, 'Rule');
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Rule');
END;
$$;

-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_personal_can_create(p_mailbox_id bigint, p_actor_user_id bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
    PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id = p_actor_user_id
        AND is_primary FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    IF (SELECT count(*) FROM public.rules WHERE mailbox_id = p_mailbox_id AND NOT is_transport_rule)
       >= 100 THEN
        RAISE check_violation USING MESSAGE = 'rule limit reached for this mailbox', HINT = 'personal_rule_cap';
    END IF;
    RETURN true;
END;
$$;

-- audit: EXEMPT Personal rule changes write mailbox audit through rule_personal_changed.
CREATE OR REPLACE FUNCTION public.rule_personal_create(
    p_mailbox_id bigint, p_actor_user_id bigint, p_name text, p_enabled boolean,
    p_priority integer, p_run_on text, p_conditions jsonb, p_actions jsonb, p_stop boolean
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER AS $$
DECLARE
    v_id bigint;
BEGIN
    IF NOT public.rule_personal_can_create(p_mailbox_id, p_actor_user_id) THEN
        RAISE insufficient_privilege USING MESSAGE = 'primary mailbox required';
    END IF;
    PERFORM public.rule_validate_conditions(p_conditions, true);
    PERFORM public.rule_validate_actions(p_actions, true);

    INSERT INTO public.rules(mailbox_id, name, enabled, priority, run_on, is_transport_rule,
                             conditions, actions, stop_processing)
    VALUES (p_mailbox_id, p_name, p_enabled, p_priority, p_run_on, false,
            p_conditions, p_actions, p_stop)
    RETURNING id INTO v_id;
    PERFORM public.rule_personal_changed(p_mailbox_id, p_actor_user_id, 'rule.create', v_id);
    RETURN v_id;
END;
$$;

-- audit: EXEMPT Personal rule changes write mailbox audit through rule_personal_changed.
CREATE OR REPLACE FUNCTION public.rule_personal_update(
    p_mailbox_id bigint, p_actor_user_id bigint, p_id bigint, p_name text, p_enabled boolean,
    p_priority integer, p_run_on text, p_conditions jsonb, p_actions jsonb, p_stop boolean
) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER AS $$
DECLARE
    v_existing public.rules%ROWTYPE;
    v_conditions jsonb;
    v_actions jsonb;
    v_effective_enabled boolean;
    v_effective_run_on text;
BEGIN
    PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id = p_actor_user_id
        AND is_primary FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    SELECT * INTO v_existing
    FROM public.rules WHERE id = p_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    v_conditions := COALESCE(p_conditions, v_existing.conditions);
    v_actions := COALESCE(p_actions, v_existing.actions);
    v_effective_enabled := COALESCE(p_enabled, v_existing.enabled);
    v_effective_run_on := COALESCE(NULLIF(p_run_on, ''), v_existing.run_on);
    IF p_conditions IS NOT NULL OR p_actions IS NOT NULL
       OR p_enabled IS TRUE
       OR (v_effective_enabled AND v_existing.run_on = 'client' AND v_effective_run_on IN ('server', 'both')) THEN
        PERFORM public.rule_validate_conditions(v_conditions, true);
        PERFORM public.rule_validate_actions(v_actions, true);
    END IF;

    UPDATE public.rules SET
        name = COALESCE(p_name, name), enabled = v_effective_enabled,
        priority = COALESCE(p_priority, priority), run_on = v_effective_run_on,
        conditions = v_conditions, actions = v_actions,
        stop_processing = COALESCE(p_stop, stop_processing), updated_at = now()
    WHERE id = p_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule;
    PERFORM public.rule_personal_changed(p_mailbox_id, p_actor_user_id, 'rule.update', p_id);
    RETURN true;
END;
$$;

-- audit: EXEMPT Personal rule changes write mailbox audit through rule_personal_changed.
CREATE OR REPLACE FUNCTION public.rule_personal_delete(
    p_mailbox_id bigint, p_actor_user_id bigint, p_id bigint
) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER AS $$
BEGIN
    PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id = p_actor_user_id
        AND is_primary FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    DELETE FROM public.rules WHERE id = p_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule
        AND EXISTS (SELECT 1 FROM public.mailboxes
                    WHERE id = p_mailbox_id AND user_id = p_actor_user_id AND is_primary);
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.rule_personal_changed(p_mailbox_id, p_actor_user_id, 'rule.delete', p_id);
    RETURN true;
END;
$$;

-- Source: sql/reducers/rule_config_create.sql
-- rule_config_create.sql — mail-rule configuration create (WP3: the write
-- moved out of internal/user/rules.go's raw INSERT into the one-reducer-per-file
-- home so configuration changes carry an admin_audit_log row; rule EXECUTION
-- stays in rule_engine.sql and remains EXEMPT — per-message traffic is never
-- audited).
--
-- Containment mirrors the handler's shape: transport rules have no mailbox
-- (p_mailbox_id IS NULL); a non-transport rule must name an existing mailbox.
-- The /admin/rules route gates the admin identity; the audit row records the
-- authenticated actor.

CREATE OR REPLACE FUNCTION rule_config_create(
    p_actor         BIGINT,
    p_mailbox_id    BIGINT,
    p_name          TEXT,
    p_enabled       BOOLEAN,
    p_priority      INT,
    p_run_on        TEXT,
    p_is_transport  BOOLEAN,
    p_conditions    JSONB,
    p_actions       JSONB,
    p_stop          BOOLEAN
) RETURNS BIGINT AS $$
DECLARE
    v_id BIGINT;
BEGIN
    IF NULLIF(btrim(COALESCE(p_name, '')), '') IS NULL THEN
        RAISE EXCEPTION 'rule name required'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"name required"}';
    END IF;
    IF COALESCE(p_is_transport, FALSE) THEN
        PERFORM public.rule_template_require_pipeline(p_actor);
    ELSIF p_mailbox_id IS NULL THEN
        RAISE EXCEPTION 'mailbox_id required for non-transport rules'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments"}';
    END IF;
    IF p_mailbox_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM mailboxes WHERE id = p_mailbox_id
    ) THEN
        RAISE EXCEPTION 'mailbox not found'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"mailbox not found"}';
    END IF;

    PERFORM public.rule_validate_conditions(p_conditions, false);
    PERFORM public.rule_validate_actions(p_actions, false);

    INSERT INTO rules (mailbox_id, name, enabled, priority, run_on, is_transport_rule,
                       conditions, actions, stop_processing)
    VALUES (p_mailbox_id, p_name, COALESCE(p_enabled, TRUE), COALESCE(p_priority, 0),
            COALESCE(NULLIF(p_run_on, ''), 'server'), COALESCE(p_is_transport, FALSE),
            p_conditions, p_actions, COALESCE(p_stop, FALSE))
    RETURNING id INTO v_id;

    -- WP3 audit coverage: rule configuration is governance authority (core).
    -- Minimal metadata only — never the full conditions/actions payloads.
    PERFORM audit_write(
        p_actor, 'rule_config_create', 'rule', v_id,
        NULL,
        jsonb_build_object('name', p_name,
                           'mailbox_id', p_mailbox_id,
                           'is_transport_rule', COALESCE(p_is_transport, FALSE),
                           'enabled', COALESCE(p_enabled, TRUE),
                           'priority', COALESCE(p_priority, 0)),
        NULL, NULL, 'core');

    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_config_update.sql
-- rule_config_update.sql — mail-rule configuration update (WP3: the write
-- moved out of internal/user/rules.go's raw UPDATE; the actor-containment
-- predicate stays IN the mutation (R3, no check-then-mutate). Execution stays
-- in rule_engine.sql, EXEMPT.
--
-- Returns TRUE when the row was found and updated, FALSE when the actor has no
-- such rule (the handler maps FALSE to 404, preserving the API outcome).

CREATE OR REPLACE FUNCTION rule_config_update(
    p_actor         BIGINT,
    p_rule_id       BIGINT,
    p_mailbox_id    BIGINT,
    p_name          TEXT,
    p_enabled       BOOLEAN,
    p_priority      INT,
    p_run_on        TEXT,
    p_is_transport  BOOLEAN,
    p_conditions    JSONB,
    p_actions       JSONB,
    p_stop          BOOLEAN
) RETURNS BOOLEAN AS $$
DECLARE
    v_before jsonb;
    v_after jsonb;
    v_mailbox bigint;
    v_transport boolean;
BEGIN
    -- Zero is the protocol adapter's sentinel for an explicitly cleared
    -- mailbox. SQL NULL remains "omitted" for forwarding and other callers.
    WITH locked AS MATERIALIZED (
        SELECT id, name, mailbox_id, is_transport_rule, enabled, priority
        FROM public.rules
        WHERE id = p_rule_id
          AND (
            mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id = p_actor)
            OR (is_transport_rule AND mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
          )
        FOR UPDATE
    )
    SELECT to_jsonb(locked) - 'id', NULLIF(COALESCE(p_mailbox_id, mailbox_id), 0),
           COALESCE(p_is_transport, is_transport_rule)
    INTO v_before, v_mailbox, v_transport FROM locked;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF v_transport IS DISTINCT FROM (v_mailbox IS NULL) THEN
        RAISE invalid_text_representation USING MESSAGE = 'mailbox scope does not match rule type';
    END IF;
    IF v_transport THEN
        PERFORM public.rule_template_require_pipeline(p_actor);
    END IF;
    IF p_conditions IS NOT NULL THEN
        PERFORM public.rule_validate_conditions(p_conditions, false);
    END IF;
    IF p_actions IS NOT NULL THEN
        PERFORM public.rule_validate_actions(p_actions, false);
    END IF;

    UPDATE public.rules r SET
        mailbox_id = v_mailbox, is_transport_rule = v_transport,
        name = COALESCE(NULLIF(p_name, ''), r.name),
        enabled = COALESCE(p_enabled, r.enabled),
        priority = COALESCE(p_priority, r.priority),
        run_on = COALESCE(NULLIF(p_run_on, ''), r.run_on),
        conditions = COALESCE(p_conditions, r.conditions),
        actions = COALESCE(p_actions, r.actions),
        stop_processing = COALESCE(p_stop, r.stop_processing),
        updated_at = now()
    WHERE r.id = p_rule_id
      AND (r.mailbox_id IS NULL AND r.is_transport_rule AND public.rule_has_global_pipeline(p_actor)
           OR r.mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id = p_actor))
      AND (NOT v_transport OR public.rule_has_global_pipeline(p_actor))
    RETURNING jsonb_build_object('name', r.name, 'mailbox_id', r.mailbox_id,
        'is_transport_rule', r.is_transport_rule, 'enabled', r.enabled, 'priority', r.priority)
    INTO v_after;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.audit_write(p_actor, 'rule_config_update', 'rule', p_rule_id,
        v_before, v_after, NULL, NULL, 'core');
    RETURN true;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_config_delete.sql
-- rule_config_delete.sql — mail-rule configuration delete (WP3: moved out of
-- internal/user/rules.go's raw DELETE; actor containment stays IN the mutation
-- (R3). Returns TRUE when a row was deleted, FALSE for "not found" (handler
-- maps to 404, preserving the API outcome).

CREATE OR REPLACE FUNCTION rule_config_delete(
    p_actor   BIGINT,
    p_rule_id BIGINT
) RETURNS BOOLEAN AS $$
DECLARE
    v_before jsonb;
BEGIN
    DELETE FROM public.rules
     WHERE id = p_rule_id
       AND (
         (NOT is_transport_rule AND mailbox_id IN (
              SELECT id FROM public.mailboxes WHERE user_id = p_actor
          ))
         OR (is_transport_rule AND mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
       )
    RETURNING jsonb_build_object('name', name, 'mailbox_id', mailbox_id,
                                 'is_transport_rule', is_transport_rule)
      INTO v_before;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- WP3 audit coverage: configuration deletion (core).
    PERFORM audit_write(
        p_actor, 'rule_config_delete', 'rule', p_rule_id,
        v_before, NULL, NULL, NULL, 'core');

    RETURN TRUE;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rule_config_template_create.sql
-- Create and audit a personal rule from a template bound by the Rust server.
-- The gateway supplies the authenticated actor's primary mailbox (R2).

CREATE OR REPLACE FUNCTION rule_config_template_create(
    p_actor       BIGINT,
    p_mailbox_id  BIGINT,
    p_name        TEXT,
    p_conditions  JSONB,
    p_actions     JSONB
) RETURNS BIGINT AS $$
DECLARE
    v_id BIGINT;
BEGIN
    PERFORM public.rule_template_require_pipeline(p_actor);
    IF p_mailbox_id IS NULL OR p_mailbox_id <= 0
       OR NOT public.rule_personal_can_create(p_mailbox_id, p_actor) THEN
        RAISE EXCEPTION 'mailbox_id required for template instantiation'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments"}';
    END IF;

    PERFORM public.rule_validate_conditions(p_conditions, false);
    PERFORM public.rule_validate_actions(p_actions, false);

    INSERT INTO rules (mailbox_id, name, enabled, priority, run_on, conditions, actions, stop_processing)
    VALUES (p_mailbox_id, p_name, TRUE, 0, 'server', p_conditions, p_actions, FALSE)
    RETURNING id INTO v_id;

    -- WP3 audit coverage: template instantiation writes a rule (core).
    PERFORM audit_write(
        p_actor, 'rule_config_template_create', 'rule', v_id,
        NULL,
        jsonb_build_object('name', p_name,
                           'mailbox_id', p_mailbox_id,
                           'source', 'template'),
        NULL, NULL, 'core');

    PERFORM public.rule_personal_changed(p_mailbox_id, p_actor, 'rule.create', v_id);
    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/deliver_group_vacation.sql
-- deliver_group_vacation.sql: Phase 6 patches for deliver().
-- Adds distribution group expansion and vacation auto-reply.

-- audit: EXEMPT inbound mail delivery transport reducer; not an admin/governance control mutation
CREATE OR REPLACE FUNCTION deliver(
  p_raw_ref         TEXT,
  p_message_id      TEXT,
  p_from_addr       TEXT,
  p_from_name       TEXT,
  p_rcpt_addr       TEXT,
  p_to_addrs        JSONB,
  p_cc_addrs        JSONB,
  p_bcc_addrs       JSONB,
  p_subject         TEXT,
  p_in_reply_to     TEXT,
  p_references_hdr  TEXT,
  p_body_text       TEXT,
  p_body_html       TEXT,
  p_size_bytes      BIGINT,
  p_has_attachments BOOL,
  p_sent_at         TIMESTAMPTZ,
  p_spf_result      TEXT,
  p_dkim_result     TEXT,
  p_dmarc_result    TEXT,
  p_spam_score      REAL,
  p_spam_headers    JSONB,
  p_vote_response   TEXT DEFAULT NULL,
  p_crypto_type     TEXT DEFAULT NULL,
  p_is_external       BOOL DEFAULT FALSE,
  p_sender_display_name TEXT DEFAULT NULL,
  p_is_name_spoof     BOOL DEFAULT FALSE,
  p_depth           INT DEFAULT 0,
  p_list_id         TEXT DEFAULT NULL,
  p_smime_status        TEXT DEFAULT NULL,
  p_smime_signer_email  TEXT DEFAULT NULL,
  p_smime_signer_cn     TEXT DEFAULT NULL,
  p_smime_issuer_cn     TEXT DEFAULT NULL,
  p_is_encrypted        BOOLEAN DEFAULT FALSE, -- SP1: TRUE = encrypted-at-rest (raw_ref is ciphertext); null the body cols
  -- Attachment-metadata source: the sender's own message (draft id + its
  -- received_at) to copy message_attachments rows FROM, onto THIS delivered
  -- copy's own (message_id, received_at) key. NULL for callers with no such
  -- source (genuine external-inbound SMTP — no prior message_attachments rows
  -- exist to copy from; vacation auto-reply / NDR / DSN system messages).
  p_source_message_id   BIGINT DEFAULT NULL,
  p_source_received_at  TIMESTAMPTZ DEFAULT NULL
) RETURNS BIGINT AS $$
DECLARE
  v_mailbox         RECORD;
  v_folder_id       BIGINT;
  v_inbox_tag_id    BIGINT;
  v_spam_tag_id     BIGINT;
  v_message_id      BIGINT;
  v_received_at     TIMESTAMPTZ;
  v_thread_id       TEXT;
  v_imap_uid        BIGINT;
  v_spam_threshold  REAL := 5.0;
  v_member          RECORD;
  v_vacation        RECORD;
  v_domain          TEXT;
  v_is_local        BOOL;
  v_sender_is_internal BOOL;
  v_send_reply      BOOL;
  v_reply_text      TEXT;
  v_reply_html      TEXT;
  v_is_muted        BOOL := FALSE;
  v_muted_tag_id    BIGINT;
  v_is_first_time   BOOL := TRUE;
  v_group_id        BIGINT;
BEGIN
  -- 1. Resolve the target mailbox (alias → mailbox, or direct mailbox email)
  SELECT mb.* INTO v_mailbox
  FROM mailboxes mb
  JOIN aliases a ON a.mailbox_id = mb.id
  WHERE lower(a.email) = lower(p_rcpt_addr)
    AND mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';

  IF v_mailbox.id IS NULL THEN
    -- lower(email) match, index-backed by mailboxes_email_lower_idx: a mailbox
    -- stored with any uppercase (the unique index is on lower(email), so mixed
    -- case is allowed) must still be deliverable — case-sensitive '=' left such
    -- addresses silently undeliverable.
    SELECT * INTO v_mailbox FROM mailboxes
    WHERE lower(email) = lower(p_rcpt_addr)
      AND mailbox_lifecycle_delivery_mode(id) <> 'rejecting';
  END IF;

  IF v_mailbox.id IS NULL THEN
    v_domain := split_part(p_rcpt_addr, '@', 2);
    SELECT mb.* INTO v_mailbox
    FROM mailboxes mb
    JOIN domains d ON d.catch_all_mailbox_id = mb.id
    WHERE lower(d.name) = lower(v_domain)
      AND mailbox_lifecycle_delivery_mode(mb.id) <> 'rejecting';
  END IF;

  IF v_mailbox.id IS NULL THEN
    RAISE EXCEPTION 'no mailbox for %', p_rcpt_addr
      USING ERRCODE = 'BZ007', HINT = jsonb_build_object('type', 'no_mailbox', 'rcpt', p_rcpt_addr)::TEXT;
  END IF;

  -- Cycle guard: abort if recursion depth exceeds 10 (max nested groups).
  IF p_depth > 10 THEN
    RAISE EXCEPTION 'delivery_loop: distribution group nesting exceeded max depth';
  END IF;

  -- 1a. Distribution group expansion (detected via satellite table, not type enum)
  SELECT id INTO v_group_id FROM distribution_groups WHERE mailbox_id = v_mailbox.id;

  IF v_group_id IS NOT NULL THEN
    FOR v_member IN
      SELECT m.mailbox_id AS id FROM expand_group(v_group_id) m ORDER BY m.mailbox_id
    LOOP
      -- Per-member subtransaction: one member's over-quota (BZ001) / no-mailbox (BZ007)
      -- must NOT roll back delivery to the whole list (a 300-10,000-user static list
      -- almost always has one over-quota or disabled member). Skip + WARN the failing
      -- member; the rest still receive. expand_group already filters disabled/receive-
      -- disabled members, so the common residual failure here is over-quota.
      BEGIN
        -- Deliver individually to each member's primary email
        PERFORM deliver(
          p_raw_ref, p_message_id, p_from_addr, p_from_name,
          (SELECT email FROM mailboxes WHERE id = v_member.id),
          p_to_addrs, p_cc_addrs, p_bcc_addrs, p_subject,
          p_in_reply_to, p_references_hdr, p_body_text, p_body_html,
          p_size_bytes, p_has_attachments, p_sent_at,
          p_spf_result, p_dkim_result, p_dmarc_result,
          p_spam_score, p_spam_headers,
          p_vote_response, p_crypto_type,
          p_is_external, p_sender_display_name, p_is_name_spoof,
          p_depth + 1, p_list_id,
          p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn,
          -- SP1: thread encrypted-at-rest flag through to each member copy. Omitting it
          -- defaulted FALSE → members kept CLEARTEXT body cols even when the send was
          -- encrypted (raw_ref ciphertext but plaintext-at-rest body cache leak).
          p_is_encrypted => p_is_encrypted,
          -- Thread the attachment-metadata source through group fan-out too, so a
          -- distribution-group send with attachments doesn't regress the same way.
          p_source_message_id => p_source_message_id,
          p_source_received_at => p_source_received_at
        );
      EXCEPTION WHEN OTHERS THEN
        RAISE WARNING 'distribution group % fan-out: delivery to member % skipped: %',
          v_group_id, v_member.id, SQLERRM;
      END;
    END LOOP;
    RETURN NULL; -- group itself doesn't get a message row
  END IF;

  -- Canonical lock order: mailboxes FOR UPDATE before check_quota()/tags/messages/journal.
  PERFORM 1 FROM mailboxes WHERE id = v_mailbox.id FOR UPDATE;

  -- 2. Quota check (advisory early-exit; atomic enforcement at step 7b)
  IF NOT check_quota(v_mailbox.id, p_size_bytes) THEN
    RAISE EXCEPTION 'mailbox % is over quota', v_mailbox.id
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  -- 3. Spam threshold
  SELECT (value #>> '{}')::REAL INTO v_spam_threshold
  FROM system_config WHERE key = 'spam_threshold';
  v_spam_threshold := coalesce(v_spam_threshold, 5.0);

  -- 4. Target tag (Inbox or Spam) — tag system with exclusivity
  v_inbox_tag_id := get_tag_id('Inbox', v_mailbox.id);
  v_spam_tag_id  := get_tag_id('Spam', v_mailbox.id);

  IF v_inbox_tag_id IS NULL THEN
    RAISE EXCEPTION 'mailbox % has no Inbox tag', v_mailbox.id
      USING ERRCODE = 'BZ008', HINT = jsonb_build_object('type', 'missing_inbox', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  IF v_mailbox.spam_folder_enabled
    AND p_spam_score IS NOT NULL
    AND p_spam_score >= v_spam_threshold THEN
    v_folder_id := COALESCE(v_spam_tag_id, v_inbox_tag_id);
  ELSE
    v_folder_id := v_inbox_tag_id;
  END IF;

  -- 5. Thread ID
  v_thread_id := compute_thread_id(p_message_id, p_in_reply_to, p_references_hdr, v_mailbox.id);

  -- 5b. First-time sender check (skip if feature toggle disabled)
  -- is_first_time defaults to TRUE; set to FALSE if a prior message from
  -- the same from_addr exists in this mailbox.
  IF current_setting('app.skip_external_sender_first_time', true) IS DISTINCT FROM 'true' THEN
    -- messages.from_addr is stored case-preserved (the gateway does not lowercase it),
    -- so compare case-insensitively. Comparing stored case vs lower(p_from_addr) made
    -- every message from a mixed-case sender (e.g. John.Doe@Example.com) look first-time,
    -- firing the external-sender banner every time and defeating its purpose.
    v_is_first_time := NOT EXISTS(
      SELECT 1 FROM messages
      WHERE mailbox_id = v_mailbox.id
        AND lower(from_addr) = lower(p_from_addr)
      LIMIT 1
    );
  END IF;

  -- 5a. Mute / Ignore Conversation (Gmail "Mute"): a muted thread carries the
  -- Muted tag on ≥1 of its messages, applied via Email/set or the mute_thread
  -- rule action in rule_engine.sql. A reply to such a thread skips the Inbox
  -- (auto-archived — step 7 tags it Muted only, no Inbox location), so the
  -- conversation stays quiet but remains in All Mail / search.
  v_muted_tag_id := get_tag_id('Muted', v_mailbox.id);
  IF v_muted_tag_id IS NOT NULL THEN
    v_is_muted := EXISTS(
      SELECT 1 FROM message_tags mt
      JOIN tags t ON t.id = mt.tag_id
      JOIN messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
      WHERE m.thread_id = v_thread_id
        AND m.mailbox_id = v_mailbox.id
        AND t.name = 'Muted'
    );

    -- Breakout: an explicit To/Cc recipient overrides the mute (the reply is
    -- directed at this user, so it should reach the Inbox).
    IF v_is_muted AND EXISTS (
      SELECT 1 FROM jsonb_array_elements(COALESCE(p_to_addrs, '[]'::jsonb)) AS elem
      WHERE lower(btrim(elem->>'email')) = lower(btrim(p_rcpt_addr))
      UNION ALL
      SELECT 1 FROM jsonb_array_elements(COALESCE(p_cc_addrs, '[]'::jsonb)) AS elem
      WHERE lower(btrim(elem->>'email')) = lower(btrim(p_rcpt_addr))
    ) THEN
      v_is_muted := FALSE;
    END IF;
  END IF;

  -- 6. IMAP UID
  v_imap_uid := next_imap_uid_for_tag(v_folder_id);

  -- 7. Insert message (folder_id kept for backward compat, synced by primary tag trigger)
  INSERT INTO messages (
    mailbox_id, folder_id,
    message_id, subject, from_addr, from_name,
    to_addrs, cc_addrs, bcc_addrs,
    in_reply_to, references_hdr,
    body_text, body_html,
    size_bytes, has_attachments,
    thread_id, raw_ref, sent_at,
    spf_result, dkim_result, dmarc_result,
    spam_score, spam_headers,
    vote_response, crypto_type,
    is_external, sender_display_name, is_name_spoof, is_first_time,
    imap_uid, imap_modseq,
    held, received_at,
    list_id,
    smime_status, smime_signer_email, smime_signer_cn, smime_issuer_cn
  ) VALUES (
    v_mailbox.id, v_folder_id,
    p_message_id, p_subject, p_from_addr, p_from_name,
    p_to_addrs, p_cc_addrs, p_bcc_addrs,
    p_in_reply_to, p_references_hdr,
    -- SP1 encrypted-at-rest: store NO cleartext for the encrypted recipient copy.
    -- raw_ref carries the ciphertext; the FTS trigger blanks body_tsv from a NULL
    -- body_text. subject stays (S/MIME headers are unencrypted).
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_text END,
    CASE WHEN p_is_encrypted THEN NULL ELSE p_body_html END,
    p_size_bytes, p_has_attachments,
    v_thread_id, p_raw_ref, p_sent_at,
    p_spf_result, p_dkim_result, p_dmarc_result,
    p_spam_score, p_spam_headers,
    -- SP1: tie the at-rest crypto discriminator to the SAME flag that nulls the
    -- body cols (p_is_encrypted) so they can never diverge. Without this the
    -- encrypted recipient copy stored body=NULL but crypto_type=NULL, and the
    -- decrypt-on-read gate (mail_decrypt.go: cryptoType=='smime-encrypted') +
    -- the V029 FTS guard both silently skipped it → blank, unreadable mail.
    -- When NOT encrypted, preserve the inbound-detected p_crypto_type.
    p_vote_response, CASE WHEN p_is_encrypted THEN 'smime-encrypted' ELSE p_crypto_type END,
    p_is_external, p_sender_display_name, p_is_name_spoof, v_is_first_time,
    v_imap_uid, COALESCE(v_mailbox.jmap_email_state, 0) + 2,
    v_mailbox.litigation_hold, now(),
    normalize_list_id(p_list_id),
    p_smime_status, p_smime_signer_email, p_smime_signer_cn, p_smime_issuer_cn
  ) RETURNING id, received_at INTO v_message_id, v_received_at;

  -- 7a. Add tag (trigger enforces location exclusivity and updates counters)
  IF v_is_muted THEN
    -- No location tag → All Mail only; add Muted label for tracking
    PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Muted', v_mailbox.id, 'deliver', FALSE);
  ELSE
    PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ,
      CASE WHEN v_folder_id = v_spam_tag_id THEN 'Spam' ELSE 'Inbox' END,
      v_mailbox.id, 'deliver', TRUE);

    -- Focused/Other split: only for a message that actually landed in Inbox
    -- (not Spam). classify_focus (deterministic, first-match-wins) decides; a
    -- TRUE verdict adds the 'Other' tag (absence = Focused). The Other tag's
    -- counters come free from the message_tags counter trigger.
    IF v_folder_id = v_inbox_tag_id
       AND classify_focus(v_mailbox.id, p_from_addr, p_is_external, v_is_first_time, p_list_id) THEN
      PERFORM tag_message(v_message_id, now()::TIMESTAMPTZ, 'Other', v_mailbox.id, 'deliver', FALSE);
    END IF;
  END IF;

  -- 7a2. Copy attachment metadata (message_attachments rows) from the source
  -- message (the sender's own draft) onto THIS delivered copy's own (message_id,
  -- received_at) key. jmap_email_get / message_to_jmap_email project attachments
  -- and inlineImages by joining message_attachments on (message_id, received_at)
  -- per copy — without this, a locally-delivered copy (send() → deliver() for a
  -- local recipient) carried has_attachments=TRUE but zero message_attachments
  -- rows: Email/get showed attachments:[] / inlineImages:null and cid: images
  -- rendered as raw text. Mirrors the copy jmap_email_submission_set already does
  -- onto the SENT copy. p_source_message_id is NULL for callers with nothing to
  -- copy from (see the parameter's doc comment above).
  IF p_source_message_id IS NOT NULL AND p_has_attachments THEN
    INSERT INTO message_attachments
      (message_id, received_at, blob_sha256, content_type, filename, content_id, disposition, size_bytes)
    SELECT v_message_id, v_received_at, ma.blob_sha256, ma.content_type, ma.filename,
           ma.content_id, ma.disposition, ma.size_bytes
    FROM message_attachments ma
    WHERE ma.message_id = p_source_message_id AND ma.received_at = p_source_received_at;
  END IF;

  -- 7b. Atomic quota enforcement (serialized via row lock, prevents TOCTOU race)
  UPDATE mailboxes
  SET used_bytes = used_bytes + p_size_bytes
  WHERE id = v_mailbox.id
    AND used_bytes + p_size_bytes <= quota_bytes;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'mailbox % is over quota (needed % bytes, available %)',
      v_mailbox.id, p_size_bytes,
      (SELECT quota_bytes - used_bytes FROM mailboxes WHERE id = v_mailbox.id)
      USING ERRCODE = 'BZ001', HINT = jsonb_build_object('type', 'over_quota', 'mailbox_id', v_mailbox.id)::TEXT;
  END IF;

  -- 7c. Domain-level quota enforcement
  DECLARE
    v_domain_quota BIGINT;
    v_domain_used  BIGINT;
  BEGIN
    SELECT d.quota_bytes, COALESCE(SUM(mb.used_bytes), 0) + p_size_bytes
    INTO v_domain_quota, v_domain_used
    FROM domains d
    LEFT JOIN mailboxes mb ON mb.domain_id = d.id
    WHERE d.id = v_mailbox.domain_id
    GROUP BY d.id, d.quota_bytes;

    IF v_domain_quota IS NOT NULL AND v_domain_used > v_domain_quota THEN
      RAISE EXCEPTION 'domain % is over quota (needed % bytes, available %)',
        v_mailbox.domain_id, p_size_bytes,
        v_domain_quota - v_domain_used + p_size_bytes
        USING ERRCODE = 'BZ009', HINT = jsonb_build_object('type', 'domain_over_quota', 'domain_id', v_mailbox.domain_id)::TEXT;
    END IF;
  END;

  -- 8. Rules (test-isolation GUC only; feature.rules_engine retired in V311)
  IF current_setting('app.skip_rules', true) IS DISTINCT FROM 'true' THEN
    PERFORM apply_rules(v_message_id, now()::TIMESTAMPTZ, v_mailbox.id, 'server');
  END IF;

  -- 10. Retention + journal (best-effort: journal failure must not abort delivery;
  --     skip tag_retention if a delivery rule 'discard'ed the message at step 8).
  IF current_setting('app.skip_retention', true) IS DISTINCT FROM 'true'
     AND EXISTS (
       SELECT 1 FROM messages
        WHERE id = v_message_id AND received_at = v_received_at AND mailbox_id = v_mailbox.id
     ) THEN
    PERFORM tag_retention(v_message_id, v_received_at, v_mailbox.id);
  END IF;
  IF current_setting('app.skip_journaling', true) IS DISTINCT FROM 'true' THEN
    BEGIN
      PERFORM journal_if_policy_matches(
        p_message_id, p_from_addr, p_rcpt_addr, p_raw_ref,
        v_mailbox.domain_id, 'inbound'
      );
    EXCEPTION WHEN OTHERS THEN
      -- Journal enqueue failure is logged but does not block delivery.
      NULL;
    END;
  END IF;

  -- 11. Vacation auto-reply (test-isolation GUC only; feature.vacation retired in V311)
  IF current_setting('app.skip_vacation', true) IS DISTINCT FROM 'true' THEN
    SELECT * INTO v_vacation FROM vacation_settings
    WHERE mailbox_id = v_mailbox.id
      AND enabled = TRUE
      AND (start_date IS NULL OR start_date <= CURRENT_DATE)
      AND (end_date IS NULL OR end_date >= CURRENT_DATE);

    -- RFC 3834: never auto-reply to spam, mailing-list traffic, or a null/empty
    -- return-path. Auto-replying to spam (almost always a forged third party) is
    -- backscatter that gets the server blacklisted; list mail must not be answered;
    -- an empty Return-Path means a bounce/null sender. v_folder_id = v_spam_tag_id
    -- catches the spam-foldered case; the p_spam_score check also catches a high-spam
    -- message that stayed in Inbox because spam_folder_enabled is off.
    IF v_vacation.mailbox_id IS NOT NULL
       AND v_folder_id IS DISTINCT FROM v_spam_tag_id
       AND NOT (p_spam_score IS NOT NULL AND p_spam_score >= v_spam_threshold)
       AND p_list_id IS NULL
       AND p_from_addr IS NOT NULL AND p_from_addr <> '' THEN
    -- Rate limit: one reply per sender per day
    IF NOT EXISTS (
      SELECT 1 FROM vacation_replies
      WHERE sender_email = lower(p_from_addr)
        AND mailbox_id = v_mailbox.id
        AND replied_at > now() - interval '1 day'
    ) THEN
      -- Sender locality (independent of the legacy only_contacts gate): a sender is
      -- internal when their address is a local mailbox or on a local domain.
      v_domain := split_part(lower(p_from_addr), '@', 2);
      SELECT EXISTS(SELECT 1 FROM mailboxes WHERE email = lower(p_from_addr))
          OR EXISTS(SELECT 1 FROM domains WHERE lower(name) = v_domain AND is_local)
        INTO v_sender_is_internal;

      -- Decide whether to reply at all.
      v_send_reply := TRUE;

      -- Legacy only_contacts gate: when set, never reply to non-local senders.
      IF v_vacation.only_contacts AND NOT v_sender_is_internal THEN
        v_send_reply := FALSE;
      END IF;

      -- A5 external-audience gate (only applies to EXTERNAL senders):
      --   'none'     → never auto-reply to external senders
      --   'contacts' → reply only when the sender is in the OWNER's address book
      --   'all'      → reply to every external sender
      IF v_send_reply AND NOT v_sender_is_internal THEN
        IF v_vacation.external_audience = 'none' THEN
          v_send_reply := FALSE;
        ELSIF v_vacation.external_audience = 'contacts' THEN
          v_send_reply := EXISTS (
            SELECT 1
            FROM contacts c
            JOIN addressbooks ab ON ab.id = c.addressbook_id
            WHERE ab.mailbox_id = v_mailbox.id
              AND EXISTS (
                SELECT 1 FROM jsonb_array_elements(c.emails) e
                WHERE lower(e->>'address') = lower(p_from_addr)
              )
          );
        END IF;
        -- 'all' leaves v_send_reply = TRUE.
      END IF;

      IF v_send_reply THEN
        -- Body selection: external sender uses the external body when present;
        -- internal senders (and a blank external body) fall back to the internal body.
        IF v_sender_is_internal OR v_vacation.body_external IS NULL THEN
          v_reply_text := COALESCE(v_vacation.body_text, '');
          v_reply_html := COALESCE(v_vacation.body_html, v_vacation.body_text);
        ELSE
          v_reply_text := COALESCE(v_vacation.body_external, '');
          v_reply_html := COALESCE(v_vacation.body_external_html, v_vacation.body_external);
        END IF;

        PERFORM send(
          NULL, v_mailbox.id, 'internal://vacation-reply',
          '<vacation-' || v_mailbox.id || '-' || extract(epoch from now())::bigint || '@mailserver>',
          v_mailbox.email,
          jsonb_build_array(jsonb_build_object('email', lower(p_from_addr))),
          '[]'::jsonb, '[]'::jsonb,
          coalesce(v_vacation.subject, 'Out of office'),
          p_message_id, '',
          v_reply_text,
          v_reply_html,
          0, FALSE, NULL
        );

        INSERT INTO vacation_replies (sender_email, mailbox_id, vacation_start, replied_at)
        VALUES (lower(p_from_addr), v_mailbox.id, COALESCE(v_vacation.start_date, CURRENT_DATE), now())
        ON CONFLICT (sender_email, mailbox_id, vacation_start) DO UPDATE SET replied_at = now();
      END IF;
    END IF;
  END IF;
  END IF; -- app.skip_vacation

  -- 12. Trace
  PERFORM trace(p_message_id, 'received', p_from_addr, p_rcpt_addr,
    NULL, jsonb_build_object('mailbox_id', v_mailbox.id, 'spam_score', p_spam_score));

  -- 13. Notify & 14. Push intent: skip if an inbound rule 'discard'ed the message
  --     at step 8 (delete_draft_message already emitted the precise 'destroyed' delta).
  IF EXISTS (
    SELECT 1 FROM messages
     WHERE id = v_message_id
       AND received_at = v_received_at
       AND mailbox_id = v_mailbox.id
  ) THEN
    PERFORM notify_state_change(v_mailbox.id, v_folder_id, v_message_id, 'created');

    -- 14. Push intent (QoL #9): enqueue for the mail-push worker when the feature is
    -- ON, the message did not land in Spam, and the thread isn't muted. The worker
    -- (pushjobs) re-checks push_should_notify (prefs / VIP / DND) before dispatching
    -- — this is only the cheap in-txn enqueue. Idempotent per delivered row via
    -- UNIQUE (mailbox_id, message_id).
    IF v_folder_id IS DISTINCT FROM v_spam_tag_id
       AND NOT v_is_muted THEN
      INSERT INTO push_intents (mailbox_id, message_id, received_at)
      VALUES (v_mailbox.id, v_message_id, v_received_at)
      ON CONFLICT (mailbox_id, message_id) DO NOTHING;
    END IF;
  END IF;

  RETURN v_message_id;
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/scheduled_action_rules_retro.sql
-- Legacy `rules_retro` handler for sweeps enqueued before V321.
-- Batches the mailbox's historical messages in the requested window through
-- apply_rules with p_organize_only=TRUE (send-time actions are suppressed there,
-- so no historical mail is ever re-sent) and, when a single rule was requested,
-- the p_rule_id filter. Caps the batch and reports an honest truncation flag.
--
-- payload = {rule_id (nullable), window '90d'|'1y'|'all'}; mailbox is the owner column.
-- The processed count + truncated flag are written back onto the action's own
-- payload so the status endpoint can surface "applied to N messages".
-- Returns the dispatcher status JSON {status:'ok'|..., note, processed, truncated}.
CREATE OR REPLACE FUNCTION scheduled_action_rules_retro(p_action scheduled_actions)
RETURNS JSONB AS $$
DECLARE
    v_mailbox_id BIGINT := p_action.mailbox_id;
    v_rule_id    BIGINT;
    v_window     TEXT;
    v_cutoff     TIMESTAMPTZ;
    v_msg        RECORD;
    v_seen          INT      := 0;
    v_processed     INT      := 0;
    v_truncated     BOOLEAN  := FALSE;
    c_cap CONSTANT INT := 5000;  -- ponytail: fixed cap; make it a system_config knob if a tenant needs deeper sweeps
BEGIN
    PERFORM public.work_queue_require_worker();
    IF v_mailbox_id IS NULL THEN
        RETURN jsonb_build_object('status','ok','note','no mailbox','processed',0,'truncated',false);
    END IF;

    -- Acquire the writer lock before any action can lock a message. Location
    -- actions also require FOR UPDATE, so take that mode at sweep entry.
    PERFORM 1 FROM mailboxes WHERE id = v_mailbox_id FOR UPDATE;

    v_rule_id := NULLIF(p_action.payload->>'rule_id','')::BIGINT;
    v_window  := COALESCE(p_action.payload->>'window','90d');

    v_cutoff := CASE v_window
        WHEN '90d' THEN now() - interval '90 days'
        WHEN '1y'  THEN now() - interval '1 year'
        WHEN 'all' THEN NULL
        ELSE now() - interval '90 days'
    END;

    -- Sweep newest-first; pull one past the cap to detect truncation honestly.
    -- Every organizing action in apply_action (move_to, flag, mark_read,
    -- categorize, archive, delete, discard) already emits its own precise journal row
    -- ('updated' or 'destroyed') + state bump via notify_state_change (#554).
    -- Non-matching candidates therefore emit ZERO spurious journal rows.
    FOR v_msg IN
        SELECT id, received_at
        FROM messages
        WHERE mailbox_id = v_mailbox_id
          AND (v_cutoff IS NULL OR received_at >= v_cutoff)
        ORDER BY received_at DESC
        LIMIT c_cap + 1
    LOOP
        v_seen := v_seen + 1;
        IF v_seen > c_cap THEN
            v_truncated := TRUE;
            EXIT;
        END IF;
        -- organize_only=TRUE: send-time actions are no-ops (no mass re-send).
        PERFORM apply_rules(v_msg.id, v_msg.received_at, v_mailbox_id, 'server', TRUE, v_rule_id);
        v_processed := v_processed + 1;
    END LOOP;

    -- Persist the outcome onto the action so the status read path can report it.
    UPDATE scheduled_actions
       SET payload = payload || jsonb_build_object('processed', v_processed, 'truncated', v_truncated)
     WHERE id = p_action.id AND mailbox_id = v_mailbox_id AND action_kind = 'rules_retro';

    RETURN jsonb_build_object(
        'status','ok',
        'note', format('applied to %s message(s)%s', v_processed,
                       CASE WHEN v_truncated THEN ' (truncated at cap)' ELSE '' END),
        'processed', v_processed,
        'truncated', v_truncated);
END;
$$ LANGUAGE plpgsql;

-- Source: sql/reducers/rules_retro_workqueue.sql
-- Call only while holding the mailbox row lock. Legacy actions count until
-- their dispatcher settles them.
CREATE OR REPLACE FUNCTION public.rules_retro_active_count(p_mailbox_id BIGINT)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
    SELECT (SELECT count(*) FROM public.rules_retro_sweeps
             WHERE mailbox_id = p_mailbox_id AND status IN ('pending','processing'))
         + (SELECT count(*) FROM public.scheduled_actions
             WHERE mailbox_id = p_mailbox_id AND action_kind = 'rules_retro'
               AND status IN ('pending','enqueued','processing'));
$$;

-- A malformed queue payload can be dead-lettered without acquiring a mailbox
-- lock. Reclaim sorting and settlement must resolve the same sweep identifier.
CREATE OR REPLACE FUNCTION public.rules_retro_payload_sweep_id(p_payload JSONB)
RETURNS UUID LANGUAGE plpgsql IMMUTABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
    RETURN (p_payload->>'sweep_id')::UUID;
EXCEPTION WHEN invalid_text_representation THEN
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.rules_retro_execute_chunk(
    p_work_item_id BIGINT,
    p_claim_generation BIGINT,
    p_worker_id TEXT,
    p_chunk_limit INT DEFAULT 200
) RETURNS JSONB LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_item public.work_items;
    v_sweep public.rules_retro_sweeps;
    v_sweep_id UUID;
    v_expected_seq INT;
    v_mailbox_id BIGINT;
    v_batch_cap INT;
    v_msg RECORD;
    v_chunk_done INT := 0;
    v_last_received_at TIMESTAMPTZ;
    v_last_id BIGINT;
    v_more BOOLEAN := FALSE;
    v_truncated BOOLEAN := FALSE;
    v_done BOOLEAN;
    v_status TEXT;
BEGIN
    PERFORM public.work_queue_require_worker();
    IF p_chunk_limit IS NULL OR p_chunk_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'rule sweep chunk limit must be between 1 and 500' USING ERRCODE = 'BZ120';
    END IF;

    -- Work item -> mailbox -> sweep -> messages. The reclaimer skips the
    -- locked item, and every write rolls back together if completion loses its fence.
    SELECT * INTO v_item FROM public.work_items WHERE id = p_work_item_id FOR UPDATE;
    IF NOT FOUND OR v_item.kind <> 'rules.retro_chunk' OR v_item.status <> 'leased'
       OR v_item.claim_generation IS DISTINCT FROM p_claim_generation
       OR v_item.locked_by IS DISTINCT FROM p_worker_id THEN
        RETURN jsonb_build_object('status', 'lease_lost');
    END IF;

    v_sweep_id := public.rules_retro_payload_sweep_id(v_item.payload);
    v_expected_seq := (v_item.payload->>'chunk_seq')::INT;
    IF v_sweep_id IS NULL OR v_expected_seq IS NULL OR v_expected_seq < 0 THEN
        RAISE EXCEPTION 'invalid rule sweep chunk payload'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalid_rules_retro_chunk"}';
    END IF;

    SELECT mailbox_id INTO v_mailbox_id FROM public.rules_retro_sweeps WHERE id = v_sweep_id;
    IF FOUND THEN
        PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR UPDATE;
    END IF;
    IF NOT FOUND THEN
        v_status := 'missing';
    ELSE
        SELECT * INTO v_sweep FROM public.rules_retro_sweeps WHERE id = v_sweep_id FOR UPDATE;
        IF NOT FOUND OR v_sweep.status NOT IN ('pending','processing')
           OR v_sweep.next_chunk_seq <> v_expected_seq THEN
            v_status := 'stale_noop';
        END IF;
    END IF;

    IF v_status IS NULL AND NOT v_sweep.apply_all THEN
        PERFORM 1 FROM public.rules
         WHERE id = v_sweep.target_rule_id AND mailbox_id = v_mailbox_id AND NOT is_transport_rule
         FOR KEY SHARE;
        IF NOT FOUND THEN
            UPDATE public.rules_retro_sweeps
               SET status = 'failed', error_message = 'rule_deleted', completed_at = now(), updated_at = now()
             WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id;
            v_status := 'rule_deleted';
        END IF;
    END IF;

    IF v_status IS NULL THEN
        v_batch_cap := LEAST(p_chunk_limit, GREATEST(0, 5000 - v_sweep.processed));
        FOR v_msg IN
            SELECT id, received_at FROM public.messages
             WHERE mailbox_id = v_mailbox_id
               AND (v_sweep.cutoff_at IS NULL OR received_at >= v_sweep.cutoff_at)
               AND received_at <= v_sweep.upper_bound_at
               AND (v_sweep.cursor_received_at IS NULL
                    OR (received_at, id) < (v_sweep.cursor_received_at, v_sweep.cursor_message_id))
             ORDER BY received_at DESC, id DESC
             LIMIT v_batch_cap + 1
        LOOP
            IF v_chunk_done = v_batch_cap THEN
                v_more := TRUE;
                EXIT;
            END IF;
            PERFORM public.apply_rules(
                v_msg.id, v_msg.received_at, v_mailbox_id, 'server', TRUE, v_sweep.target_rule_id);
            v_chunk_done := v_chunk_done + 1;
            v_last_received_at := v_msg.received_at;
            v_last_id := v_msg.id;
        END LOOP;

        v_truncated := v_more AND v_sweep.processed + v_chunk_done >= 5000;
        v_done := NOT v_more OR v_truncated;
        v_status := CASE WHEN v_done THEN 'done' ELSE 'processing' END;
        UPDATE public.rules_retro_sweeps
           SET status = v_status,
               processed = v_sweep.processed + v_chunk_done,
               truncated = v_sweep.truncated OR v_truncated,
               cursor_received_at = COALESCE(v_last_received_at, v_sweep.cursor_received_at),
               cursor_message_id = COALESCE(v_last_id, v_sweep.cursor_message_id),
               next_chunk_seq = v_expected_seq + 1,
               updated_at = now(),
               completed_at = CASE WHEN v_done THEN now() END
         WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id;

        IF NOT v_done THEN
            PERFORM public.work_enqueue('rules.retro_chunk',
                jsonb_build_object('sweep_id', v_sweep_id, 'chunk_seq', v_expected_seq + 1),
                'rules_retro:' || v_sweep_id || ':' || (v_expected_seq + 1), now(), p_max_attempts => 5);
        END IF;
    END IF;

    IF NOT public.work_queue_complete(p_work_item_id, v_item.claim_generation, p_worker_id) THEN
        RAISE EXCEPTION 'rules_retro_execute_chunk: work_queue_complete fence lost';
    END IF;
    RETURN jsonb_build_object('status', v_status);
END;
$$;

-- Called by fail/reclaim with the work item already locked. A stale or
-- malformed item can still be dead-lettered without settling a newer chunk.
CREATE OR REPLACE FUNCTION public.rules_retro_dead_letter(p_payload JSONB, p_error TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_sweep_id UUID := public.rules_retro_payload_sweep_id(p_payload);
    v_chunk_seq INT;
    v_mailbox_id BIGINT;
BEGIN
    PERFORM public.work_queue_require_worker();
    BEGIN
        v_chunk_seq := (p_payload->>'chunk_seq')::INT;
    EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
        RETURN;
    END;

    SELECT mailbox_id INTO v_mailbox_id FROM public.rules_retro_sweeps WHERE id = v_sweep_id;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    -- UPDATE acquires the sweep row lock and checks the active sequence together.
    UPDATE public.rules_retro_sweeps
       SET status = 'failed', error_message = public.work_truncate_utf8(p_error, 512),
           completed_at = now(), updated_at = now()
     WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id
       AND status IN ('pending','processing') AND next_chunk_seq = v_chunk_seq;
END;
$$;

-- Called by replay with the dead letter already locked. If the successor
-- enqueue fails, the caller's transaction rolls back the reopen as well.
CREATE OR REPLACE FUNCTION public.rules_retro_reopen(p_payload JSONB)
RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_sweep_id UUID := public.rules_retro_payload_sweep_id(p_payload);
    v_chunk_seq INT := (p_payload->>'chunk_seq')::INT;
    v_mailbox_id BIGINT;
    v_sweep public.rules_retro_sweeps;
BEGIN
    PERFORM public.work_queue_require_worker();
    SELECT mailbox_id INTO v_mailbox_id FROM public.rules_retro_sweeps WHERE id = v_sweep_id;
    IF FOUND THEN
        PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR UPDATE;
    END IF;
    IF FOUND THEN
        SELECT * INTO v_sweep FROM public.rules_retro_sweeps WHERE id = v_sweep_id FOR UPDATE;
    END IF;
    IF NOT FOUND OR v_sweep.status <> 'failed' OR v_sweep.next_chunk_seq IS DISTINCT FROM v_chunk_seq THEN
        RAISE EXCEPTION 'rule sweep no longer has this failed chunk'
            USING ERRCODE = 'BZ040', HINT = '{"type":"rules_retro_stale_chunk"}';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.rules_retro_sweeps
         WHERE mailbox_id = v_mailbox_id AND dedup_key = v_sweep.dedup_key
           AND status IN ('pending','processing')
        UNION ALL
        SELECT 1 FROM public.scheduled_actions
         WHERE mailbox_id = v_mailbox_id AND action_kind = 'rules_retro' AND dedup_key = v_sweep.dedup_key
           AND status IN ('pending','enqueued','processing')
    ) THEN
        RAISE EXCEPTION 'a replacement rule sweep is already active'
            USING ERRCODE = 'BZ040', HINT = '{"type":"rules_retro_replacement_active"}';
    END IF;
    IF public.rules_retro_active_count(v_mailbox_id) >= 3 THEN
        RAISE EXCEPTION 'mailbox has three active rule sweeps'
            USING ERRCODE = 'BZ122', HINT = '{"type":"rules_retro_cap"}';
    END IF;

    UPDATE public.rules_retro_sweeps
       SET status = 'processing', error_message = NULL, completed_at = NULL, updated_at = now()
     WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id;
END;
$$;

REVOKE ALL ON FUNCTION
    public.rules_retro_active_count(bigint),
    public.rules_retro_payload_sweep_id(jsonb),
    public.rules_retro_execute_chunk(bigint,bigint,text,integer),
    public.rules_retro_dead_letter(jsonb,text),
    public.rules_retro_reopen(jsonb)
FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION
    public.rules_retro_active_count(bigint),
    public.rules_retro_payload_sweep_id(jsonb),
    public.rules_retro_execute_chunk(bigint,bigint,text,integer),
    public.rules_retro_dead_letter(jsonb,text),
    public.rules_retro_reopen(jsonb)
TO setjoin_worker;

-- Source: sql/reducers/rules_apply_retroactive.sql
-- Caller-bound enqueue for historical mail organization. The mailbox lock
-- serializes deduplication and admission with other enqueues and DLQ replay.
CREATE OR REPLACE FUNCTION public.rules_apply_retroactive(
    p_mailbox_id BIGINT,
    p_rule_id    BIGINT DEFAULT NULL,
    p_window     TEXT DEFAULT '90d'
) RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_privileged BOOLEAN := public.rls_caller_is_privileged();
    v_actor_id BIGINT;
    v_ctx_mailbox BIGINT;
    v_owner_id BIGINT;
    v_dedup TEXT;
    v_existing UUID;
    v_active BIGINT;
    v_upper TIMESTAMPTZ := now();
    v_cutoff TIMESTAMPTZ;
    v_estimate BIGINT;
    v_id UUID;
BEGIN
    IF p_mailbox_id IS NULL THEN
        RAISE EXCEPTION 'mailbox is required'
            USING ERRCODE = 'BZ120', HINT = '{"type":"mailbox_required"}';
    END IF;

    IF NOT v_privileged THEN
        v_actor_id := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
        v_ctx_mailbox := NULLIF(current_setting('app.current_mailbox_id', true), '')::BIGINT;
        IF v_actor_id IS NULL OR v_ctx_mailbox IS DISTINCT FROM p_mailbox_id THEN
            RAISE EXCEPTION 'mailbox owner context required' USING ERRCODE = 'BZ003';
        END IF;
    END IF;

    IF p_window IS NULL OR p_window NOT IN ('90d','1y','all') THEN
        RAISE EXCEPTION 'invalid retro window %', p_window
            USING ERRCODE = 'BZ120',
                  HINT = jsonb_build_object('type','bad_window','window',p_window)::TEXT;
    END IF;

    SELECT user_id INTO v_owner_id FROM public.mailboxes
     WHERE id = p_mailbox_id FOR UPDATE;
    IF (NOT FOUND AND NOT v_privileged)
        OR (NOT v_privileged AND v_owner_id IS DISTINCT FROM v_actor_id) THEN
        RAISE EXCEPTION 'mailbox owner context required' USING ERRCODE = 'BZ003';
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox not found' USING ERRCODE = 'BZ120';
    END IF;

    IF p_rule_id IS NOT NULL THEN
        -- Verify the target under the mailbox lock. A key-share lock also
        -- serializes with legacy paths that delete the rule directly.
        PERFORM 1 FROM public.rules
         WHERE id = p_rule_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule
         FOR KEY SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'rule not found for mailbox'
                USING ERRCODE = 'BZ121', HINT = '{"type":"rule_not_found"}';
        END IF;
    END IF;

    v_dedup := 'rules_retro:' || p_mailbox_id || ':' || COALESCE(p_rule_id::TEXT, 'all');
    SELECT id INTO v_existing FROM public.rules_retro_sweeps
     WHERE mailbox_id = p_mailbox_id AND dedup_key = v_dedup
       AND status IN ('pending','processing');
    IF FOUND THEN
        RETURN v_existing;
    END IF;
    SELECT id INTO v_existing FROM public.scheduled_actions
     WHERE mailbox_id = p_mailbox_id AND action_kind = 'rules_retro' AND dedup_key = v_dedup
       AND status IN ('pending','enqueued','processing');
    IF FOUND THEN
        RETURN v_existing;
    END IF;

    SELECT public.rules_retro_active_count(p_mailbox_id) INTO v_active;
    IF v_active >= 3 THEN
        RAISE EXCEPTION 'mailbox has three active rule sweeps'
            USING ERRCODE = 'BZ122', HINT = '{"type":"rules_retro_cap"}';
    END IF;

    v_cutoff := CASE p_window
        WHEN '90d' THEN v_upper - interval '90 days'
        WHEN '1y' THEN v_upper - interval '1 year'
    END;
    SELECT count(*) INTO v_estimate FROM (
        SELECT 1 FROM public.messages
         WHERE mailbox_id = p_mailbox_id
           AND (v_cutoff IS NULL OR received_at >= v_cutoff)
           AND received_at <= v_upper
         LIMIT 5001
    ) AS candidates;

    INSERT INTO public.rules_retro_sweeps (
        mailbox_id, apply_all, target_rule_id, window_name, cutoff_at, upper_bound_at,
        status, total_estimate, dedup_key
    ) VALUES (
        p_mailbox_id, p_rule_id IS NULL, p_rule_id, p_window, v_cutoff, v_upper,
        'pending', LEAST(v_estimate, 5000), v_dedup
    ) RETURNING id INTO v_id;

    INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
    VALUES (p_mailbox_id, COALESCE(v_actor_id, v_owner_id), 'rule.retro_apply', NULL,
            jsonb_build_object('sweep_id', v_id, 'rule_id', p_rule_id, 'window', p_window));

    INSERT INTO public.jmap_entity_state (mailbox_id, datatype, seq)
    VALUES (p_mailbox_id, 'Rule', 1)
    ON CONFLICT (mailbox_id, datatype) DO UPDATE SET seq = public.jmap_entity_state.seq + 1;
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Rule');

    PERFORM public.work_enqueue('rules.retro_chunk',
        jsonb_build_object('sweep_id', v_id, 'chunk_seq', 0),
        'rules_retro:' || v_id || ':0', now(), p_max_attempts => 5);

    RETURN v_id;
END;
$$;

-- PG 15+ requires the new owner to have CREATE on the containing schema.
DO $$
DECLARE
    v_granted_create BOOLEAN := FALSE;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        IF NOT has_schema_privilege('setjoin_worker', 'public', 'CREATE') THEN
            GRANT CREATE ON SCHEMA public TO setjoin_worker;
            v_granted_create := TRUE;
        END IF;

        ALTER FUNCTION public.rules_apply_retroactive(bigint, bigint, text) OWNER TO setjoin_worker;

        IF v_granted_create THEN
            REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
        END IF;
    END IF;

    REVOKE ALL ON FUNCTION public.rules_apply_retroactive(bigint, bigint, text) FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        GRANT EXECUTE ON FUNCTION public.rules_apply_retroactive(bigint, bigint, text) TO setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        GRANT EXECUTE ON FUNCTION public.rules_apply_retroactive(bigint, bigint, text) TO setjoin_owner;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.rules_apply_retroactive(bigint, bigint, text) TO setjoin_worker;
    END IF;
END;
$$;

-- Source: sql/reducers/work_queue.sql (work_queue_fail)
CREATE OR REPLACE FUNCTION work_queue_fail(
    p_id               BIGINT,
    p_claim_generation INT,
    p_worker_id        TEXT,
    p_error            TEXT,
    p_retry_after_secs DOUBLE PRECISION DEFAULT NULL,
    p_permanent        BOOLEAN DEFAULT FALSE
) RETURNS TABLE(outcome TEXT, dead_letter_id BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_row    public.work_items;
    v_err    TEXT;
    v_delay  DOUBLE PRECISION;
    v_dlq_id BIGINT;
BEGIN
    PERFORM public.work_queue_require_worker();

    SELECT * INTO v_row
      FROM public.work_items
     WHERE id = p_id
       AND status = 'leased'
       AND claim_generation = p_claim_generation
       AND locked_by = p_worker_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'lease_lost'::TEXT, NULL::BIGINT;
        RETURN;
    END IF;

    v_err := public.work_truncate_utf8(COALESCE(NULLIF(p_error, ''), 'unknown error'), 4096);

    IF COALESCE(p_permanent, FALSE) OR v_row.attempts >= v_row.max_attempts THEN
        INSERT INTO public.work_dead_letters (
            work_item_id, kind, payload, idempotency_key, priority,
            attempts, max_attempts, last_error, failed_by, enqueued_at
        )
        VALUES (
            v_row.id, v_row.kind, v_row.payload, v_row.idempotency_key, v_row.priority,
            v_row.attempts, v_row.max_attempts, v_err, p_worker_id, v_row.created_at
        )
        RETURNING id INTO v_dlq_id;

        IF v_row.kind = 'rules.retro_chunk' THEN
            PERFORM public.rules_retro_dead_letter(v_row.payload, v_err);
        END IF;
        DELETE FROM public.work_items WHERE id = v_row.id;
        RETURN QUERY SELECT 'dead_lettered'::TEXT, v_dlq_id;
        RETURN;
    END IF;

    v_delay := GREATEST(
        COALESCE(
            p_retry_after_secs,
            LEAST(30.0 * power(2.0, GREATEST(v_row.attempts - 1, 0)), 3600.0)
        ),
        0.0
    );

    UPDATE public.work_items
       SET status           = 'pending',
           run_at           = now() + make_interval(secs => v_delay),
           lease_expires_at = NULL,
           locked_by        = NULL,
           last_error       = v_err,
           updated_at       = now()
     WHERE id = v_row.id;

    RETURN QUERY SELECT 'retried'::TEXT, NULL::BIGINT;
END;
$$;

-- Source: sql/reducers/work_queue.sql (work_queue_reclaim_expired)
CREATE OR REPLACE FUNCTION work_queue_reclaim_expired(
    p_batch INT DEFAULT 100
) RETURNS TABLE(reclaimed INT, dead_lettered INT)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_batch        INT := GREATEST(COALESCE(p_batch, 100), 1);
    v_reclaimed    INT := 0;
    v_dead         INT := 0;
    v_row          public.work_items;
    v_err          TEXT;
    v_action_id    UUID;
BEGIN
    PERFORM public.work_queue_require_worker();

    FOR v_row IN
        -- Lock the batch before any domain rows. Reclaimers that share
        -- mailboxes settle retro chunks in the same mailbox order.
        WITH expired AS MATERIALIZED (
            SELECT *
              FROM public.work_items
             WHERE status = 'leased' AND lease_expires_at <= now()
             ORDER BY lease_expires_at, id
             FOR UPDATE SKIP LOCKED
             LIMIT v_batch
        )
        SELECT e.*
          FROM expired e
          LEFT JOIN public.rules_retro_sweeps s
            ON e.kind = 'rules.retro_chunk' AND e.attempts >= e.max_attempts
           AND s.id = public.rules_retro_payload_sweep_id(e.payload)
         ORDER BY s.mailbox_id NULLS FIRST, e.lease_expires_at, e.id
    LOOP
        IF v_row.attempts >= v_row.max_attempts THEN
            v_err := public.work_truncate_utf8(
                COALESCE(NULLIF(v_row.last_error, ''), 'lease expired after max attempts'),
                4096
            );
            INSERT INTO public.work_dead_letters (
                work_item_id, kind, payload, idempotency_key, priority,
                attempts, max_attempts, last_error, failed_by, enqueued_at
            )
            VALUES (
                v_row.id, v_row.kind, v_row.payload, v_row.idempotency_key, v_row.priority,
                v_row.attempts, v_row.max_attempts, v_err, v_row.locked_by, v_row.created_at
            );
            DELETE FROM public.work_items WHERE id = v_row.id;

            IF v_row.kind = 'rules.retro_chunk' THEN
                PERFORM public.rules_retro_dead_letter(v_row.payload, v_err);
            ELSIF starts_with(v_row.kind, 'scheduled_action.') THEN
                BEGIN
                    v_action_id := (v_row.payload->>'scheduled_action_id')::UUID;
                EXCEPTION WHEN OTHERS THEN
                    v_action_id := NULL;
                END;
                IF v_action_id IS NOT NULL THEN
                    UPDATE public.scheduled_actions
                       SET status       = 'failed',
                           last_error   = v_err,
                           locked_until = NULL,
                           locked_by    = NULL,
                           updated_at   = now()
                     WHERE id = v_action_id
                       AND status = 'enqueued';
                    IF FOUND THEN
                        INSERT INTO public.scheduled_action_log (
                            action_id, from_status, to_status, worker, outcome, note
                        )
                        VALUES (
                            v_action_id, 'enqueued', 'failed',
                            COALESCE(v_row.locked_by, 'workqueue-reclaim'), 'failed', v_err
                        );
                    END IF;
                END IF;
            END IF;

            v_dead := v_dead + 1;
        ELSE
            UPDATE public.work_items
               SET status           = 'pending',
                   run_at           = now(),
                   lease_expires_at = NULL,
                   locked_by        = NULL,
                   updated_at       = now()
             WHERE id = v_row.id;
            v_reclaimed := v_reclaimed + 1;
        END IF;
    END LOOP;

    IF v_reclaimed > 0 THEN
        PERFORM public.emit_wakeup_bell('work', 'reclaimed');
    END IF;

    RETURN QUERY SELECT v_reclaimed, v_dead;
END;
$$;

-- Source: sql/reducers/work_queue.sql (work_queue_dlq_replay)
CREATE OR REPLACE FUNCTION work_queue_dlq_replay(
    p_id                BIGINT,
    p_reset_idempotency BOOLEAN DEFAULT FALSE,
    p_force             BOOLEAN DEFAULT FALSE
) RETURNS TABLE(dlq_id BIGINT, work_item_id BIGINT)
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_dlq       public.work_dead_letters;
    v_action_id UUID;
    v_action    public.scheduled_actions;
    v_mailbox_id BIGINT;
    v_idem      TEXT;
    v_new_id    BIGINT;
    v_coalesced BOOLEAN;
BEGIN
    PERFORM public.work_queue_require_worker();

    SELECT * INTO v_dlq
      FROM public.work_dead_letters
     WHERE id = p_id
     FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'work_queue_dlq_replay: dead letter % not found', p_id
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"dlq_not_found"}';
    END IF;

    IF v_dlq.replayed_at IS NOT NULL AND NOT COALESCE(p_force, FALSE) THEN
        RAISE EXCEPTION 'work_queue_dlq_replay: dead letter % was already replayed at % (pass --force to replay again)',
            p_id, v_dlq.replayed_at
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"dlq_already_replayed"}';
    END IF;

    -- Prevent concurrent --force --reset-idempotency replays from creating duplicate
    -- active jobs while the previous replay's work item is still live in work_items.
    IF v_dlq.replayed_work_item_id IS NOT NULL
       AND EXISTS (SELECT 1 FROM public.work_items WHERE id = v_dlq.replayed_work_item_id) THEN
        RAISE EXCEPTION 'work_queue_dlq_replay: previous replay work item % for dead letter % is still active',
            v_dlq.replayed_work_item_id, p_id
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"dlq_replay_still_active"}';
    END IF;

    IF v_dlq.kind = 'rules.retro_chunk' THEN
        PERFORM public.rules_retro_reopen(v_dlq.payload);
    ELSIF starts_with(v_dlq.kind, 'scheduled_action.') THEN
        BEGIN
            v_action_id := (v_dlq.payload->>'scheduled_action_id')::UUID;
        EXCEPTION WHEN OTHERS THEN
            v_action_id := NULL;
        END;
        IF v_action_id IS NULL THEN
            RAISE EXCEPTION 'work_queue_dlq_replay: missing scheduled_action_id in DLQ % payload', p_id
                USING ERRCODE = 'BZ040',
                      HINT = '{"type":"invalid_scheduled_action_payload"}';
        END IF;

        IF v_dlq.kind = 'scheduled_action.rules_retro' THEN
            -- Match enqueue and chunk replay: lock the mailbox before either sweep store.
            SELECT mailbox_id INTO v_mailbox_id
              FROM public.scheduled_actions
             WHERE id = v_action_id AND action_kind = 'rules_retro';
            PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR UPDATE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'work_queue_dlq_replay: scheduled_action % not found', v_action_id
                    USING ERRCODE = 'BZ040', HINT = '{"type":"scheduled_action_not_found"}';
            END IF;
        END IF;

        SELECT * INTO v_action
          FROM public.scheduled_actions
         WHERE id = v_action_id AND 'scheduled_action.' || action_kind = v_dlq.kind
           AND (v_mailbox_id IS NULL OR mailbox_id = v_mailbox_id)
         FOR UPDATE;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'work_queue_dlq_replay: scheduled_action % not found', v_action_id
                USING ERRCODE = 'BZ040',
                      HINT = '{"type":"scheduled_action_not_found"}';
        END IF;

        IF v_action.status <> 'failed' THEN
            RAISE EXCEPTION 'work_queue_dlq_replay: refusing to replay scheduled_action % in status % (only failed actions may be replayed)',
                v_action_id, v_action.status
                USING ERRCODE = 'BZ040',
                      HINT = '{"type":"scheduled_action_not_failed"}';
        END IF;

        IF v_dlq.kind = 'scheduled_action.rules_retro' THEN
            IF v_action.dedup_key IS NULL THEN
                RAISE EXCEPTION 'legacy rule sweep has no deduplication key'
                    USING ERRCODE = 'BZ040', HINT = '{"type":"invalid_scheduled_action_payload"}';
            END IF;
            IF EXISTS (
                SELECT 1 FROM public.rules_retro_sweeps
                 WHERE mailbox_id = v_mailbox_id AND dedup_key = v_action.dedup_key
                   AND status IN ('pending','processing')
                UNION ALL
                SELECT 1 FROM public.scheduled_actions
                 WHERE mailbox_id = v_mailbox_id AND action_kind = 'rules_retro'
                   AND dedup_key = v_action.dedup_key AND status IN ('pending','enqueued','processing')
            ) THEN
                RAISE EXCEPTION 'a replacement rule sweep is already active'
                    USING ERRCODE = 'BZ040', HINT = '{"type":"rules_retro_replacement_active"}';
            END IF;
            IF public.rules_retro_active_count(v_mailbox_id) >= 3 THEN
                RAISE EXCEPTION 'mailbox has three active rule sweeps'
                    USING ERRCODE = 'BZ122', HINT = '{"type":"rules_retro_cap"}';
            END IF;
        END IF;
    END IF;

    v_idem := CASE
        WHEN COALESCE(p_reset_idempotency, FALSE) THEN NULL
        ELSE v_dlq.idempotency_key
    END;

    SELECT r.work_item_id, r.coalesced
      INTO v_new_id, v_coalesced
      FROM public.work_enqueue(
          v_dlq.kind,
          v_dlq.payload,
          v_idem,
          now(),
          v_dlq.priority,
          v_dlq.max_attempts
      ) AS r;

    IF v_coalesced THEN
        RAISE EXCEPTION 'work_queue_dlq_replay: active work item % already holds (kind=%, idempotency_key=%); re-run with --reset-idempotency to enqueue a fresh copy',
            v_new_id, v_dlq.kind, v_dlq.idempotency_key
            USING ERRCODE = 'BZ040',
                  HINT = '{"type":"idempotency_conflict"}';
    END IF;

    IF v_action_id IS NOT NULL THEN
        UPDATE public.scheduled_actions
           SET status       = 'enqueued',
               locked_until = NULL,
               locked_by    = NULL,
               updated_at   = now()
         WHERE id = v_action_id;

        INSERT INTO public.scheduled_action_log (
            action_id, from_status, to_status, worker, outcome, note
        )
        VALUES (
            v_action_id, 'failed', 'enqueued', 'mailctl', 'replayed',
            'replayed from DLQ #' || p_id::TEXT
        );
    END IF;

    UPDATE public.work_dead_letters
       SET replayed_at           = now(),
           replayed_work_item_id = v_new_id
     WHERE id = p_id;

    RETURN QUERY SELECT p_id, v_new_id;
END;
$$;

REVOKE ALL ON FUNCTION
    public.admin_assignment_active(boolean, timestamptz),
    public.rule_condition_node(record, jsonb, boolean),
    public.rule_conditions_match(record, jsonb),
    public.eval_conditions(record, jsonb),
    public.apply_rules(bigint, timestamptz, bigint, text, boolean, bigint),
    public.rule_program_bytes(jsonb),
    public.rule_validate_conditions(jsonb, boolean, boolean),
    public.rule_template_condition_sample(jsonb),
    public.rule_validate_actions(jsonb, boolean, boolean),
    public.rule_has_global_pipeline(bigint),
    public.rule_template_require_pipeline(bigint),
    public.rule_template_validate_bindings(jsonb, jsonb, jsonb),
    public.rule_template_create(bigint, text, text, text, jsonb, jsonb, jsonb, boolean, integer),
    public.rule_template_update(bigint, bigint, text, text, boolean, text, jsonb, jsonb, jsonb, boolean, integer),
    public.rule_template_delete(bigint, bigint),
    public.rule_template_visibility_set(bigint, bigint, bigint, boolean),
    public.rule_personal_changed(bigint, bigint, text, bigint),
    public.rule_personal_can_create(bigint, bigint),
    public.rule_personal_create(bigint, bigint, text, boolean, integer, text, jsonb, jsonb, boolean),
    public.rule_personal_update(bigint, bigint, bigint, text, boolean, integer, text, jsonb, jsonb, boolean),
    public.rule_personal_delete(bigint, bigint, bigint),
    public.rule_config_create(bigint, bigint, text, boolean, integer, text, boolean, jsonb, jsonb, boolean),
    public.rule_config_update(bigint, bigint, bigint, text, boolean, integer, text, boolean, jsonb, jsonb, boolean),
    public.rule_config_delete(bigint, bigint),
    public.rule_config_template_create(bigint, bigint, text, jsonb, jsonb),
    public.scheduled_action_rules_retro(public.scheduled_actions),
    public.deliver(text, text, text, text, text, jsonb, jsonb, jsonb, text, text, text, text, text, bigint, bool, timestamptz, text, text, text, real, jsonb, text, text, bool, text, bool, int, text, text, text, text, text, boolean, bigint, timestamptz)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    public.admin_assignment_active(boolean, timestamptz),
    public.rule_condition_node(record, jsonb, boolean),
    public.rule_conditions_match(record, jsonb),
    public.eval_conditions(record, jsonb),
    public.apply_rules(bigint, timestamptz, bigint, text, boolean, bigint),
    public.rule_program_bytes(jsonb),
    public.rule_validate_conditions(jsonb, boolean, boolean),
    public.rule_template_condition_sample(jsonb),
    public.rule_validate_actions(jsonb, boolean, boolean),
    public.rule_has_global_pipeline(bigint),
    public.rule_template_require_pipeline(bigint),
    public.rule_template_validate_bindings(jsonb, jsonb, jsonb),
    public.rule_template_create(bigint, text, text, text, jsonb, jsonb, jsonb, boolean, integer),
    public.rule_template_update(bigint, bigint, text, text, boolean, text, jsonb, jsonb, jsonb, boolean, integer),
    public.rule_template_delete(bigint, bigint),
    public.rule_template_visibility_set(bigint, bigint, bigint, boolean),
    public.rule_personal_changed(bigint, bigint, text, bigint),
    public.rule_personal_can_create(bigint, bigint),
    public.rule_personal_create(bigint, bigint, text, boolean, integer, text, jsonb, jsonb, boolean),
    public.rule_personal_update(bigint, bigint, bigint, text, boolean, integer, text, jsonb, jsonb, boolean),
    public.rule_personal_delete(bigint, bigint, bigint),
    public.rule_config_create(bigint, bigint, text, boolean, integer, text, boolean, jsonb, jsonb, boolean),
    public.rule_config_update(bigint, bigint, bigint, text, boolean, integer, text, boolean, jsonb, jsonb, boolean),
    public.rule_config_delete(bigint, bigint),
    public.rule_config_template_create(bigint, bigint, text, jsonb, jsonb),
    public.scheduled_action_rules_retro(public.scheduled_actions),
    public.deliver(text, text, text, text, text, jsonb, jsonb, jsonb, text, text, text, text, text, bigint, bool, timestamptz, text, text, text, real, jsonb, text, text, bool, text, bool, int, text, text, text, text, text, boolean, bigint, timestamptz)
TO setjoin_app, setjoin_worker;

REVOKE ALL ON FUNCTION
    public.work_queue_fail(bigint, integer, text, text, double precision, boolean),
    public.work_queue_reclaim_expired(integer),
    public.work_queue_dlq_replay(bigint, boolean, boolean)
FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION
    public.work_queue_fail(bigint, integer, text, text, double precision, boolean),
    public.work_queue_reclaim_expired(integer),
    public.work_queue_dlq_replay(bigint, boolean, boolean)
TO setjoin_worker;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (321, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;

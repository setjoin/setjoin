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
            OR (NOT p_personal AND node->>'field' = 'protected')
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
                IF (v_params ? 'folder') = (v_params ? 'role') THEN
                    RAISE invalid_text_representation USING MESSAGE = 'move_to requires exactly one of folder or role';
                END IF;
                IF lower(btrim(COALESCE(v_params->>'folder', v_params->>'role', ''))) = 'archive' THEN
                    RAISE invalid_text_representation USING MESSAGE = 'use the archive action instead of move_to Archive';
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

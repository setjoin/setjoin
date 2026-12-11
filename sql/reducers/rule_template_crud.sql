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

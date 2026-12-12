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

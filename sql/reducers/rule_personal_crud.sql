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

-- audit: EXEMPT Personal rule changes write mailbox audit through rule_personal_changed.
CREATE OR REPLACE FUNCTION public.rule_personal_create(
    p_mailbox_id bigint, p_actor_user_id bigint, p_name text, p_enabled boolean,
    p_priority integer, p_run_on text, p_conditions jsonb, p_actions jsonb, p_stop boolean
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER AS $$
DECLARE
    v_id bigint;
BEGIN
    PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id = p_actor_user_id
        AND is_primary FOR UPDATE;
    IF NOT FOUND THEN
        RAISE insufficient_privilege USING MESSAGE = 'primary mailbox required';
    END IF;
    IF (SELECT count(*) FROM public.rules WHERE mailbox_id = p_mailbox_id AND NOT is_transport_rule)
       >= 100 THEN
        RAISE check_violation USING MESSAGE = 'rule limit reached for this mailbox', HINT = 'personal_rule_cap';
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
    v_conditions jsonb;
    v_actions jsonb;
BEGIN
    PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id AND user_id = p_actor_user_id
        AND is_primary FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    SELECT COALESCE(p_conditions, conditions), COALESCE(p_actions, actions)
    INTO v_conditions, v_actions
    FROM public.rules WHERE id = p_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF p_enabled IS TRUE OR p_conditions IS NOT NULL OR p_actions IS NOT NULL THEN
        PERFORM public.rule_validate_conditions(v_conditions, true);
        PERFORM public.rule_validate_actions(v_actions, true);
    END IF;

    UPDATE public.rules SET
        name = COALESCE(p_name, name), enabled = COALESCE(p_enabled, enabled),
        priority = COALESCE(p_priority, priority), run_on = COALESCE(p_run_on, run_on),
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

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

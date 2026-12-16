-- Save the basic admin forwarding form using the existing audited configuration writers.
CREATE OR REPLACE FUNCTION rule_config_forwarding_save(
    p_actor BIGINT, p_mailbox_id BIGINT, p_rule_id BIGINT, p_observed_actions JSONB,
    p_address TEXT, p_keep_original BOOLEAN
) RETURNS TEXT LANGUAGE plpgsql AS $$
DECLARE
    v_actions JSONB;
    v_forward JSONB := jsonb_build_object('type', 'forward_to', 'params', jsonb_build_object('address', p_address));
    v_discard JSONB := '{"type":"discard"}';
    v_keep BOOLEAN;
    v_reverse BOOLEAN := FALSE;
BEGIN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id AND user_id = p_actor AND is_primary FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'missing';
    END IF;
    IF NOT rule_forwarding_address_valid(to_jsonb(p_address)) OR p_keep_original IS NULL THEN
        RETURN 'invalid';
    END IF;
    IF p_rule_id IS NOT NULL THEN
        SELECT actions INTO v_actions FROM rules
         WHERE id = p_rule_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule
         FOR UPDATE;
        IF NOT FOUND THEN
            RETURN 'missing';
        END IF;
        v_keep := rule_forwarding_keep(v_actions);
        IF v_keep IS NULL OR v_actions IS DISTINCT FROM p_observed_actions THEN
            RETURN 'conflict';
        END IF;
        IF NOT v_keep THEN
            v_reverse := v_actions->0->>'type' = 'discard';
            v_discard := v_actions->(CASE WHEN v_reverse THEN 0 ELSE 1 END);
        END IF;
    END IF;

    v_actions := CASE
        WHEN p_keep_original THEN jsonb_build_array(v_forward)
        WHEN v_reverse THEN jsonb_build_array(v_discard, v_forward)
        ELSE jsonb_build_array(v_forward, v_discard)
    END;
    IF p_rule_id IS NULL THEN
        RETURN rule_config_create(p_actor, p_mailbox_id, 'Forward incoming mail', TRUE, 0,
            'server', FALSE, '[]', v_actions, FALSE)::text;
    END IF;
    IF rule_config_update(p_actor, p_rule_id, NULL, NULL, NULL, NULL,
            NULL, NULL, NULL, v_actions, NULL) THEN
        RETURN p_rule_id::text;
    END IF;
    RETURN 'missing';
END;
$$;

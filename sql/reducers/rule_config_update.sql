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
    v_old_mailbox bigint;
    v_mailbox bigint;
    v_transport boolean;
    v_was_personal boolean;
    v_conditions jsonb;
    v_cand_mailbox bigint;
    v_cand_transport boolean;
    v_cand_target bigint;
BEGIN
    -- Zero is the protocol adapter's sentinel for an explicitly cleared
    -- mailbox. SQL NULL remains "omitted" for forwarding and other callers.
    -- Lock affected mailboxes in deterministic order BEFORE locking public.rules
    -- so personal mutations and admin transfers/sync never invert lock order.
    LOOP
        SELECT r.mailbox_id, r.is_transport_rule
          INTO v_cand_mailbox, v_cand_transport
          FROM public.rules r
          LEFT JOIN public.mailboxes m
            ON m.id = r.mailbox_id AND m.user_id = p_actor
         WHERE r.id = p_rule_id
           AND (
             m.id IS NOT NULL
             OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
           );
        IF NOT FOUND THEN
            RETURN false;
        END IF;

        v_cand_target := NULLIF(COALESCE(p_mailbox_id, v_cand_mailbox), 0);
        PERFORM m.id
          FROM public.mailboxes m
         WHERE m.id = ANY(ARRAY[v_cand_mailbox, v_cand_target])
           AND m.user_id = p_actor
         ORDER BY m.id
         FOR UPDATE;

        WITH locked AS MATERIALIZED (
            SELECT name, mailbox_id, is_transport_rule, enabled, priority, conditions
            FROM public.rules
            WHERE id = p_rule_id
              AND mailbox_id IS NOT DISTINCT FROM v_cand_mailbox
              AND is_transport_rule IS NOT DISTINCT FROM v_cand_transport
              AND (
                mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id = p_actor)
                OR (is_transport_rule AND mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
              )
            FOR UPDATE
        )
        SELECT jsonb_build_object('name', name, 'mailbox_id', mailbox_id,
                   'is_transport_rule', is_transport_rule, 'enabled', enabled, 'priority', priority),
               mailbox_id,
               NULLIF(COALESCE(p_mailbox_id, mailbox_id), 0),
               COALESCE(p_is_transport, is_transport_rule), NOT is_transport_rule,
               COALESCE(p_conditions, conditions)
        INTO v_before, v_old_mailbox, v_mailbox, v_transport, v_was_personal, v_conditions FROM locked;
        IF FOUND THEN
            EXIT;
        END IF;

        PERFORM 1
          FROM public.rules r
          LEFT JOIN public.mailboxes m
            ON m.id = r.mailbox_id AND m.user_id = p_actor
         WHERE r.id = p_rule_id
           AND (
             m.id IS NOT NULL
             OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
           );
        IF NOT FOUND THEN
            RETURN false;
        END IF;
    END LOOP;

    IF v_transport IS DISTINCT FROM (v_mailbox IS NULL) THEN
        RAISE invalid_text_representation USING MESSAGE = 'mailbox scope does not match rule type';
    END IF;
    IF v_transport THEN
        PERFORM public.rule_template_require_pipeline(p_actor);
    ELSIF NOT v_was_personal OR v_mailbox IS DISTINCT FROM v_old_mailbox THEN
        IF (SELECT count(*) FROM public.rules WHERE mailbox_id = v_mailbox AND NOT is_transport_rule)
           >= 100 THEN
            RAISE check_violation USING MESSAGE = 'rule limit reached for this mailbox', HINT = 'personal_rule_cap';
        END IF;
    END IF;
    -- A scope-only conversion retains the locked program. Personal protected
    -- leaves cannot be promoted into a transport rule by omitting conditions.
    IF p_conditions IS NOT NULL OR (v_transport AND v_was_personal) THEN
        PERFORM public.rule_validate_conditions(v_conditions, false);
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
        conditions = v_conditions,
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
    IF NOT v_transport THEN
        PERFORM public.rule_personal_changed(v_mailbox, p_actor, 'rule.update', p_rule_id);
    END IF;
    IF v_was_personal AND (v_transport OR v_mailbox IS DISTINCT FROM v_old_mailbox) THEN
        PERFORM public.rule_personal_changed(v_old_mailbox, p_actor, 'rule.delete', p_rule_id);
    END IF;
    RETURN true;
END;
$$ LANGUAGE plpgsql;

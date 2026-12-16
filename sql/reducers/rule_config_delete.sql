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
    v_mailbox_id bigint;
    v_is_transport boolean;
BEGIN
    DELETE FROM public.rules
     WHERE id = p_rule_id
       AND (
         (NOT is_transport_rule AND mailbox_id IN (
              SELECT id FROM public.mailboxes WHERE user_id = p_actor
          ))
         OR (is_transport_rule AND mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
       )
    RETURNING mailbox_id,
              is_transport_rule,
              jsonb_build_object('name', name, 'mailbox_id', mailbox_id,
                                 'is_transport_rule', is_transport_rule)
      INTO v_mailbox_id, v_is_transport, v_before;

    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;

    -- WP3 audit coverage: configuration deletion (core).
    PERFORM audit_write(
        p_actor, 'rule_config_delete', 'rule', p_rule_id,
        v_before, NULL, NULL, NULL, 'core');

    IF NOT COALESCE(v_is_transport, FALSE) AND v_mailbox_id IS NOT NULL THEN
        PERFORM public.rule_personal_changed(v_mailbox_id, p_actor, 'rule.delete', p_rule_id);
    END IF;

    RETURN TRUE;
END;
$$ LANGUAGE plpgsql;

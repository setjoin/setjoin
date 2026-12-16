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
    v_lock_mailbox_id bigint;
    v_lock_is_transport boolean;
    v_attempts int := 0;
BEGIN
    -- Lock owning mailbox before locking/deleting the rule so concurrent
    -- rule_personal_update / rule_personal_changed FK locks never invert order.
    -- Wrap each lock attempt in a subtransaction so a scope-change retry releases
    -- any stale mailbox FOR UPDATE lock before re-acquiring on retry.
    LOOP
        v_attempts := v_attempts + 1;
        IF v_attempts > 8 THEN
            RAISE EXCEPTION 'concurrent rule scope change' USING ERRCODE = '40001';
        END IF;

        BEGIN
            SELECT r.mailbox_id, r.is_transport_rule
              INTO v_lock_mailbox_id, v_lock_is_transport
              FROM public.rules r
              LEFT JOIN public.mailboxes m
                ON m.id = r.mailbox_id AND m.user_id = p_actor
             WHERE r.id = p_rule_id
               AND (
                 (NOT r.is_transport_rule AND m.id IS NOT NULL)
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               );
            IF NOT FOUND THEN
                RETURN FALSE;
            END IF;

            IF NOT COALESCE(v_lock_is_transport, FALSE) AND v_lock_mailbox_id IS NOT NULL THEN
                PERFORM 1
                  FROM public.mailboxes
                 WHERE id = v_lock_mailbox_id
                   AND user_id = p_actor
                   FOR UPDATE;
            END IF;

            DELETE FROM public.rules r
             WHERE r.id = p_rule_id
               AND r.mailbox_id IS NOT DISTINCT FROM v_lock_mailbox_id
               AND r.is_transport_rule IS NOT DISTINCT FROM v_lock_is_transport
               AND (
                 (NOT r.is_transport_rule AND r.mailbox_id IN (
                      SELECT id FROM public.mailboxes WHERE user_id = p_actor
                  ))
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               )
            RETURNING r.mailbox_id,
                      r.is_transport_rule,
                      jsonb_build_object('name', r.name, 'mailbox_id', r.mailbox_id,
                                         'is_transport_rule', r.is_transport_rule)
              INTO v_mailbox_id, v_is_transport, v_before;

            IF FOUND THEN
                EXIT;
            END IF;

            PERFORM 1
              FROM public.rules r
              LEFT JOIN public.mailboxes m
                ON m.id = r.mailbox_id AND m.user_id = p_actor
             WHERE r.id = p_rule_id
               AND (
                 (NOT r.is_transport_rule AND m.id IS NOT NULL)
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               );
            IF NOT FOUND THEN
                RAISE EXCEPTION '__rule_scope_missing__' USING ERRCODE = 'P0001';
            END IF;
            RAISE EXCEPTION '__rule_scope_retry__' USING ERRCODE = 'P0001';
        EXCEPTION WHEN SQLSTATE 'P0001' THEN
            IF SQLERRM = '__rule_scope_missing__' THEN
                RETURN FALSE;
            ELSIF SQLERRM = '__rule_scope_retry__' THEN
                NULL;
            ELSE
                RAISE;
            END IF;
        END;
    END LOOP;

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

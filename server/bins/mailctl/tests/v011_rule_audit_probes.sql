-- #754 V011 post-upgrade synthetic probe (:historical selects old vs new expectation).
-- Uses only synthetic canary data inside a rolled-back transaction so no state persists.
BEGIN;
DO $probe$
DECLARE
    v_hist boolean := :historical;
    v_user bigint;
    v_mb bigint;
    v_tpl bigint;
    v_rule bigint;
    v_leaked boolean;
    v_canary_name text := 'CANARY_RULE_NAME_754_SECRET';
    v_canary_cat text := 'CANARY_CAT_754_SECRET';
    v_canary_desc text := 'CANARY_DESC_754_SECRET';
    v_canary_addr text := 'canary754@example.test';
    v_start_id bigint;
BEGIN
    SELECT COALESCE(max(id), 0) INTO v_start_id FROM public.admin_audit_log;
    v_user := public.mk_account('probe754_' || pg_backend_pid() || '@example.test');
    SELECT id INTO v_mb FROM public.mailboxes WHERE user_id = v_user ORDER BY id LIMIT 1;

    -- Grant global pipeline permission inside this rolled-back tx if needed via role row.
    v_tpl := public.rule_template_create(
        v_user, v_canary_name, v_canary_desc, v_canary_cat,
        '{"all":[{"field":"from","op":"contains","value":"canary754@example.test"}]}'::jsonb,
        '[{"type":"move","mailbox":"Archive"}]'::jsonb,
        '[]'::jsonb, true, 10
    );
    PERFORM public.rule_template_update(
        v_user, v_tpl, v_canary_name || '_U', v_canary_desc || '_U', true,
        v_canary_cat || '_U', NULL, NULL, NULL, false, 20
    );
    v_rule := public.rule_config_template_create(
        v_user, v_mb, v_canary_name || '_I',
        jsonb_build_object('all', jsonb_build_array(jsonb_build_object('field','from','op','contains','value',v_canary_addr))),
        '[{"type":"move","mailbox":"Archive"}]'::jsonb
    );
    PERFORM public.rule_config_update(
        v_user, v_rule, v_mb, v_canary_name || '_RU', true, 5, 'server', false, NULL, NULL, false
    );
    PERFORM public.rule_config_delete(v_user, v_rule);
    PERFORM public.rule_template_delete(v_user, v_tpl);
    v_rule := public.rule_config_create(
        v_user, v_mb, v_canary_name || '_C', true, 7, 'server', false,
        jsonb_build_object('all', jsonb_build_array(jsonb_build_object('field','from','op','contains','value',v_canary_addr))),
        '[{"type":"move","mailbox":"Archive"}]'::jsonb, false
    );

    SELECT EXISTS (
        SELECT 1 FROM public.admin_audit_log a
        WHERE a.id > v_start_id
          AND (
              COALESCE(a.before_state::text, '') || ' ' ||
              COALESCE(a.after_state::text, '') || ' ' ||
              COALESCE(a.notes, '') || ' ' ||
              COALESCE(a.target_id::text, '')
          ) ~ '(CANARY_RULE_NAME_754_SECRET|CANARY_CAT_754_SECRET|CANARY_DESC_754_SECRET|canary754@example\.test)'
    ) INTO v_leaked;

    IF v_hist AND NOT v_leaked THEN
        RAISE EXCEPTION 'V011 probe expected historical predecessor to leak canary metadata';
    END IF;
    IF NOT v_hist AND v_leaked THEN
        RAISE EXCEPTION 'V011 probe detected leaked rule/template metadata in admin_audit_log';
    END IF;
END;
$probe$;
ROLLBACK;

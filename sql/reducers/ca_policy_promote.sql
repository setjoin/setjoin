-- ca_policy_promote.sql — CA-1 C5: promote a report_only policy to on.
--
-- Flip a report_only conditional-access policy to state=on.
-- Guards against admin lockout via ca_lockout_guard (BZ080) BEFORE the UPDATE.
-- The seven-day audit snapshot counts blocked sign-ins. The receipt counts
-- distinct blocked users. The update, audit and notification commit together.
--   {id, state:'on', promoted_from:'report_only', would_block_users}
-- Already-on policy → no-op, returns current shape.
-- VOLATILE.

CREATE OR REPLACE FUNCTION public.ca_policy_promote(
    p_policy_id BIGINT,
    p_admin_id  BIGINT
) RETURNS JSONB AS $$
DECLARE
    v_before            JSONB;
    v_state             TEXT;
    v_actions           JSONB;
    v_scope             TEXT;
    v_excl_u            JSONB;
    v_excl_g            JSONB;
    v_block_events      BIGINT;
    v_block_users       BIGINT;
    v_after             JSONB;
BEGIN
    IF NOT public.rls_caller_is_privileged() THEN
        RAISE EXCEPTION 'insufficient privilege for worker-only reducer' USING ERRCODE = '42501';
    END IF;

    -- Universal CA lock order: reachability advisory fence before the policy
    -- row. The locked tuple below is the exact snapshot passed to the guard.
    PERFORM public.ca_reachability_fence();

    SELECT to_jsonb(c) - 'enabled', c.state,
           c.actions, c.scope_type, c.exclude_users, c.exclude_groups
      INTO v_before, v_state, v_actions, v_scope, v_excl_u, v_excl_g
      FROM public.conditional_access_policies c
     WHERE id = p_policy_id AND deleted_at IS NULL
       AND state IN ('report_only', 'on')
     FOR UPDATE;

    IF v_before IS NULL THEN
        RAISE EXCEPTION 'policy not found' USING ERRCODE = 'BZ081',
            HINT = 'no live report_only or on policy with the given id';
    END IF;

    -- A retry after a successful promotion must not audit or notify twice.
    IF v_state = 'on' THEN
        RETURN jsonb_build_object(
            'id',              p_policy_id,
            'state',           'on',
            'promoted_from',   'report_only',
            'would_block_users', 0
        );
    END IF;

    -- Lockout guard — must run BEFORE the UPDATE so the DB row is still report_only
    -- (guard short-circuits for non-on/non-global/non-block cases — zero cost on safe flips).
    PERFORM public.ca_lockout_guard(
        'on',                              -- the state we are ABOUT to write
        COALESCE(v_scope, 'global'),
        COALESCE(v_actions, '{"action":"allow"}'::jsonb),
        COALESCE(v_excl_u, '[]'::jsonb),
        COALESCE(v_excl_g, '[]'::jsonb)
    );

    -- Count sign-ins and people in one snapshot. A missing or nonpositive
    -- user ID must not disappear from the distinct count.
    SELECT COUNT(*), COUNT(DISTINCT l.user_id)
      INTO v_block_events, v_block_users
      FROM public.ca_signin_log l
      LEFT JOIN public.users u ON u.id = l.user_id AND u.id > 0
     WHERE l.matched_policy_id = p_policy_id
       AND l.occurred_at >= now() - INTERVAL '7 days'
       AND l.would_decision = 'block'
    HAVING COUNT(*) = COUNT(u.id);

    IF NOT FOUND THEN
        RAISE EXCEPTION 'invalid blocked user identity' USING ERRCODE = '22000';
    END IF;

    UPDATE public.conditional_access_policies AS c
       SET state = 'on', updated_at = now()
     WHERE id = p_policy_id
       AND deleted_at IS NULL
       AND state = 'report_only'
    RETURNING to_jsonb(c) - 'enabled' INTO v_after;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'policy not found' USING ERRCODE = 'BZ081',
            HINT = 'no live report_only policy with the given id';
    END IF;

    v_after := v_after || jsonb_build_object('would_block_snapshot', v_block_events);

    PERFORM public.audit_write(p_admin_id, 'ca_policy_promote', 'conditional_access_policy',
         p_policy_id, v_before, v_after, NULL, NULL, 'core');

    -- F2: CA-F choke point — not a bespoke app_notify call.
    PERFORM public.ca_notify_policy_change('ca_policy_promote');

    RETURN jsonb_build_object(
        'id',                p_policy_id,
        'state',             'on',
        'promoted_from',     'report_only',
        'would_block_users', v_block_users
    );
END;
$$ LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp;

REVOKE ALL ON FUNCTION public.ca_policy_promote(bigint,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.ca_policy_promote(bigint,bigint) TO setjoin_worker;

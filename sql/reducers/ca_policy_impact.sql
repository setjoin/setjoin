-- ca_policy_impact.sql — CA-1 C4: read-only aggregate over ca_signin_log for a policy.
--
-- Returns two shapes depending on p_list:
--   NULL  → {window, window_has_data, matched, would_block, would_step_up, would_notify,
--             distinct_users, would_block_admins}
--   'blocked_users' → {users:[{id,address,is_admin}], shown, total,
--                       admin_users:[{id,address}]}  (admin_users UNCAPPED)
--
-- window_has_data distinguishes NO-DATA (young/empty log) from a true zero so the
-- UI can draw "NO DATA" instead of a confident "0 blocked".
--
-- The impact report includes unexpired assignments, even eligible ones.
-- The lockout guard requires a permanent, noneligible assignment.
--
-- Use the worker's visibility of users under FORCE RLS. A blocked list with
-- unresolved identities raises 22000. The summary still counts sign-in events.

CREATE OR REPLACE FUNCTION public.ca_policy_impact(
    p_policy_id BIGINT,
    p_window    TEXT,      -- '24h' | '7d' | '30d'
    p_list      TEXT       -- NULL → summary; 'blocked_users' → user list
) RETURNS JSONB AS $$
DECLARE
    v_interval          INTERVAL;
    v_cutoff            TIMESTAMPTZ;
    v_window_has_data   BOOLEAN;
    v_matched           BIGINT;
    v_would_block       BIGINT;
    v_would_step_up     BIGINT;
    v_would_notify      BIGINT;
    v_distinct_users    BIGINT;
    v_would_block_admins BIGINT;
    v_cap               INT := 200;
    v_total             BIGINT;
    v_users             JSONB;
    v_admin_users       JSONB;
BEGIN
    IF NOT public.rls_caller_is_privileged() THEN
        RAISE EXCEPTION 'insufficient privilege for worker-only reducer' USING ERRCODE = '42501';
    END IF;

    -- Parse window (22023 = invalid_parameter_value; no BZ code for read-only reducers)
    IF p_window = '24h' THEN
        v_interval := INTERVAL '24 hours';
    ELSIF p_window = '7d' THEN
        v_interval := INTERVAL '7 days';
    ELSIF p_window = '30d' THEN
        v_interval := INTERVAL '30 days';
    ELSE
        RAISE EXCEPTION 'unrecognised window %', p_window
            USING ERRCODE = '22023',
                  HINT = 'p_window must be one of: 24h, 7d, 30d';
    END IF;
    v_cutoff := now() - v_interval;

    IF p_list IS NULL THEN
        -- Distinguish no-data from true-zero for the report.
        SELECT EXISTS(
            SELECT 1 FROM public.ca_signin_log
            WHERE matched_policy_id = p_policy_id
              AND occurred_at >= v_cutoff
        ) INTO v_window_has_data;

        -- Summary path: aggregate counts
        SELECT
            COUNT(*)                                                         AS matched,
            COUNT(*) FILTER (WHERE would_decision = 'block')                AS would_block,
            COUNT(*) FILTER (WHERE would_decision = 'step_up')              AS would_step_up,
            COUNT(*) FILTER (WHERE would_decision = 'notify')               AS would_notify,
            COUNT(DISTINCT user_id)                                          AS distinct_users,
            -- admins who WOULD be blocked: DISTINCT user_ids with would_block rows
            -- that are also in unexpired admin_role_assignments
            COUNT(DISTINCT CASE
                WHEN would_decision = 'block'
                     AND EXISTS (
                         SELECT 1 FROM public.admin_role_assignments ara
                         WHERE ara.user_id = l.user_id
                           AND (ara.expires_at IS NULL OR ara.expires_at > now())
                     )
                THEN l.user_id
            END)                                                             AS would_block_admins
        INTO v_matched, v_would_block, v_would_step_up, v_would_notify,
             v_distinct_users, v_would_block_admins
        FROM public.ca_signin_log l
        WHERE matched_policy_id = p_policy_id
          AND occurred_at >= v_cutoff;

        -- Degrade to zeros if no data (already handled by aggregate returning 0, but be explicit)
        IF NOT v_window_has_data THEN
            v_matched := 0; v_would_block := 0; v_would_step_up := 0;
            v_would_notify := 0; v_distinct_users := 0; v_would_block_admins := 0;
        END IF;

        RETURN jsonb_build_object(
            'window',             p_window,
            'window_has_data',    v_window_has_data,
            'matched',            v_matched,
            'would_block',        v_would_block,
            'would_step_up',      v_would_step_up,
            'would_notify',       v_would_notify,
            'distinct_users',     v_distinct_users,
            'would_block_admins', v_would_block_admins
        );

    ELSIF p_list = 'blocked_users' THEN
        -- Rank distinct IDs before the display cap. Every ID must resolve,
        -- including users outside the sample and the uncapped admin list.
        WITH blocked AS (
            SELECT DISTINCT l.user_id
            FROM public.ca_signin_log l
            WHERE l.matched_policy_id = p_policy_id
              AND l.occurred_at >= v_cutoff
              AND l.would_decision = 'block'
        ), people AS (
            SELECT u.id, u.email,
                   row_number() OVER (ORDER BY b.user_id) AS sample_rank,
                   EXISTS (
                       SELECT 1 FROM public.admin_role_assignments ara
                       WHERE ara.user_id = u.id
                         AND (ara.expires_at IS NULL OR ara.expires_at > now())
                   ) AS is_admin
            FROM blocked b
            LEFT JOIN public.users u ON u.id = b.user_id AND u.id > 0
        )
        SELECT COUNT(*),
               jsonb_agg(jsonb_build_object(
                   'id', id, 'address', email, 'is_admin', is_admin
               ) ORDER BY email) FILTER (WHERE sample_rank <= v_cap),
               jsonb_agg(jsonb_build_object(
                   'id', id, 'address', email
               ) ORDER BY id) FILTER (WHERE is_admin)
        INTO v_total, v_users, v_admin_users
        FROM people
        HAVING COUNT(*) = COUNT(id);

        IF NOT FOUND THEN
            RAISE EXCEPTION 'invalid blocked user identity' USING ERRCODE = '22000';
        END IF;

        RETURN jsonb_build_object(
            'users',       COALESCE(v_users, '[]'::jsonb),
            'shown',       LEAST(v_total, v_cap),
            'total',       v_total,
            'admin_users', COALESCE(v_admin_users, '[]'::jsonb)
        );

    ELSE
        RAISE EXCEPTION 'unrecognised p_list value %', p_list
            USING ERRCODE = '22023',
                  HINT = 'p_list must be NULL or ''blocked_users''';
    END IF;
END;
$$ LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, public, pg_temp;

REVOKE ALL ON FUNCTION public.ca_policy_impact(bigint,text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.ca_policy_impact(bigint,text,text) TO setjoin_worker;

CREATE OR REPLACE FUNCTION public.rust_ca_policy_impact_reach(
    p_actor bigint, p_policy_id bigint, p_list_window text, p_perms text[]
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_cutoff timestamptz;
BEGIN
    IF NOT public.rls_caller_is_privileged() THEN
        RAISE EXCEPTION 'insufficient privilege for worker-only reducer' USING ERRCODE = '42501';
    END IF;
    IF public.admin_org_wide_grant(p_actor, p_perms) THEN
        RETURN true;
    END IF;
    IF public.rust_ca_policy_row_reach(p_actor, p_policy_id, p_perms) IS NOT TRUE THEN
        RETURN false;
    END IF;
    IF p_list_window IS NULL THEN
        RETURN true;
    END IF;

    -- A policy can change targets while earlier sign-ins keep its ID.
    CASE p_list_window
        WHEN '24h' THEN v_cutoff := now() - interval '24 hours';
        WHEN '7d' THEN v_cutoff := now() - interval '7 days';
        WHEN '30d' THEN v_cutoff := now() - interval '30 days';
        ELSE RAISE EXCEPTION 'unrecognised window' USING ERRCODE = '22023';
    END CASE;
    RETURN NOT EXISTS (
        SELECT 1 FROM (
            SELECT DISTINCT l.user_id
            FROM public.ca_signin_log l
            WHERE l.matched_policy_id = p_policy_id
              AND l.occurred_at >= v_cutoff
              AND l.would_decision = 'block'
        ) blocked
        WHERE public.admin_can_reach_perm(p_actor, blocked.user_id, p_perms) IS NOT TRUE
    );
END;
$$;

REVOKE ALL ON FUNCTION public.rust_ca_policy_impact_reach(bigint,bigint,text,text[]) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.rust_ca_policy_impact_reach(bigint,bigint,text,text[]) TO setjoin_worker;

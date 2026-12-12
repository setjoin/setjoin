-- Expose the member's approval inbox when the authenticated account has work.
BEGIN;
SET LOCAL search_path = public, pg_catalog;

-- Source: sql/reducers/effective_capabilities.sql (effective_capabilities)
CREATE OR REPLACE FUNCTION effective_capabilities(
    p_mailbox_id BIGINT
) RETURNS JSONB AS $$
DECLARE
    v_user_id                BIGINT;
    v_lockdown_toggle        BOOLEAN;
    v_external_labels_toggle BOOLEAN;
    v_external_labels_user   BOOLEAN;
    v_guest_accounts_toggle  BOOLEAN;
    v_guest_invite_toggle    BOOLEAN;
    v_apps                   JSONB;
    v_features               JSONB;
BEGIN
    -- R1: derive user_id from the authenticated account's mailbox via the resolver seam.
    SELECT s.user_id INTO v_user_id
      FROM account_scope(p_mailbox_id) s;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account mailbox % not found', p_mailbox_id
            USING ERRCODE = 'BZ001',
                  HINT    = jsonb_build_object(
                                'type',       'not_found',
                                'account_id', p_mailbox_id
                            )::TEXT;
    END IF;

    -- device_lockdown defaults FALSE (it is a restriction, not a feature grant)
    SELECT COALESCE(
        (SELECT enabled FROM feature_toggles WHERE key = 'feature.device_lockdown'), FALSE
    ) INTO v_lockdown_toggle;

    SELECT COALESCE(
        (SELECT enabled FROM feature_toggles WHERE key = 'feature.external_sender_warn'), TRUE
    ) INTO v_external_labels_toggle;

    SELECT COALESCE(external_sender_warning, TRUE)
      INTO v_external_labels_user
      FROM users
     WHERE id = v_user_id;

    -- Guest invite capabilities are security-sensitive grants: missing rows
    -- fail CLOSED. guest_invite is the effective AND used by the client.
    SELECT COALESCE((SELECT enabled FROM feature_toggles
                      WHERE key = 'feature.guest_accounts'), FALSE)
      INTO v_guest_accounts_toggle;
    SELECT v_guest_accounts_toggle AND COALESCE((SELECT enabled FROM feature_toggles
                      WHERE key = 'approval.guest_invite'), FALSE)
      INTO v_guest_invite_toggle;

    -- App access: delegate directly to check_user_app_entitlement(v_user_id, ...).
    v_apps := jsonb_build_object(
        'mail',      check_user_app_entitlement(v_user_id, 'mail'),
        'calendar',  check_user_app_entitlement(v_user_id, 'calendar'),
        'contacts',  check_user_app_entitlement(v_user_id, 'contacts'),
        'tasks',     check_user_app_entitlement(v_user_id, 'tasks'),
        'drive',     check_user_app_entitlement(v_user_id, 'drive'),
        'chat',      check_user_app_entitlement(v_user_id, 'chat'),
        'meet',      check_user_app_entitlement(v_user_id, 'meet'),
        -- Mirror the Mine and Pending views in /api/me/approvals. Admin
        -- visibility alone does not make a request a personal assignment.
        'approvals', v_user_id IS NOT NULL AND NOT is_guest_account(v_user_id)
            AND (EXISTS (
                    SELECT 1 FROM approval_requests r
                     WHERE r.requester_user_id = v_user_id
                ) OR EXISTS (
                    SELECT 1 FROM approval_requests r
                     WHERE r.status = 'pending'
                       AND r.requester_user_id IS DISTINCT FROM v_user_id
                       AND r.approver_kind = 'user'
                       AND r.approver_ref = v_user_id
                ) OR EXISTS (
                    SELECT 1 FROM admin_role_assignments a
                    JOIN approval_requests r ON r.approver_kind = 'role_group'
                                            AND r.approver_ref = a.role_group_id
                     WHERE a.user_id = v_user_id
                       AND (a.expires_at IS NULL OR a.expires_at > now())
                       AND admin_assignment_active(a.eligible, a.activated_until)
                       AND r.status = 'pending'
                       AND r.requester_user_id IS DISTINCT FROM v_user_id
                ))
    );

    -- Features: non-app capabilities.
    v_features := jsonb_build_object(
        'device_lockdown', v_lockdown_toggle,
        'external_labels', v_external_labels_toggle AND COALESCE(v_external_labels_user, TRUE),
        'guest_accounts',  v_guest_accounts_toggle,
        'guest_invite',    v_guest_invite_toggle
    );

    RETURN jsonb_build_object('apps', v_apps, 'features', v_features);
END;
$$ LANGUAGE plpgsql STABLE;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (329, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;

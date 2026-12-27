-- effective_capabilities.sql
-- Resolves per-account effective app access and feature flags for /jmap/session.
--
-- Logic: effective = global_toggle_on AND per_user_entitlement_allowed
--
-- Calls check_user_app_entitlement(v_user_id, ...) directly for the resolved user.
--
-- Gate map:
--   mail      → always TRUE (no org toggle; honors per-user entitlement)
--   calendar  → feature.caldav
--   contacts  → feature.carddav
--   tasks     → feature.tasks
--   drive     → feature.drive
--   chat      → feature.chat
--   meet      → feature.meet
--   approvals → member with a personal request or a pending assignment
--
-- Features map (Boolean flags for non-app features in the capabilities payload):
--   device_lockdown → feature.device_lockdown (absent = FALSE; restriction, not grant)
--   external_labels → feature.external_sender_warn ∧ users.external_sender_warning
--   guest_accounts  → feature.guest_accounts (absent = FALSE)
--   guest_invite    → feature.guest_accounts ∧ approval.guest_invite (absent = FALSE)
--
-- This function is STABLE (read-only; result depends only on DB state within
-- the current transaction). No jmap_*_state bump; no pg_notify.
--
-- p_mailbox_id: the mailbox id (primary mailbox of the authenticated user).
--               Ownership is scoped via mailboxes → users, satisfying R1 without
--               a direct message-table scan.

-- audit: READ_ONLY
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
        'notes',     check_user_app_entitlement(v_user_id, 'notes'),
        -- Mirror the Mine and Pending views in /api/me/approvals. Admin
        -- visibility alone does not make a request a personal assignment.
        'approvals', v_user_id IS NOT NULL AND NOT is_guest_account(v_user_id)
            AND (EXISTS (
                    SELECT 1 FROM approval_requests r
                     WHERE r.requester_user_id = v_user_id
                       AND public.approval_personal_consumer(r.consumer_type)
                ) OR EXISTS (
                    SELECT 1 FROM approval_requests r
                     WHERE r.status = 'pending' AND r.expires_at > statement_timestamp()
                       AND public.approval_personal_consumer(r.consumer_type)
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
                       AND r.status = 'pending' AND r.expires_at > statement_timestamp()
                       AND public.approval_personal_consumer(r.consumer_type)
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

-- Device-aware overload (#2a): the offline block needs the device id, which the
-- session handler resolves server-side (DeviceClaim.ID string → fingerprint_hash
-- → user_devices.id, F3). Returns the base capabilities payload plus an
-- `offline` block from offline_effective_policy. STABLE. deps: offline_effective_policy
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION effective_capabilities(
    p_mailbox_id BIGINT,
    p_device_id  BIGINT
) RETURNS JSONB AS $$
BEGIN
    RETURN effective_capabilities(p_mailbox_id)
        || jsonb_build_object('offline',
             offline_effective_policy(p_mailbox_id, p_device_id));
END;
$$ LANGUAGE plpgsql STABLE;

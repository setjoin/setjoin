-- Canonical user-device preference mutation. Identity is server-derived; the
-- ownership predicate is part of the single UPDATE (R3, no check-then-write).
CREATE OR REPLACE FUNCTION offline_device_set_preferences(
    p_mailbox_id BIGINT,
    p_device_id BIGINT,
    p_opt_in BOOLEAN,
    p_window_days INT,
    p_background_sync_enabled BOOLEAN,
    p_automatic_network_pref TEXT,
    p_attachment_prefetch_pref TEXT
) RETURNS VOID AS $$
DECLARE
    v_user_id BIGINT;
    v_cap INT;
    v_opt_in BOOLEAN;
    v_window_days INT;
BEGIN
    -- The opt-in switch and scheduling preferences are independent controls.
    -- A complete legacy form can also replace the offline window.
    IF NOT (
        (p_opt_in IS NOT NULL AND p_window_days IS NULL AND p_background_sync_enabled IS NULL
         AND p_automatic_network_pref IS NULL AND p_attachment_prefetch_pref IS NULL)
        OR (
            (p_opt_in IS NULL) = (p_window_days IS NULL)
            AND (p_window_days IS NULL OR p_window_days >= 0)
            AND p_background_sync_enabled IS NOT NULL
            AND p_automatic_network_pref IS NOT NULL AND p_automatic_network_pref IN ('never','unmetered','any')
            AND p_attachment_prefetch_pref IS NOT NULL AND p_attachment_prefetch_pref IN ('never','unmetered','always')
        )
    ) THEN
        RAISE EXCEPTION 'invalid offline device preferences'
          USING ERRCODE='BZ099', HINT='{"type":"bad_device_preferences"}';
    END IF;
    SELECT s.user_id INTO v_user_id FROM account_scope(p_mailbox_id) s;
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'device not found for mailbox'
          USING ERRCODE='BZ100', HINT='{"type":"not_found"}';
    END IF;
    -- Match the effective-policy precedence exactly. A lower-scope fallback is
    -- not a second ceiling once a user/group winner exists. The ugm_self RLS
    -- policy admits only v_user_id's memberships on the app pool; tests run as
    -- superuser. This query is the persistence clamp, while the snapshot repeats
    -- the same winner for runtime projection.
    SELECT max_offline_days INTO v_cap
      FROM offline_policies
     WHERE scope_type='global'
        OR (scope_type='user' AND scope_id=v_user_id)
        OR (scope_type='group' AND scope_id IN (
              SELECT group_id FROM user_group_members WHERE user_id=v_user_id))
     ORDER BY CASE scope_type WHEN 'user' THEN 2 WHEN 'group' THEN 1 ELSE 0 END DESC,
              priority DESC,
              id ASC
     LIMIT 1;
    v_cap := COALESCE(v_cap,0);

    UPDATE user_devices SET
      offline_opt_in=COALESCE(p_opt_in,offline_opt_in),
      offline_window_days=CASE WHEN p_window_days IS NULL THEN offline_window_days
                               ELSE LEAST(p_window_days,v_cap) END,
      background_sync_enabled=COALESCE(p_background_sync_enabled,background_sync_enabled),
      automatic_network_pref=COALESCE(p_automatic_network_pref,automatic_network_pref),
      attachment_prefetch_pref=COALESCE(p_attachment_prefetch_pref,attachment_prefetch_pref)
    WHERE id=p_device_id AND user_id=v_user_id
    RETURNING offline_opt_in,offline_window_days,background_sync_enabled,automatic_network_pref,attachment_prefetch_pref
         INTO v_opt_in,v_window_days,p_background_sync_enabled,p_automatic_network_pref,p_attachment_prefetch_pref;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'device % not found for user', p_device_id
          USING ERRCODE='BZ100',
            HINT=jsonb_build_object('type','not_found','id',p_device_id)::TEXT;
    END IF;

    -- WP3 audit coverage: user-device preference change — routine tier, so the
    -- row lands only at audit_policy level 'full' (audit_write's gate) and the
    -- lean default keeps preference churn out of the admin log.
    PERFORM audit_write(
        v_user_id, 'offline_device_set_preferences', 'device', p_device_id,
        NULL,
        jsonb_build_object('offline_opt_in', v_opt_in,
                           'offline_window_days', v_window_days,
                           'background_sync_enabled', p_background_sync_enabled,
                           'automatic_network_pref', p_automatic_network_pref,
                           'attachment_prefetch_pref', p_attachment_prefetch_pref),
        NULL, NULL, 'routine');

    PERFORM app_notify('tag:'||p_mailbox_id,'{"type":"capsChanged"}');
END;
$$ LANGUAGE plpgsql VOLATILE;

-- Device-bound capabilities use the same projection as the admin preview.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION offline_effective_policy(
    p_mailbox_id BIGINT,
    p_device_id BIGINT
) RETURNS JSONB AS $$
    SELECT offline_effective_policy_snapshot(p_mailbox_id, p_device_id);
$$ LANGUAGE sql STABLE;

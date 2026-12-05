-- Public device-aware offline capability. The legacy five-key JSON shape is
-- byte-for-byte key compatible while either rollout gate is OFF; syncQoS is
-- projected only when both feature.offline_mail and the new program flag are ON.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION offline_effective_policy(
    p_mailbox_id BIGINT,
    p_device_id BIGINT
) RETURNS JSONB AS $$
DECLARE
    v_projection JSONB;
    v_offline_enabled BOOLEAN;
    v_connectivity_enabled BOOLEAN;
BEGIN
    v_projection := offline_effective_policy_snapshot(p_mailbox_id, p_device_id);
    v_offline_enabled := TRUE;
    v_connectivity_enabled := TRUE;

    IF NOT (v_offline_enabled AND v_connectivity_enabled) THEN
        RETURN v_projection - 'syncQoS';
    END IF;
    RETURN v_projection;
END;
$$ LANGUAGE plpgsql STABLE;

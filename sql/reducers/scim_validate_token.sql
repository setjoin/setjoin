-- scim_validate_token: SCIM bearer-token usage tracking (#758).
-- Legacy unindexed scim_list_active_tokens() scan fallback retired in #758;
-- SCIM bearer auth uses indexed scim_token_lookup(p_lookup_hash) + bcrypt.

DROP FUNCTION IF EXISTS scim_list_active_tokens();

-- scim_record_token_usage: Update last_used_at for a SCIM token.
CREATE OR REPLACE FUNCTION scim_record_token_usage(p_token_id BIGINT) RETURNS VOID AS $$
BEGIN
  UPDATE scim_tokens SET last_used_at = now() WHERE id = p_token_id;
END;
$$ LANGUAGE plpgsql;

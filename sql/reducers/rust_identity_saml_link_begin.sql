-- Commit the identity change and its audit together.
CREATE OR REPLACE FUNCTION rust_identity_saml_link_begin(
    p_user_id bigint,p_flow uuid,p_jti text,p_hash bytea,p_provider_key text,p_expiry bigint
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_result jsonb;
BEGIN
    v_result:=identity_auth_link_elevation_begin(
        p_user_id,p_flow,p_jti,p_hash,'saml',p_provider_key,to_timestamp(p_expiry)
    );
    RETURN v_result;
END;
$$;

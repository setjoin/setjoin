-- Commit the identity change and its audit together.
CREATE OR REPLACE FUNCTION rust_identity_unlink(
    p_actor bigint,p_link_id bigint,p_reason text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE v_result jsonb;
BEGIN
    v_result:=identity_auth_unlink(p_actor,p_link_id,p_reason);
    RETURN v_result;
END;
$$;

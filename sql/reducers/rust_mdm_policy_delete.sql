-- MDM policy delete transaction (#217): refuses deleting the last *enabled*
-- global policy (409), permits deleting a disabled global policy (200), and
-- returns 404 when the target does not exist.
CREATE OR REPLACE FUNCTION rust_mdm_policy_delete(p_id bigint)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
 v_n bigint;
 v_scope text;
 v_enabled boolean;
BEGIN
 PERFORM pg_advisory_xact_lock(hashtext('mdm_global_policy_delete'));
 SELECT COUNT(*) INTO v_n FROM mdm_policies WHERE scope_type = 'global' AND enabled;
 SELECT scope_type, enabled INTO v_scope, v_enabled FROM mdm_policies WHERE id = p_id FOR UPDATE;
 IF NOT FOUND THEN
  RETURN jsonb_build_object('status', 404);
 END IF;
 IF v_scope = 'global' AND v_enabled AND v_n <= 1 THEN
  RETURN jsonb_build_object('status', 409);
 END IF;
 DELETE FROM mdm_policies WHERE id = p_id;
 IF NOT FOUND THEN
  RETURN jsonb_build_object('status', 404);
 END IF;
 RETURN jsonb_build_object('status', 200);
END;
$$;

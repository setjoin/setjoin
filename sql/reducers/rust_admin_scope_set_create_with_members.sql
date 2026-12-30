-- A member refusal must abort the statement, including the create audit and
-- any earlier member audits. Only the tagged 22023 carries a public problem.
CREATE OR REPLACE FUNCTION rust_admin_scope_set_create_with_members(
 p_actor bigint,p_name text,p_domain bigint,p_description text,p_members jsonb,p_ip text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
 v_set bigint;
 v_member jsonb;
 v_type text;
 v_id text;
 v_result jsonb;
BEGIN
 v_set := rust_admin_scope_set_create(p_actor,p_name,p_domain,p_description,p_ip);
 IF v_set IS NULL THEN
  RETURN jsonb_build_object('status',403,'detail','scope set domain is outside your administrative scope');
 END IF;

 IF p_members IS NOT NULL AND jsonb_typeof(p_members) <> 'array' THEN
  RAISE EXCEPTION 'initial scope set member rejected' USING ERRCODE = '22023',
   HINT = '{"status":400,"detail":"members must be an array"}';
 END IF;
 FOR v_member IN SELECT value FROM jsonb_array_elements(p_members) LOOP
  v_type := v_member->>'memberType';
  v_id := v_member->>'memberId';
  IF jsonb_typeof(v_member) <> 'object' OR COALESCE(v_type,'') NOT IN ('ou','group','user')
     OR jsonb_typeof(v_member->'memberId') IS DISTINCT FROM 'number'
     OR v_id !~ '^[1-9][0-9]*$' OR NOT pg_input_is_valid(v_id,'bigint') THEN
   RAISE EXCEPTION 'initial scope set member rejected' USING ERRCODE = '22023',
    HINT = '{"status":400,"detail":"expected memberType ou, group, or user and a positive memberId"}';
  END IF;
  v_result := rust_admin_scope_set_member_add(p_actor,v_set,v_type,v_id::bigint,p_ip);
  IF NOT COALESCE(v_result->'status' IN ('200'::jsonb,'201'::jsonb),false) THEN
   RAISE EXCEPTION 'initial scope set member rejected' USING ERRCODE = '22023',
    HINT = COALESCE(v_result::text,'{}');
  END IF;
 END LOOP;
 RETURN jsonb_build_object('status',201,'id',v_set);
END;
$$;
